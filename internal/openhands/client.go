// Package openhands implements a stdlib-only HTTP client for the OpenHands
// Agent Server / Agent Canvas REST API (conversations, agent profiles, and
// automations). Secret hygiene: the session API key is read from an api key
// file (mtime-cached) or an environment fallback, sent only as the
// X-Session-API-Key header, and never logged or embedded in errors.
package openhands

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/duzun/agy-orch/internal/config"
)

const (
	defaultBaseURL       = "http://127.0.0.1:8000"
	defaultPollPeriod    = 3 * time.Second
	minPollPeriod        = 500 * time.Millisecond
	healthTimeout        = 2 * time.Second
	probeTimeout         = 1500 * time.Millisecond
	apiTimeout           = 30 * time.Second
	maxResponseBodyBytes = 4 << 20
	maxErrorBodyBytes    = 4 << 10
	// EnvAPIKey / EnvAPIKeyFallback are consulted when api_key_file is empty or missing.
	EnvAPIKey         = "OPENHANDS_API_KEY"
	EnvAPIKeyFallback = "OPENHANDS_SESSION_API_KEY"
	DefaultAPIKeyFile = "~/.openhands/agent-canvas/api-key.txt"
)

// APIError is a non-2xx response from the OpenHands API. It never contains
// the session API key.
type APIError struct {
	StatusCode int
	Method     string
	Path       string
	Message    string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("openhands API %s %s: HTTP %d: %s", e.Method, e.Path, e.StatusCode, e.Message)
	}
	return fmt.Sprintf("openhands API %s %s: HTTP %d", e.Method, e.Path, e.StatusCode)
}

// IsFatal reports whether retrying the same call is pointless (auth, not found,
// or other client-side 4xx). 5xx and other statuses are treated as transient.
func (e *APIError) IsFatal() bool {
	if e.StatusCode >= 400 && e.StatusCode < 500 {
		return true
	}
	return false
}

// ValidateBaseURL enforces loopback-safe URL policy via the shared config
// validator: http:// is allowed only for loopback hosts (127.0.0.1, localhost,
// ::1); non-loopback hosts require https://. Embedded userinfo, query, and
// fragment are rejected.
func ValidateBaseURL(raw string) (string, error) {
	base, err := config.ValidateOpenHandsBaseURL(raw)
	if err != nil {
		return "", fmt.Errorf("invalid openhands base_url: %w", err)
	}
	return base, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Client talks to a single OpenHands Agent Server instance.
type Client struct {
	baseURL    string
	apiKeyFile string
	http       *http.Client
	healthHTTP *http.Client
	probeHTTP  *http.Client
	pollPeriod time.Duration
	profileTTL time.Duration

	mu          sync.Mutex
	cachedKey   string
	cachedMtime time.Time
	cachedSize  int64
	cachedPath  string

	profileMu    sync.Mutex
	profileCache map[string]profileCacheEntry
}

type profileCacheEntry struct {
	id   string
	name string
	at   time.Time
}

// NewClient builds a client from node.yaml openhands config, validating and
// normalizing base_url and poll_interval. The API key is never stored in config.
func NewClient(cfg config.OpenHandsConfig) (*Client, error) {
	base, err := ValidateBaseURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(base) == "" {
		base = defaultBaseURL
	}
	poll, err := parsePollInterval(cfg.PollInterval)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		// Bypass HTTP(S)_PROXY for loopback so env proxies never intercept 127.0.0.1.
		Proxy: func(r *http.Request) (*url.URL, error) {
			if isLoopbackHost(r.URL.Hostname()) {
				return nil, nil
			}
			return http.ProxyFromEnvironment(r)
		},
	}
	return &Client{
		baseURL:      base,
		apiKeyFile:   strings.TrimSpace(cfg.APIKeyFile),
		http:         &http.Client{Timeout: apiTimeout, Transport: transport},
		healthHTTP:   &http.Client{Timeout: healthTimeout, Transport: transport},
		probeHTTP:    &http.Client{Timeout: probeTimeout, Transport: transport},
		pollPeriod:   poll,
		profileTTL:   60 * time.Second,
		profileCache: make(map[string]profileCacheEntry),
	}, nil
}

func parsePollInterval(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return defaultPollPeriod, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid openhands poll_interval %q: %w", raw, err)
	}
	if d < minPollPeriod {
		return 0, fmt.Errorf("invalid openhands poll_interval %q: must be >= %s", raw, minPollPeriod)
	}
	return d, nil
}

// PollPeriod returns the normalized conversation polling interval.
func (c *Client) PollPeriod() time.Duration { return c.pollPeriod }

// BaseURL returns the normalized server base URL (never contains secrets).
func (c *Client) BaseURL() string { return c.baseURL }

// apiKey returns the session API key, mtime-caching the api key file so key
// rotations take effect without restarting orchd. The key never leaves this
// function except as the X-Session-API-Key request header.
func (c *Client) apiKey() (string, error) {
	if c.apiKeyFile != "" {
		path := config.ExpandPath(c.apiKeyFile)
		info, err := os.Stat(path)
		if err != nil {
			if os.IsNotExist(err) {
				for _, env := range []string{EnvAPIKey, EnvAPIKeyFallback} {
					if key := strings.TrimSpace(os.Getenv(env)); key != "" {
						return key, nil
					}
				}
			}
			return "", fmt.Errorf("openhands api key file %s: %w", path, err)
		}
		c.mu.Lock()
		fresh := c.cachedPath == path && info.ModTime().Equal(c.cachedMtime) && info.Size() == c.cachedSize && c.cachedKey != ""
		key := c.cachedKey
		c.mu.Unlock()
		if fresh {
			return key, nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("openhands api key file %s: %w", path, err)
		}
		key = strings.TrimSpace(string(raw))
		if key == "" {
			return "", fmt.Errorf("openhands api key file %s is empty", path)
		}
		c.mu.Lock()
		c.cachedKey = key
		c.cachedMtime = info.ModTime()
		c.cachedSize = info.Size()
		c.cachedPath = path
		c.mu.Unlock()
		return key, nil
	}
	for _, env := range []string{EnvAPIKey, EnvAPIKeyFallback} {
		if key := strings.TrimSpace(os.Getenv(env)); key != "" {
			return key, nil
		}
	}
	return "", errors.New("openhands API key unavailable: set openhands.api_key_file or " + EnvAPIKey)
}

func (c *Client) do(ctx context.Context, client *http.Client, method, path string, body any, out any) error {
	key, err := c.apiKey()
	if err != nil {
		return err
	}
	var reader io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode request body: %w", err)
		}
		reader = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("X-Session-API-Key", key)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("openhands API %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return fmt.Errorf("openhands API %s %s: read response: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errData := data
		if len(errData) > maxErrorBodyBytes {
			errData = errData[:maxErrorBodyBytes]
		}
		return &APIError{
			StatusCode: resp.StatusCode,
			Method:     method,
			Path:       path,
			Message:    extractErrorMessage(errData),
		}
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("openhands API %s %s: decode response: %w", method, path, err)
		}
	}
	return nil
}

func extractErrorMessage(data []byte) string {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err == nil {
		for _, k := range []string{"error", "detail", "message"} {
			if raw, ok := obj[k]; ok {
				var s string
				if err := json.Unmarshal(raw, &s); err == nil && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
	}
	s := strings.TrimSpace(string(data))
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// Health probes GET /health with a short timeout for registry probes.
func (c *Client) Health(ctx context.Context) error {
	probeCtx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()
	return c.do(probeCtx, c.healthHTTP, http.MethodGet, "/health", nil, nil)
}

// Probe is a stricter, faster health check used by registry handler probes:
// it never blocks longer than the registry probe budget (2s context timeout).
func (c *Client) Probe(ctx context.Context) error {
	return c.do(ctx, c.probeHTTP, http.MethodGet, "/health", nil, nil)
}

// AgentProfileInfo describes one entry of GET /api/agent-profiles.
type AgentProfileInfo struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Kind   string `json:"agent_kind"`
	Active bool   `json:"-"`
}

type agentProfilesResponse struct {
	Profiles             []AgentProfileInfo `json:"profiles"`
	ActiveAgentProfileID string             `json:"active_agent_profile_id"`
}

// ListAgentProfiles returns all agent profiles plus the active profile ID.
func (c *Client) ListAgentProfiles(ctx context.Context) ([]AgentProfileInfo, string, error) {
	var resp agentProfilesResponse
	if err := c.do(ctx, c.http, http.MethodGet, "/api/agent-profiles", nil, &resp); err != nil {
		return nil, "", err
	}
	for i := range resp.Profiles {
		resp.Profiles[i].Active = resp.Profiles[i].ID != "" && resp.Profiles[i].ID == resp.ActiveAgentProfileID
	}
	return resp.Profiles, resp.ActiveAgentProfileID, nil
}

// ResolveAgentProfileID accepts a profile UUID directly or resolves a profile
// name via GET /api/agent-profiles (results cached for a short TTL).
func (c *Client) ResolveAgentProfileID(ctx context.Context, nameOrID string) (string, string, error) {
	target := strings.TrimSpace(nameOrID)
	if target == "" {
		return "", "", errors.New("agent profile name or id is required")
	}
	if looksLikeUUID(target) {
		return target, "", nil
	}
	cacheKey := strings.ToLower(target)
	c.profileMu.Lock()
	if entry, ok := c.profileCache[cacheKey]; ok && time.Since(entry.at) < c.profileTTL {
		c.profileMu.Unlock()
		return entry.id, entry.name, nil
	}
	c.profileMu.Unlock()

	profiles, _, err := c.ListAgentProfiles(ctx)
	if err != nil {
		return "", "", err
	}
	var matched *AgentProfileInfo
	for i := range profiles {
		if strings.EqualFold(strings.TrimSpace(profiles[i].Name), target) {
			matched = &profiles[i]
			break
		}
	}
	if matched == nil || strings.TrimSpace(matched.ID) == "" {
		return "", "", fmt.Errorf("openhands agent profile %q not found", target)
	}
	c.profileMu.Lock()
	if c.profileCache == nil {
		c.profileCache = make(map[string]profileCacheEntry)
	}
	c.profileCache[cacheKey] = profileCacheEntry{
		id:   matched.ID,
		name: matched.Name,
		at:   time.Now(),
	}
	c.profileMu.Unlock()
	return matched.ID, matched.Name, nil
}

func looksLikeUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, ch := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if ch != '-' {
				return false
			}
			continue
		}
		hexDigit := (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')
		if !hexDigit {
			return false
		}
	}
	return true
}

// LocalWorkspace pins an OpenHands conversation to an absolute working directory.
type LocalWorkspace struct {
	Kind       string `json:"kind"`
	WorkingDir string `json:"working_dir"`
}

// WorktreeOptions optionally isolates a conversation in a git worktree.
type WorktreeOptions struct {
	Base         string `json:"base,omitempty"`
	Ref          string `json:"ref,omitempty"`
	BranchPrefix string `json:"branch_prefix,omitempty"`
}

// TextContent is a plain-text message content block.
type TextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// SendMessageRequest is a conversation message; Run=true starts/resumes execution.
type SendMessageRequest struct {
	Role    string        `json:"role"`
	Content []TextContent `json:"content"`
	Run     bool          `json:"run"`
}

// StartConversationRequest is the POST /api/conversations payload.
type StartConversationRequest struct {
	Workspace           LocalWorkspace      `json:"workspace"`
	InitialMessage      *SendMessageRequest `json:"initial_message,omitempty"`
	AgentProfileID      string              `json:"agent_profile_id,omitempty"`
	Worktree            bool                `json:"worktree,omitempty"`
	WorktreeOptions     *WorktreeOptions    `json:"worktree_options,omitempty"`
	MaxIterations       int                 `json:"max_iterations,omitempty"`
	MaxBudgetPerRun     *float64            `json:"max_budget_per_run,omitempty"`
	ConversationRuntime string              `json:"conversation_runtime,omitempty"`
	StuckDetection      *bool               `json:"stuck_detection,omitempty"`
	Tags                map[string]string   `json:"tags,omitempty"`
}

// ConversationInfo is the decoded GET /api/conversations/{id} payload.
type ConversationInfo struct {
	ID                 string          `json:"id"`
	ExecutionStatus    string          `json:"execution_status"`
	Workspace          *LocalWorkspace `json:"workspace,omitempty"`
	SelectedRepository json.RawMessage `json:"selected_repository,omitempty"`
	Title              string          `json:"title,omitempty"`
	SecretsPresent     json.RawMessage `json:"secrets_present,omitempty"`
	StoppedAtIteration json.RawMessage `json:"stopped_at_iteration,omitempty"`
}

// StartConversation creates a conversation and optionally sends its first message.
func (c *Client) StartConversation(ctx context.Context, req StartConversationRequest) (ConversationInfo, error) {
	if strings.TrimSpace(req.Workspace.WorkingDir) == "" {
		return ConversationInfo{}, errors.New("conversation workspace.working_dir is required")
	}
	if !filepath.IsAbs(req.Workspace.WorkingDir) {
		return ConversationInfo{}, errors.New("conversation workspace.working_dir must be absolute")
	}
	if req.Workspace.Kind == "" {
		req.Workspace.Kind = "LocalWorkspace"
	}
	var out ConversationInfo
	if err := c.do(ctx, c.http, http.MethodPost, "/api/conversations", req, &out); err != nil {
		return ConversationInfo{}, err
	}
	return out, nil
}

// SendMessage posts an event (message) to an existing conversation.
func (c *Client) SendMessage(ctx context.Context, convID string, req SendMessageRequest) error {
	if strings.TrimSpace(convID) == "" {
		return errors.New("conversation id is required")
	}
	return c.do(ctx, c.http, http.MethodPost, conversationPath(convID)+"/events", req, nil)
}

// GetConversation fetches current conversation state including execution_status.
func (c *Client) GetConversation(ctx context.Context, convID string) (ConversationInfo, error) {
	if strings.TrimSpace(convID) == "" {
		return ConversationInfo{}, errors.New("conversation id is required")
	}
	var out ConversationInfo
	if err := c.do(ctx, c.http, http.MethodGet, conversationPath(convID), nil, &out); err != nil {
		return ConversationInfo{}, err
	}
	return out, nil
}

// GetFinalResponse fetches the agent final response text for a conversation.
func (c *Client) GetFinalResponse(ctx context.Context, convID string) (string, error) {
	if strings.TrimSpace(convID) == "" {
		return "", errors.New("conversation id is required")
	}
	var out struct {
		Response string `json:"response"`
	}
	if err := c.do(ctx, c.http, http.MethodGet, conversationPath(convID)+"/agent_final_response", nil, &out); err != nil {
		return "", err
	}
	return out.Response, nil
}

type eventsSearchResponse struct {
	Events []json.RawMessage `json:"events"`
	Items  []json.RawMessage `json:"items"`
}

// GetLastError scans recent conversation events for error details. It is
// best-effort: it returns "" (with nil error) when no error event is found.
func (c *Client) GetLastError(ctx context.Context, convID string) (string, error) {
	if strings.TrimSpace(convID) == "" {
		return "", errors.New("conversation id is required")
	}
	var resp eventsSearchResponse
	path := conversationPath(convID) + "/events/search?limit=10"
	if err := c.do(ctx, c.http, http.MethodGet, path, nil, &resp); err != nil {
		return "", err
	}
	events := resp.Events
	if len(events) == 0 {
		events = resp.Items
	}
	for i := len(events) - 1; i >= 0; i-- {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(events[i], &obj); err != nil {
			continue
		}
		var kind string
		_ = json.Unmarshal(obj["kind"], &kind)
		if !strings.Contains(kind, "Error") {
			continue
		}
		for _, k := range []string{"error", "detail", "message"} {
			if raw, ok := obj[k]; ok {
				var s string
				if err := json.Unmarshal(raw, &s); err == nil && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s), nil
				}
			}
		}
		var inner map[string]json.RawMessage
		if raw, ok := obj["error"]; ok && json.Unmarshal(raw, &inner) == nil {
			var code, msg string
			if raw, ok := inner["code"]; ok {
				_ = json.Unmarshal(raw, &code)
			}
			if raw, ok := inner["message"]; ok {
				_ = json.Unmarshal(raw, &msg)
			}
			if strings.TrimSpace(code) != "" || strings.TrimSpace(msg) != "" {
				return strings.TrimSpace(code + ": " + msg), nil
			}
		}
	}
	return "", nil
}

// InterruptConversation stops in-flight work immediately. Falls back to
// /pause when /interrupt is unavailable (404/405).
func (c *Client) InterruptConversation(ctx context.Context, convID string) error {
	if strings.TrimSpace(convID) == "" {
		return errors.New("conversation id is required")
	}
	err := c.do(ctx, c.http, http.MethodPost, conversationPath(convID)+"/interrupt", nil, nil)
	var apiErr *APIError
	if errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusNotFound || apiErr.StatusCode == http.StatusMethodNotAllowed) {
		return c.do(ctx, c.http, http.MethodPost, conversationPath(convID)+"/pause", nil, nil)
	}
	return err
}

func conversationPath(convID string) string {
	return "/api/conversations/" + url.PathEscape(strings.TrimSpace(convID))
}

// AutomationRun is one run of an automation (RunStatus: PENDING, RUNNING,
// COMPLETED, FAILED, CANCELLED, SKIPPED).
type AutomationRun struct {
	ID           string `json:"id"`
	AutomationID string `json:"automation_id"`
	Status       string `json:"status"`
	ErrorDetail  string `json:"error_detail"`
	StartedAt    string `json:"started_at"`
	CompletedAt  string `json:"completed_at"`
	CreatedAt    string `json:"created_at"`
}

type automationRunsResponse struct {
	Runs  []AutomationRun `json:"runs"`
	Total int             `json:"total"`
}

// DispatchAutomation triggers a manual run of an automation.
func (c *Client) DispatchAutomation(ctx context.Context, automationID string) (AutomationRun, error) {
	if strings.TrimSpace(automationID) == "" {
		return AutomationRun{}, errors.New("automation id is required")
	}
	var out AutomationRun
	path := "/api/automation/v1/" + url.PathEscape(strings.TrimSpace(automationID)) + "/dispatch"
	if err := c.do(ctx, c.http, http.MethodPost, path, map[string]any{}, &out); err != nil {
		return AutomationRun{}, err
	}
	if out.AutomationID == "" {
		out.AutomationID = strings.TrimSpace(automationID)
	}
	return out, nil
}

// GetAutomationRun looks up a run within an automation's run list.
func (c *Client) GetAutomationRun(ctx context.Context, automationID, runID string) (AutomationRun, error) {
	automationID = strings.TrimSpace(automationID)
	runID = strings.TrimSpace(runID)
	if automationID == "" || runID == "" {
		return AutomationRun{}, errors.New("automation id and run id are required")
	}
	const limit = 100
	for page := 0; page < 50; page++ {
		offset := page * limit
		path := fmt.Sprintf("/api/automation/v1/%s/runs?limit=%d&offset=%d",
			url.PathEscape(automationID), limit, offset)
		var resp automationRunsResponse
		if err := c.do(ctx, c.http, http.MethodGet, path, nil, &resp); err != nil {
			return AutomationRun{}, err
		}
		for _, run := range resp.Runs {
			if run.ID == runID {
				return run, nil
			}
		}
		if len(resp.Runs) < limit || (resp.Total > 0 && offset+len(resp.Runs) >= resp.Total) {
			break
		}
	}
	return AutomationRun{}, &APIError{
		StatusCode: http.StatusNotFound,
		Method:     http.MethodGet,
		Path:       fmt.Sprintf("/api/automation/v1/%s/runs", automationID),
		Message:    fmt.Sprintf("run %s not found", runID),
	}
}

// CancelAutomationRun requests cancellation of an in-flight automation run.
func (c *Client) CancelAutomationRun(ctx context.Context, runID string) error {
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return errors.New("run id is required")
	}
	path := "/api/automation/v1/runs/" + url.PathEscape(runID) + "/cancel"
	err := c.do(ctx, c.http, http.MethodPost, path, map[string]any{}, nil)
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
		// Already-finished runs need no cancellation.
		return nil
	}
	return err
}
