package worker

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/duzun/agy-orch/internal/config"
	"github.com/duzun/agy-orch/internal/openhands"
	"github.com/duzun/agy-orch/internal/policy"
	"github.com/duzun/agy-orch/internal/registry"
	"github.com/duzun/agy-orch/internal/remotecontrol"
	"github.com/duzun/agy-orch/internal/state"
)

type runningProc struct {
	taskID      string
	pgid        int
	convID      string
	isACP       bool
	isOH        bool
	acpPool     *acpPool
	attemptDone chan struct{}
	cancel      context.CancelFunc
	// cancelFn optionally performs handler-specific cancellation (e.g. OpenHands
	// conversation interrupt). Invoked by terminateProcGroup on Cancel/StopAll/timeout.
	cancelFn  func(context.Context)
	done      chan struct{}
	cancelled bool
	mu        sync.Mutex
}

type Manager struct {
	cfg             config.NodeConfig
	store           *state.Store
	policy          *policy.Engine
	registry        *registry.Registry
	rc              *remotecontrol.Watchdog
	killGrace       time.Duration
	earlyRetryGrace time.Duration
	acpPool         *acpPool
	coordMu         sync.Mutex
	coordPools      map[string]*acpPool
	acpConvDir      string
	ohClient        *openhands.Client

	mu     sync.Mutex
	active map[string]*runningProc
}

// SetOpenHandsClient wires the OpenHands Agent Server client used by the
// "openhands" capability handler. Nodes without OpenHands never call this.
func (m *Manager) SetOpenHandsClient(c *openhands.Client) {
	m.ohClient = c
}

func New(cfg config.NodeConfig, store *state.Store, pol *policy.Engine, reg *registry.Registry) *Manager {
	return &Manager{
		cfg:             cfg,
		store:           store,
		policy:          pol,
		registry:        reg,
		killGrace:       2 * time.Second,
		earlyRetryGrace: 8 * time.Second,
		acpPool:         newACPPool(cfg.AgyBin, cfg.AgySummariesDB, 2*time.Second, time.Duration(cfg.ACPIdleTTLSec)*time.Second, cfg.ACPMaxWarmSessions),
		coordPools:      make(map[string]*acpPool),
		active:          make(map[string]*runningProc),
	}
}

func (m *Manager) SetKillGrace(d time.Duration) {
	m.killGrace = d
	if m.acpPool != nil {
		m.acpPool.SetKillGrace(d)
	}
	m.coordMu.Lock()
	for _, p := range m.coordPools {
		p.SetKillGrace(d)
	}
	m.coordMu.Unlock()
}

func (m *Manager) SetRemoteControl(rc *remotecontrol.Watchdog) {
	m.rc = rc
}

func (m *Manager) SetEarlyRetryGrace(d time.Duration) {
	m.earlyRetryGrace = d
}

func (m *Manager) SetACPIdleTTL(d time.Duration) {
	if m.acpPool != nil {
		m.acpPool.SetIdleTTL(d)
	}
	m.coordMu.Lock()
	for _, p := range m.coordPools {
		p.SetIdleTTL(d)
	}
	m.coordMu.Unlock()
}

func (m *Manager) SetACPConversationsDir(dir string) {
	if m.acpPool != nil {
		m.acpPool.SetConversationsDir(dir)
	}
	m.coordMu.Lock()
	m.acpConvDir = dir
	for _, p := range m.coordPools {
		p.SetConversationsDir(dir)
	}
	m.coordMu.Unlock()
}

func (m *Manager) ACPWarmCount() int {
	total := 0
	if m.acpPool != nil {
		total += m.acpPool.WarmCount()
	}
	m.coordMu.Lock()
	for _, p := range m.coordPools {
		total += p.WarmCount()
	}
	m.coordMu.Unlock()
	return total
}

func (m *Manager) Close() error {
	var firstErr error
	if m.acpPool != nil {
		firstErr = m.acpPool.Close()
	}
	m.coordMu.Lock()
	pools := make([]*acpPool, 0, len(m.coordPools))
	for k, p := range m.coordPools {
		pools = append(pools, p)
		delete(m.coordPools, k)
	}
	m.coordMu.Unlock()
	for _, p := range pools {
		if err := p.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (m *Manager) getOrCreateCoordinatorACPPool(convID string, nextChain []string, nextDepth int) *acpPool {
	key := fmt.Sprintf("%s|%s|%d", convID, strings.Join(nextChain, ","), nextDepth)
	m.coordMu.Lock()
	defer m.coordMu.Unlock()
	if p, ok := m.coordPools[key]; ok {
		return p
	}
	p := newACPPoolWithOptions(
		m.cfg.AgyBin,
		m.cfg.AgySummariesDB,
		m.killGrace,
		time.Duration(m.cfg.ACPIdleTTLSec)*time.Second,
		2,
		acpClientOptions{
			env:                          CoordinatorWorkerEnv(nextChain, nextDepth),
			includeDefaultCustomizations: true,
		},
	)
	if m.acpConvDir != "" {
		p.SetConversationsDir(m.acpConvDir)
	}
	m.coordPools[key] = p
	return p
}

func (m *Manager) ActiveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.active)
}

type SessionInfo struct {
	ConversationID string `json:"conversation_id"`
	NodeID         string `json:"node_id"`
	ProjectID      string `json:"project_id,omitempty"`
	Workspace      string `json:"workspace,omitempty"`
	Title          string `json:"title,omitempty"`
	Status         string `json:"status"`
	Source         string `json:"source"`
	TaskID         string `json:"task_id,omitempty"`
	UpdatedAt      string `json:"updated_at"`
}

func (m *Manager) ListSessions(limit int) ([]SessionInfo, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	seen := make(map[string]SessionInfo)
	order := make([]string, 0, limit)

	// 1. orchd tracked sessions
	if orchSessions, err := m.store.ListSessions(limit); err == nil {
		for _, s := range orchSessions {
			seen[s.ConversationID] = SessionInfo{
				ConversationID: s.ConversationID,
				NodeID:         s.NodeID,
				ProjectID:      s.ProjectID,
				Workspace:      s.Workspace,
				Status:         s.Status,
				Source:         "orchd",
				TaskID:         s.TaskID,
				UpdatedAt:      s.UpdatedAt,
			}
			order = append(order, s.ConversationID)
		}
	}

	// 2. Read-only Antigravity CLI conversation_summaries.db
	if m.cfg.AgySummariesDB != "" {
		if _, err := os.Stat(m.cfg.AgySummariesDB); err == nil {
			dsn := fmt.Sprintf("file:%s?mode=ro&_busy_timeout=2000", m.cfg.AgySummariesDB)
			if db, err := sql.Open("sqlite", dsn); err == nil {
				defer db.Close()
				rows, err := db.Query(`
					SELECT conversation_id, title, workspace_uris, status, project_id, last_modified_time
					FROM conversation_summaries
					WHERE killed = 0
					ORDER BY last_modified_time DESC
					LIMIT ?`, limit)
				if err == nil {
					defer rows.Close()
					for rows.Next() {
						var cid, title, ws, status, proj, modTime string
						if err := rows.Scan(&cid, &title, &ws, &status, &proj, &modTime); err != nil {
							continue
						}
						if existing, ok := seen[cid]; ok {
							if existing.Title == "" {
								existing.Title = title
							}
							if existing.Workspace == "" {
								existing.Workspace = ws
							}
							seen[cid] = existing
							continue
						}
						seen[cid] = SessionInfo{
							ConversationID: cid,
							NodeID:         m.cfg.NodeID,
							ProjectID:      proj,
							Workspace:      ws,
							Title:          title,
							Status:         status,
							Source:         "agy",
							UpdatedAt:      modTime,
						}
						order = append(order, cid)
					}
				}
			}
		}
	}

	out := make([]SessionInfo, 0, len(order))
	for _, cid := range order {
		out = append(out, seen[cid])
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// SanitizedWorkerEnv returns the process environment with ORCH_* variables removed
// and ORCH_WORKER_ISOLATED=1 appended so workers cannot run orchd mcp/ctl or inherit orchestrator config.
func SanitizedWorkerEnv() []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+1)
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(strings.ToUpper(key), "ORCH_") {
			continue
		}
		out = append(out, entry)
	}
	out = append(out, config.EnvWorkerIsolated+"=1")
	return out
}

// CoordinatorWorkerEnv returns a scrubbed environment for opt-in allowlisted coordinator
// conversations: inherited daemon ORCH_* variables (such as ORCH_LOCAL_TOKEN) are still
// stripped, ORCH_WORKER_ISOLATED is intentionally omitted so the coordinator can invoke
// orchd mcp via mcp_config.json, and chain-tracking vars are appended for loop/depth guards.
func CoordinatorWorkerEnv(chainConvs []string, chainDepth int) []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+2)
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(strings.ToUpper(key), "ORCH_") {
			continue
		}
		out = append(out, entry)
	}
	clean := make([]string, 0, len(chainConvs))
	for _, c := range chainConvs {
		if s := strings.TrimSpace(c); s != "" {
			clean = append(clean, s)
		}
	}
	if len(clean) > 0 {
		out = append(out, config.EnvChainConversations+"="+strings.Join(clean, ","))
	}
	if chainDepth > 0 {
		out = append(out, config.EnvChainDepth+"="+strconv.Itoa(chainDepth))
	}
	return out
}

func extractChainFromContext(ctxMap map[string]any) ([]string, int) {
	var chain []string
	seen := map[string]bool{}
	add := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		chain = append(chain, s)
	}
	for _, key := range []string{"_chain_conversations", "conversation_chain"} {
		if raw, ok := ctxMap[key]; ok {
			switch v := raw.(type) {
			case []any:
				for _, item := range v {
					if s, ok := item.(string); ok {
						add(s)
					}
				}
			case []string:
				for _, s := range v {
					add(s)
				}
			case string:
				for _, s := range config.ParseChainConversations(v) {
					add(s)
				}
			}
		}
	}
	if callerConv := strFromMap(ctxMap, "caller_conversation_id"); callerConv != "" {
		add(callerConv)
	}
	depth := intFromMap(ctxMap, "_chain_depth", 0)
	if d2 := intFromMap(ctxMap, "chain_depth", 0); d2 > depth {
		depth = d2
	}
	if len(chain) > depth {
		depth = len(chain)
	}
	return chain, depth
}

func taskAuthInfo(t *state.Task) policy.TaskAuthInfo {
	if t == nil {
		return policy.TaskAuthInfo{}
	}
	return policy.TaskAuthInfo{
		OwnerPrincipal: t.OwnerPrincipal,
		OriginNode:     t.OriginNode,
		SenderNode:     t.SenderNode,
		RecipientNode:  t.RecipientNode,
		HopChain:       t.HopChain,
	}
}

func (m *Manager) callerForTask(t *state.Task) policy.Principal {
	if t == nil {
		return policy.LocalPrincipal(m.cfg.NodeID)
	}
	if m.policy != nil {
		return m.policy.PrincipalFromTask(t.OwnerPrincipal, t.SenderNode)
	}
	if sn := strings.TrimSpace(t.SenderNode); sn != "" && sn != m.cfg.NodeID {
		return policy.PeerPrincipal(sn)
	}
	return policy.LocalPrincipal(m.cfg.NodeID)
}

// Dispatch runs a task. Fast native handlers run synchronously; supervised agy tasks run asynchronously.
func (m *Manager) Dispatch(task *state.Task, capDef registry.CapabilityStatus) error {
	caller := m.callerForTask(task)
	if m.policy != nil {
		if err := m.policy.AuthorizeCapability(caller, capDef.Name, capDef.LocalOnly); err != nil {
			_ = m.store.SetTaskResult(task.TaskID, "failed", nil, err.Error())
			_ = m.store.AppendTaskEvent(task.TaskID, "failed", map[string]any{"error": err.Error()})
			return err
		}
	}
	switch capDef.Handler {
	case "native":
		return m.runNative(task)
	case "agy":
		return m.startAgyAsync(task, capDef)
	case "openhands":
		return m.startOpenHandsAsync(task, capDef)
	default:
		_ = m.store.SetTaskResult(task.TaskID, "failed", nil, "unsupported handler: "+capDef.Handler)
		return fmt.Errorf("unsupported handler: %s", capDef.Handler)
	}
}

func parseContextMap(raw json.RawMessage) map[string]any {
	out := map[string]any{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func strFromMap(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return s
			}
		}
	}
	return ""
}

func intFromMap(m map[string]any, key string, def int) int {
	v, ok := m[key]
	if !ok {
		return def
	}
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case string:
		if parsed, err := strconv.Atoi(n); err == nil {
			return parsed
		}
	}
	return def
}

func (m *Manager) runNative(task *state.Task) error {
	_ = m.store.UpdateTaskStatus(task.TaskID, "running", "")
	_ = m.store.AppendTaskEvent(task.TaskID, "started", map[string]any{"handler": "native", "capability": task.Capability})

	caller := m.callerForTask(task)
	ctxMap := parseContextMap(task.Context)
	var result any
	var err error

	switch task.Capability {
	case "filesystem.read":
		result, err = m.handleFilesystemRead(caller, ctxMap)
	case "filesystem.write":
		result, err = m.handleFilesystemWrite(caller, ctxMap)
	case "git.status":
		result, err = m.handleGitStatus(caller, ctxMap)
	case "antigravity.session.list":
		if m.policy != nil {
			if authErr := m.policy.AuthorizeCapability(caller, task.Capability, true); authErr != nil {
				err = authErr
				break
			}
		}
		limit := intFromMap(ctxMap, "limit", 50)
		var sessions []SessionInfo
		sessions, err = m.ListSessions(limit)
		result = map[string]any{"sessions": sessions, "count": len(sessions)}
	case "task.status":
		targetID := strFromMap(ctxMap, "task_id")
		if targetID == "" {
			err = errors.New("context.task_id is required")
		} else {
			t, getErr := m.store.GetTask(targetID)
			if getErr != nil {
				err = getErr
			} else if m.policy != nil && !m.policy.CanAccessTask(caller, taskAuthInfo(t)) {
				// Return non-disclosing ErrNotFound so peers cannot probe foreign task IDs.
				err = state.ErrNotFound
			} else {
				evts, _ := m.store.ListTaskEvents(targetID, 20)
				result = map[string]any{"task": t, "events": evts}
			}
		}
	case "remote_control.status":
		if m.rc == nil {
			err = errors.New("remote-control watchdog not initialized")
		} else {
			result = m.rc.ProbeNow(context.Background())
		}
	case "remote_control.restart":
		if m.rc == nil {
			err = errors.New("remote-control watchdog not initialized")
		} else if caller.IsPeer() && !m.rc.AllowPeerRestart() {
			err = remotecontrol.ErrPeerRestartDenied
		} else {
			reason := strFromMap(ctxMap, "reason")
			result, err = m.rc.RestartNow(context.Background(), caller.CanonicalID(), reason)
		}
	case "remote_control.wake":
		if m.rc == nil {
			err = errors.New("remote-control watchdog not initialized")
		} else if caller.IsPeer() && !m.rc.AllowPeerRestart() {
			err = remotecontrol.ErrPeerRestartDenied
		} else {
			reason := strFromMap(ctxMap, "reason")
			result, err = m.rc.WakeNow(context.Background(), caller.CanonicalID(), reason)
		}
	default:
		err = fmt.Errorf("unknown native capability: %s", task.Capability)
	}

	if err != nil {
		_ = m.store.SetTaskResult(task.TaskID, "failed", nil, err.Error())
		_ = m.store.AppendTaskEvent(task.TaskID, "failed", map[string]any{"error": err.Error()})
		return err
	}
	_ = m.store.SetTaskResult(task.TaskID, "completed", result, "")
	_ = m.store.AppendTaskEvent(task.TaskID, "completed", map[string]any{"status": "ok"})
	return nil
}

func (m *Manager) handleFilesystemRead(caller policy.Principal, ctxMap map[string]any) (any, error) {
	rawPath := strFromMap(ctxMap, "path", "workspace")
	resolved, err := m.policy.ValidatePathForCaller(caller, rawPath)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		maxEntries := intFromMap(ctxMap, "max_entries", 200)
		if maxEntries <= 0 || maxEntries > 1000 {
			maxEntries = 200
		}
		entries, err := os.ReadDir(resolved)
		if err != nil {
			return nil, err
		}
		truncated := false
		if len(entries) > maxEntries {
			entries = entries[:maxEntries]
			truncated = true
		}
		items := make([]map[string]any, 0, len(entries))
		for _, e := range entries {
			items = append(items, map[string]any{
				"name":   e.Name(),
				"is_dir": e.IsDir(),
			})
		}
		return map[string]any{
			"path":      resolved,
			"type":      "directory",
			"entries":   items,
			"truncated": truncated,
		}, nil
	}

	maxBytes := intFromMap(ctxMap, "max_bytes", 65536)
	if maxBytes <= 0 || maxBytes > 262144 {
		maxBytes = 65536
	}
	f, err := os.Open(resolved)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, maxBytes+1)
	n, readErr := io.ReadFull(f, buf)
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return nil, readErr
	}
	truncated := n > maxBytes
	if truncated {
		n = maxBytes
	}
	return map[string]any{
		"path":      resolved,
		"type":      "file",
		"size":      info.Size(),
		"truncated": truncated,
		"content":   string(buf[:n]),
	}, nil
}

func (m *Manager) handleFilesystemWrite(caller policy.Principal, ctxMap map[string]any) (any, error) {
	rawPath := strFromMap(ctxMap, "path")
	resolved, err := m.policy.ValidatePathForCaller(caller, rawPath)
	if err != nil {
		return nil, err
	}
	contentVal, ok := ctxMap["content"]
	if !ok {
		return nil, errors.New("context.content is required for filesystem.write")
	}
	content, ok := contentVal.(string)
	if !ok {
		return nil, errors.New("context.content must be a string")
	}
	if err := os.MkdirAll(filepath.Dir(resolved), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(resolved, []byte(content), 0o644); err != nil {
		return nil, err
	}
	return map[string]any{
		"path":          resolved,
		"bytes_written": len(content),
	}, nil
}

func (m *Manager) handleGitStatus(caller policy.Principal, ctxMap map[string]any) (any, error) {
	rawPath := strFromMap(ctxMap, "workspace", "path")
	resolved, err := m.policy.ValidatePathForCaller(caller, rawPath)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "-C", resolved, "status", "--short", "--branch")
	cmd.Env = SanitizedWorkerEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	if err != nil {
		return nil, fmt.Errorf("git status failed: %v (%s)", err, strings.TrimSpace(stderr.String()))
	}
	outStr := stdout.String()
	lines := strings.Split(strings.TrimRight(outStr, "\n"), "\n")
	branch := ""
	dirtyCount := 0
	for i, l := range lines {
		if i == 0 && strings.HasPrefix(l, "## ") {
			branch = strings.TrimPrefix(l, "## ")
		} else if strings.TrimSpace(l) != "" {
			dirtyCount++
		}
	}
	return map[string]any{
		"workspace":   resolved,
		"branch":      branch,
		"clean":       dirtyCount == 0,
		"dirty_count": dirtyCount,
		"output":      outStr,
	}, nil
}

// ResolveAgyMode validates the requested agy execution mode against the allowlist
// and locks read-only capabilities strictly to "plan".
func ResolveAgyMode(capDef registry.CapabilityStatus, requested string) (string, error) {
	req := strings.TrimSpace(requested)
	if capDef.ReadOnly {
		if req != "" && req != "plan" {
			return "", fmt.Errorf("read-only capability %q locks mode to \"plan\"; override %q rejected", capDef.Name, req)
		}
		return "plan", nil
	}
	mode := req
	if mode == "" {
		mode = strings.TrimSpace(capDef.Mode)
	}
	if mode == "" {
		mode = "plan"
	}
	switch mode {
	case "plan", "accept-edits", "auto":
		return mode, nil
	default:
		return "", fmt.Errorf("invalid agy mode %q: must be one of plan, accept-edits, auto", mode)
	}
}

// ValidateModelName validates an agy model override name.
// Empty string is allowed (meaning default model).
func ValidateModelName(model string) (string, error) {
	m := strings.TrimSpace(model)
	if m == "" {
		return "", nil
	}
	if strings.HasPrefix(m, "-") {
		return "", fmt.Errorf("invalid model name %q: must not start with '-'", m)
	}
	if len(m) > 80 {
		return "", fmt.Errorf("invalid model name %q: exceeds 80 characters", m)
	}
	for i := 0; i < len(m); i++ {
		c := m[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return "", fmt.Errorf("invalid model name %q: disallowed character %q", m, c)
		}
	}
	return m, nil
}

func buildModelAttemptList(primary string, fallbacks []string) []string {
	out := []string{primary}
	seen := map[string]bool{primary: true}
	for _, fb := range fallbacks {
		fb = strings.TrimSpace(fb)
		if fb == "" || seen[fb] {
			continue
		}
		seen[fb] = true
		out = append(out, fb)
	}
	return out
}

func isCapacity503(text string) bool {
	low := strings.ToLower(text)
	if strings.Contains(low, "no capacity available") || strings.Contains(low, "resource_exhausted") {
		return true
	}
	if strings.Contains(low, "503") && (strings.Contains(low, "unavailable") || strings.Contains(low, "capacity") || strings.Contains(low, "overloaded")) {
		return true
	}
	return false
}

func parseFallbackModels(ctxMap map[string]any, defaultFallbacks []string) ([]string, error) {
	raw, exists := ctxMap["fallback_models"]
	if !exists {
		out := make([]string, 0, len(defaultFallbacks))
		for _, fb := range defaultFallbacks {
			v, err := ValidateModelName(fb)
			if err != nil {
				return nil, err
			}
			if v != "" {
				out = append(out, v)
			}
		}
		return out, nil
	}
	if raw == nil {
		return nil, nil
	}
	switch v := raw.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return nil, nil
		}
		parts := strings.Split(v, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			m, err := ValidateModelName(p)
			if err != nil {
				return nil, err
			}
			if m != "" {
				out = append(out, m)
			}
		}
		return out, nil
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("fallback_models entries must be strings")
			}
			m, err := ValidateModelName(s)
			if err != nil {
				return nil, err
			}
			if m != "" {
				out = append(out, m)
			}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("fallback_models must be an array of strings or comma-separated string")
	}
}

func modelLabel(model string) string {
	if model == "" {
		return "default"
	}
	return model
}

func inspectNDJSONStep(obj map[string]any) (isErrorStep bool, isSuccessReset bool) {
	checkStepType := func(st string) {
		switch strings.ToLower(strings.TrimSpace(st)) {
		case "error_message":
			isErrorStep = true
		case "planner_response":
			isSuccessReset = true
		}
	}
	if st, ok := obj["step_type"].(string); ok {
		checkStepType(st)
	}
	if su, ok := obj["step_update"].(map[string]any); ok {
		if st, ok := su["step_type"].(string); ok {
			checkStepType(st)
		}
	}
	if typ, ok := obj["type"].(string); ok && strings.EqualFold(typ, "result") {
		if st, ok := obj["status"].(string); ok && strings.EqualFold(st, "SUCCESS") {
			isSuccessReset = true
		}
		if resObj, ok := obj["result"].(map[string]any); ok {
			if st, ok := resObj["status"].(string); ok && strings.EqualFold(st, "SUCCESS") {
				isSuccessReset = true
			}
		}
	}
	return isErrorStep, isSuccessReset
}

func isErrorResultEvent(raw json.RawMessage) (bool, string) {
	if len(raw) == 0 {
		return false, ""
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return false, ""
	}
	if st, ok := obj["status"].(string); ok && strings.EqualFold(st, "ERROR") {
		msg := strFromMap(obj, "error", "message")
		if msg == "" {
			msg = "agy returned status ERROR"
		}
		return true, msg
	}
	if resObj, ok := obj["result"].(map[string]any); ok {
		if st, ok := resObj["status"].(string); ok && strings.EqualFold(st, "ERROR") {
			msg := strFromMap(resObj, "error", "message")
			if msg == "" {
				msg = "agy returned result.status ERROR"
			}
			return true, msg
		}
	}
	return false, ""
}

func (rp *runningProc) isCancelled() bool {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	return rp.cancelled
}

func (m *Manager) startAgyAsync(task *state.Task, capDef registry.CapabilityStatus) error {
	ctxMap := parseContextMap(task.Context)
	constraints := parseContextMap(task.Constraints)
	caller := m.callerForTask(task)

	workspace, err := m.policy.ValidateWorkspace(caller, strFromMap(ctxMap, "workspace", "path"))
	if err != nil {
		_ = m.store.SetTaskResult(task.TaskID, "failed", nil, err.Error())
		return err
	}

	convArg := strFromMap(ctxMap, "conversation_id", "conversation")
	chainConvs, chainDepth := extractChainFromContext(ctxMap)
	if (len(chainConvs) > 0 || chainDepth > 0) && m.policy != nil {
		if err := m.policy.ValidateConversationChain(chainConvs, chainDepth, convArg, task.MaxHops); err != nil {
			_ = m.store.SetTaskResult(task.TaskID, "failed", nil, err.Error())
			return err
		}
	}

	isCoordinator := convArg != "" && m.cfg.IsCoordinatorConversation(convArg)
	sessionOwnerPrincipal := caller.CanonicalID()
	if convArg != "" {
		if err := policy.ValidateConversationIDFormat(convArg); err != nil {
			_ = m.store.SetTaskResult(task.TaskID, "failed", nil, err.Error())
			return err
		}
		if caller.IsPeer() {
			sess, gErr := m.store.GetSession(convArg)
			var sessOwner, sessWS string
			sessExists := gErr == nil && sess != nil
			if sessExists {
				sessOwner = sess.OwnerPrincipal
				sessWS = sess.Workspace
			}
			if authErr := m.policy.AuthorizeConversation(caller, convArg, workspace, sessOwner, sessWS, sessExists); authErr != nil {
				_ = m.store.SetTaskResult(task.TaskID, "failed", nil, authErr.Error())
				return authErr
			}
			// Preserve "local" ownership when a peer targets a coordinator conversation or an
			// allowlisted local conversation (including local CLI conversations not yet recorded
			// in orchd's sessions table), so revoking allowed_conversations immediately revokes
			// peer access.
			if isCoordinator || (m.policy.IsConversationAllowlisted(caller, convArg) && (!sessExists || sessOwner == "" || sessOwner == "local")) {
				sessionOwnerPrincipal = "local"
			}
		}
	}

	var nextChain []string
	var nextDepth int
	if isCoordinator {
		nextChain = append(append([]string(nil), chainConvs...), convArg)
		nextDepth = chainDepth
		if len(chainConvs) > nextDepth {
			nextDepth = len(chainConvs)
		}
		nextDepth++
	}

	prompt := strFromMap(ctxMap, "prompt")
	if prompt == "" {
		prompt = task.Description
	}
	if prompt == "" {
		err := errors.New("prompt or description is required")
		_ = m.store.SetTaskResult(task.TaskID, "failed", nil, err.Error())
		return err
	}

	mode, err := ResolveAgyMode(capDef, strFromMap(ctxMap, "mode"))
	if err != nil {
		_ = m.store.SetTaskResult(task.TaskID, "failed", nil, err.Error())
		return err
	}

	requestedModel := strFromMap(ctxMap, "model")
	if requestedModel == "" {
		requestedModel = m.cfg.DefaultModel
	}
	primaryModel, err := ValidateModelName(requestedModel)
	if err != nil {
		_ = m.store.SetTaskResult(task.TaskID, "failed", nil, err.Error())
		return err
	}
	fallbackModels, err := parseFallbackModels(ctxMap, m.cfg.FallbackModels)
	if err != nil {
		_ = m.store.SetTaskResult(task.TaskID, "failed", nil, err.Error())
		return err
	}
	attempts := buildModelAttemptList(primaryModel, fallbackModels)

	timeoutSec := intFromMap(constraints, "timeout_sec", m.cfg.DefaultTimeoutSec)
	if timeoutSec <= 0 {
		timeoutSec = m.cfg.DefaultTimeoutSec
	}

	backend := strings.ToLower(strings.TrimSpace(strFromMap(ctxMap, "backend", "worker_backend")))
	if backend == "" {
		backend = strings.ToLower(strings.TrimSpace(m.cfg.WorkerBackend))
	}
	if backend == "" {
		backend = "print"
	}
	if backend != "acp" && backend != "print" {
		err := fmt.Errorf("invalid worker backend %q: must be \"acp\" or \"print\"", backend)
		_ = m.store.SetTaskResult(task.TaskID, "failed", nil, err.Error())
		return err
	}

	runDir := filepath.Join(m.cfg.RuntimeDir, "runs", task.TaskID)
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		_ = m.store.SetTaskResult(task.TaskID, "failed", nil, err.Error())
		return err
	}
	eventsFile, err := os.Create(filepath.Join(runDir, "events.ndjson"))
	if err != nil {
		_ = m.store.SetTaskResult(task.TaskID, "failed", nil, err.Error())
		return err
	}
	stderrFile, err := os.Create(filepath.Join(runDir, "stderr.log"))
	if err != nil {
		eventsFile.Close()
		_ = m.store.SetTaskResult(task.TaskID, "failed", nil, err.Error())
		return err
	}

	runCtx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec+5)*time.Second)
	rp := &runningProc{
		taskID: task.TaskID,
		isACP:  backend == "acp",
		cancel: cancel,
		done:   make(chan struct{}),
	}

	m.mu.Lock()
	m.active[task.TaskID] = rp
	m.mu.Unlock()

	_ = m.store.UpdateTaskStatus(task.TaskID, "running", "")

	// Watchdog for outer timeout cancellation
	go func() {
		select {
		case <-runCtx.Done():
			if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
				m.terminateProcGroup(rp)
			}
		case <-rp.done:
		}
	}()

	proj := strFromMap(ctxMap, "project", "project_id")
	ownerPrincipal := sessionOwnerPrincipal
	startTime := time.Now()

	if backend == "acp" {
		pool := m.acpPool
		if isCoordinator {
			pool = m.getOrCreateCoordinatorACPPool(convArg, nextChain, nextDepth)
		}
		rp.mu.Lock()
		rp.acpPool = pool
		rp.mu.Unlock()
		go m.runACPAttempts(task, capDef, rp, pool, isCoordinator, runCtx, cancel, eventsFile, stderrFile, runDir, workspace, prompt, mode, proj, convArg, ownerPrincipal, attempts, timeoutSec, startTime)
		return nil
	}

	// Execute attempts sequentially with automatic 503/capacity fallback
	go func() {
		defer func() {
			close(rp.done)
			cancel()
			eventsFile.Close()
			stderrFile.Close()
			m.mu.Lock()
			delete(m.active, task.TaskID)
			m.mu.Unlock()
		}()

		var lastEvent json.RawMessage
		var convID string
		eventCount := 0
		finalStatus := "failed"
		errText := ""
		finalModel := primaryModel
		attemptRecords := make([]map[string]any, 0, len(attempts))

		for i, model := range attempts {
			if rp.isCancelled() {
				finalStatus = "cancelled"
				errText = "cancelled by operator"
				break
			}
			if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
				finalStatus = "timed_out"
				errText = "worker exceeded timeout"
				break
			}

			rem := timeoutSec - int(time.Since(startTime).Seconds())
			if i == 0 && rem < 1 {
				rem = 1
			}
			if rem <= 0 {
				finalStatus = "timed_out"
				errText = "worker exceeded timeout"
				break
			}

			finalModel = model
			args := []string{
				"-p", prompt,
				"--output-format", "stream-json",
				"--mode", mode,
				"--sandbox",
				"--settings", `{"allowNonWorkspaceAccess":false}`,
				"--print-timeout", fmt.Sprintf("%ds", rem),
			}
			if mode != "plan" {
				args = append(args, "--disable-slash-commands")
			}
			if model != "" {
				args = append(args, "--model", model)
			}
			if proj != "" {
				args = append(args, "--project", proj)
			}
			if convArg != "" {
				args = append(args, "--conversation", convArg)
			}

			attemptNum := i + 1
			attemptEventsFile, _ := os.Create(filepath.Join(runDir, fmt.Sprintf("attempt-%d.ndjson", attemptNum)))
			attemptStderrFile, _ := os.Create(filepath.Join(runDir, fmt.Sprintf("attempt-%d.stderr.log", attemptNum)))

			cmd := exec.Command(m.cfg.AgyBin, args...)
			cmd.Dir = workspace
			if isCoordinator {
				cmd.Env = CoordinatorWorkerEnv(nextChain, nextDepth)
			} else {
				cmd.Env = SanitizedWorkerEnv()
			}
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

			var stderrBuf bytes.Buffer
			stderrWriters := []io.Writer{stderrFile, &cappedWriter{buf: &stderrBuf, limit: 64 * 1024}}
			if attemptStderrFile != nil {
				stderrWriters = append(stderrWriters, attemptStderrFile)
			}
			cmd.Stderr = io.MultiWriter(stderrWriters...)

			stdoutPipe, pipeErr := cmd.StdoutPipe()
			if pipeErr != nil {
				if attemptEventsFile != nil {
					attemptEventsFile.Close()
				}
				if attemptStderrFile != nil {
					attemptStderrFile.Close()
				}
				finalStatus = "failed"
				errText = pipeErr.Error()
				attemptRecords = append(attemptRecords, map[string]any{
					"attempt": attemptNum,
					"model":   modelLabel(model),
					"status":  "failed",
					"reason":  errText,
				})
				break
			}

			if startErr := cmd.Start(); startErr != nil {
				if attemptEventsFile != nil {
					attemptEventsFile.Close()
				}
				if attemptStderrFile != nil {
					attemptStderrFile.Close()
				}
				finalStatus = "failed"
				errText = fmt.Sprintf("start worker: %v", startErr)
				attemptRecords = append(attemptRecords, map[string]any{
					"attempt": attemptNum,
					"model":   modelLabel(model),
					"status":  "failed",
					"reason":  errText,
				})
				break
			}

			pid := cmd.Process.Pid
			attemptDone := make(chan struct{})
			rp.mu.Lock()
			rp.pgid = pid
			rp.attemptDone = attemptDone
			wasAlreadyCancelled := rp.cancelled
			rp.mu.Unlock()

			if wasAlreadyCancelled {
				m.terminatePGID(pid, attemptDone)
			}

			_ = m.store.UpdateTaskWorker(task.TaskID, pid, convID)
			if i == 0 {
				_ = m.store.AppendTaskEvent(task.TaskID, "started", map[string]any{
					"handler": "agy",
					"backend": "print",
					"pid":     pid,
					"pgid":    pid,
					"mode":    mode,
					"model":   modelLabel(model),
					"attempt": attemptNum,
					"run_dir": runDir,
				})
			}

			var sawErrorStep atomic.Bool
			var earlyAborted atomic.Bool
			var timerMu sync.Mutex
			var earlyTimer *time.Timer

			stopEarlyTimer := func() {
				timerMu.Lock()
				if earlyTimer != nil {
					earlyTimer.Stop()
					earlyTimer = nil
				}
				timerMu.Unlock()
			}

			hasNextAttempt := i < len(attempts)-1
			scanner := bufio.NewScanner(stdoutPipe)
			scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
			var attemptLastEvent json.RawMessage

			for scanner.Scan() {
				line := scanner.Bytes()
				_, _ = eventsFile.Write(line)
				_, _ = eventsFile.Write([]byte("\n"))
				if attemptEventsFile != nil {
					_, _ = attemptEventsFile.Write(line)
					_, _ = attemptEventsFile.Write([]byte("\n"))
				}
				trimmed := bytes.TrimSpace(line)
				if len(trimmed) == 0 {
					continue
				}
				eventCount++
				if json.Valid(trimmed) {
					cp := make([]byte, len(trimmed))
					copy(cp, trimmed)
					lastEvent = cp
					attemptLastEvent = cp
					_ = m.store.AppendTaskEvent(task.TaskID, "agy_event", json.RawMessage(cp))

					var obj map[string]any
					if err := json.Unmarshal(cp, &obj); err == nil {
						if cid := strFromMap(obj, "conversation_id", "conversationId"); cid != "" && cid != convID {
							convID = cid
							_ = m.store.UpdateTaskWorker(task.TaskID, pid, convID)
							_ = m.store.UpsertSession(state.Session{
								ConversationID: convID,
								NodeID:         m.cfg.NodeID,
								ProjectID:      proj,
								Workspace:      workspace,
								Status:         "running",
								TaskID:         task.TaskID,
								OwnerPrincipal: ownerPrincipal,
							})
						}
						isErrStep, isReset := inspectNDJSONStep(obj)
						if isReset {
							sawErrorStep.Store(false)
							stopEarlyTimer()
						} else if isErrStep && hasNextAttempt {
							if !sawErrorStep.Swap(true) {
								timerMu.Lock()
								grace := m.earlyRetryGrace
								earlyTimer = time.AfterFunc(grace, func() {
									if sawErrorStep.Load() && !rp.isCancelled() {
										earlyAborted.Store(true)
										m.terminatePGID(pid, attemptDone)
									}
								})
								timerMu.Unlock()
							}
						}
					}
				} else {
					_ = m.store.AppendTaskEvent(task.TaskID, "agy_stdout", map[string]any{"line": string(trimmed)})
				}
			}

			stopEarlyTimer()
			waitErr := cmd.Wait()
			close(attemptDone)

			rp.mu.Lock()
			if rp.pgid == pid {
				rp.pgid = 0
				rp.attemptDone = nil
			}
			wasCancelled := rp.cancelled
			rp.mu.Unlock()

			if attemptEventsFile != nil {
				attemptEventsFile.Close()
			}
			if attemptStderrFile != nil {
				attemptStderrFile.Close()
			}

			if wasCancelled {
				finalStatus = "cancelled"
				errText = "cancelled by operator"
				attemptRecords = append(attemptRecords, map[string]any{
					"attempt": attemptNum,
					"model":   modelLabel(model),
					"status":  "cancelled",
					"reason":  errText,
				})
				break
			}
			if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
				finalStatus = "timed_out"
				errText = "worker exceeded timeout"
				attemptRecords = append(attemptRecords, map[string]any{
					"attempt": attemptNum,
					"model":   modelLabel(model),
					"status":  "timed_out",
					"reason":  errText,
				})
				break
			}

			evErr, evErrMsg := isErrorResultEvent(attemptLastEvent)
			stderrText := stderrBuf.String()
			attemptFailed := waitErr != nil || evErr || earlyAborted.Load()

			if !attemptFailed {
				finalStatus = "completed"
				errText = ""
				attemptRecords = append(attemptRecords, map[string]any{
					"attempt": attemptNum,
					"model":   modelLabel(model),
					"status":  "completed",
					"reason":  "",
				})
				break
			}

			// Determine failure reason
			reason := ""
			if earlyAborted.Load() {
				reason = "stalled after error_message step"
			} else if evErr {
				reason = evErrMsg
			} else if waitErr != nil {
				reason = waitErr.Error()
			}

			// Check if eligible for automatic 503/capacity fallback
			shouldFallback := earlyAborted.Load() || isCapacity503(string(attemptLastEvent)) || isCapacity503(stderrText)
			minRem := 10 * time.Second
			if m.earlyRetryGrace < minRem {
				minRem = m.earlyRetryGrace
			}
			remainingDur := time.Duration(timeoutSec)*time.Second - time.Since(startTime)

			if hasNextAttempt && shouldFallback && remainingDur >= minRem {
				nextModel := attempts[i+1]
				attemptRecords = append(attemptRecords, map[string]any{
					"attempt": attemptNum,
					"model":   modelLabel(model),
					"status":  "fallback",
					"reason":  reason,
				})
				_ = m.store.AppendTaskEvent(task.TaskID, "model_fallback", map[string]any{
					"attempt":    attemptNum + 1,
					"from_model": modelLabel(model),
					"to_model":   modelLabel(nextModel),
					"reason":     reason,
				})
				continue
			}

			finalStatus = "failed"
			errText = reason
			attemptRecords = append(attemptRecords, map[string]any{
				"attempt": attemptNum,
				"model":   modelLabel(model),
				"status":  "failed",
				"reason":  reason,
			})
			break
		}

		res := map[string]any{
			"run_dir":         runDir,
			"event_count":     eventCount,
			"conversation_id": convID,
			"model_used":      modelLabel(finalModel),
			"backend":         "print",
			"attempts":        attemptRecords,
		}
		if len(lastEvent) > 0 {
			res["last_event"] = lastEvent
		}
		_ = m.store.SetTaskResult(task.TaskID, finalStatus, res, errText)
		_ = m.store.AppendTaskEvent(task.TaskID, finalStatus, map[string]any{
			"error":      errText,
			"model_used": modelLabel(finalModel),
			"backend":    "print",
		})
		if convID != "" {
			_ = m.store.UpsertSession(state.Session{
				ConversationID: convID,
				NodeID:         m.cfg.NodeID,
				ProjectID:      proj,
				Workspace:      workspace,
				Status:         finalStatus,
				TaskID:         task.TaskID,
				OwnerPrincipal: ownerPrincipal,
			})
		}
	}()

	return nil
}

type cappedWriter struct {
	buf   *bytes.Buffer
	limit int
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	rem := w.limit - w.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = w.buf.Write(p[:rem])
		} else {
			_, _ = w.buf.Write(p)
		}
	}
	return len(p), nil
}

func (m *Manager) terminatePGID(pgid int, waitCh <-chan struct{}) {
	if pgid <= 0 {
		return
	}
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	select {
	case <-waitCh:
		return
	case <-time.After(m.killGrace):
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		select {
		case <-waitCh:
		case <-time.After(1 * time.Second):
		}
	}
}

func (m *Manager) terminateProcGroup(rp *runningProc) {
	if rp == nil {
		return
	}
	rp.mu.Lock()
	isACP := rp.isACP
	convID := rp.convID
	pool := rp.acpPool
	pgid := rp.pgid
	cancelFn := rp.cancelFn
	rp.mu.Unlock()
	if cancelFn != nil {
		// Handler-specific cancellation (e.g. OpenHands conversation interrupt)
		// with a bounded timeout; the runner goroutine closes rp.done when finished.
		cancelCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cancelFn(cancelCtx)
		select {
		case <-rp.done:
		case <-time.After(m.killGrace):
		}
		return
	}
	if isACP {
		if pool == nil {
			pool = m.acpPool
		}
		if pool != nil {
			_ = pool.CancelSession(convID)
		}
		select {
		case <-rp.done:
		case <-time.After(m.killGrace):
		}
		return
	}
	if pgid <= 0 {
		select {
		case <-rp.done:
		case <-time.After(m.killGrace):
		}
		return
	}
	m.terminatePGID(pgid, rp.done)
}

func (m *Manager) Cancel(taskID string) (bool, error) {
	m.mu.Lock()
	rp, running := m.active[taskID]
	if running {
		rp.mu.Lock()
		rp.cancelled = true
		rp.mu.Unlock()
	}
	m.mu.Unlock()

	if running {
		rp.cancel()
		m.terminateProcGroup(rp)
		return true, nil
	}

	t, err := m.store.GetTask(taskID)
	if err != nil {
		return false, err
	}
	if t.Status == "awaiting_approval" || t.Status == "queued" || t.Status == "running" {
		_ = m.store.DecideApproval(taskID, "denied", "cancelled")
		if err := m.store.UpdateTaskStatus(taskID, "cancelled", "cancelled"); err != nil {
			return false, err
		}
		_ = m.store.AppendTaskEvent(taskID, "cancelled", map[string]any{"reason": "cancelled"})
		return true, nil
	}
	return false, nil
}

func (m *Manager) StopAll() (int, error) {
	m.mu.Lock()
	procs := make([]*runningProc, 0, len(m.active))
	for _, rp := range m.active {
		rp.mu.Lock()
		rp.cancelled = true
		rp.mu.Unlock()
		procs = append(procs, rp)
	}
	m.mu.Unlock()

	for _, rp := range procs {
		rp.cancel()
		m.terminateProcGroup(rp)
	}

	cancelled := len(procs)
	for _, st := range []string{"running", "queued", "awaiting_approval"} {
		tasks, err := m.store.ListTasks(st, 500)
		if err != nil {
			continue
		}
		for _, t := range tasks {
			_ = m.store.DecideApproval(t.TaskID, "denied", "stop-all")
			if err := m.store.UpdateTaskStatus(t.TaskID, "cancelled", "stopped by stop-all"); err == nil {
				_ = m.store.AppendTaskEvent(t.TaskID, "cancelled", map[string]any{"reason": "stop-all"})
				cancelled++
			}
		}
	}
	if err := m.Close(); err != nil {
		return cancelled, err
	}
	return cancelled, nil
}
