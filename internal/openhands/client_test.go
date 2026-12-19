package openhands

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/duzun/agy-orch/internal/config"
)

const testKey = "test-session-key-abc123"

func writeKeyFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "api-key.txt")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newTestClient(t *testing.T, srv *httptest.Server, keyFile string) *Client {
	t.Helper()
	c, err := NewClient(config.OpenHandsConfig{
		Enabled:    true,
		BaseURL:    srv.URL,
		APIKeyFile: keyFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestValidateBaseURLPolicy(t *testing.T) {
	for _, ok := range []string{"http://127.0.0.1:8000", "http://localhost:8000", "http://[::1]:8000", "https://example.com"} {
		if _, err := ValidateBaseURL(ok); err != nil {
			t.Fatalf("expected %q valid: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://192.0.2.5:8000", "https://user:pw@example.com", "ftp://127.0.0.1", "http://127.0.0.1:8000/x?y=1", ""} {
		if _, err := ValidateBaseURL(bad); err == nil {
			t.Fatalf("expected %q rejected", bad)
		}
	}
}

func TestNewClientPollIntervalValidation(t *testing.T) {
	if _, err := NewClient(config.OpenHandsConfig{BaseURL: "http://127.0.0.1:8000", PollInterval: "10ms"}); err == nil {
		t.Fatal("expected poll_interval < 500ms rejected")
	}
	c, err := NewClient(config.OpenHandsConfig{BaseURL: "http://127.0.0.1:8000"})
	if err != nil {
		t.Fatal(err)
	}
	if c.PollPeriod() != 3*time.Second {
		t.Fatalf("expected default poll period 3s, got %v", c.PollPeriod())
	}
	if c.BaseURL() != "http://127.0.0.1:8000" {
		t.Fatalf("unexpected base url %q", c.BaseURL())
	}
}

func TestHealthSendsAuthHeader(t *testing.T) {
	var gotKey string
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("X-Session-API-Key")
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	keyFile := writeKeyFile(t, testKey+"\n")
	c := newTestClient(t, srv, keyFile)
	if err := c.Health(context.Background()); err != nil {
		t.Fatalf("Health: %v", err)
	}
	if gotKey != testKey {
		t.Fatalf("expected X-Session-API-Key %q, got %q", testKey, gotKey)
	}
	if gotPath != "/health" {
		t.Fatalf("expected /health, got %q", gotPath)
	}
}

func TestAPIKeyFileMtimeCachedReload(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("X-Session-API-Key"))
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "api-key.txt")
	if err := os.WriteFile(keyPath, []byte("key-one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := newTestClient(t, srv, keyPath)

	if err := c.Health(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Health(context.Background()); err != nil {
		t.Fatal(err)
	}
	if seen[0] != "key-one" || seen[1] != "key-one" {
		t.Fatalf("expected cached key-one, got %v", seen)
	}

	// Rotate the key with a distinct mtime; the client must pick it up without restart.
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(keyPath, []byte("key-two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(keyPath, future, future); err != nil {
		t.Fatal(err)
	}
	if err := c.Health(context.Background()); err != nil {
		t.Fatal(err)
	}
	if seen[len(seen)-1] != "key-two" {
		t.Fatalf("expected rotated key-two to be picked up, got %v", seen)
	}
}

func TestAPIKeyMissingAndEnvFallback(t *testing.T) {
	c, err := NewClient(config.OpenHandsConfig{BaseURL: "http://127.0.0.1:8000", APIKeyFile: filepath.Join(t.TempDir(), "missing.txt")})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Health(context.Background()); err == nil || !strings.Contains(err.Error(), "api key file") {
		t.Fatalf("expected missing key file error, got %v", err)
	}

	t.Setenv(EnvAPIKey, "env-key-1")
	t.Setenv(EnvAPIKeyFallback, "env-key-2")
	c2, err := NewClient(config.OpenHandsConfig{BaseURL: "http://127.0.0.1:8000"})
	if err != nil {
		t.Fatal(err)
	}
	key, err := c2.apiKey()
	if err != nil || key != "env-key-1" {
		t.Fatalf("expected env key fallback, got %q %v", key, err)
	}
}

func TestNeverLogSecretsInErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid api key"}`))
	}))
	defer srv.Close()

	c := newTestClient(t, srv, writeKeyFile(t, testKey))
	err := c.Health(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), testKey) {
		t.Fatalf("error must not contain the API key: %v", err)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 401 || !apiErr.IsFatal() {
		t.Fatalf("unexpected API error: %v", err)
	}
}

func TestResolveAgentProfileID(t *testing.T) {
	var profileCalls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/agent-profiles" {
			atomic.AddInt32(&profileCalls, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"profiles": []map[string]any{
					{"id": "11111111-2222-3333-4444-555555555555", "name": "profile-one", "agent_kind": "openhands"},
					{"id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "name": "profile-two", "agent_kind": "openhands"},
				},
				"active_agent_profile_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	c := newTestClient(t, srv, writeKeyFile(t, testKey))
	id, name, err := c.ResolveAgentProfileID(context.Background(), "profile-one")
	if err != nil || id != "11111111-2222-3333-4444-555555555555" || name != "profile-one" {
		t.Fatalf("unexpected resolution: %q %q %v", id, name, err)
	}
	// Second resolution is cached; no extra HTTP call.
	if _, _, err := c.ResolveAgentProfileID(context.Background(), "profile-one"); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(&profileCalls) != 1 {
		t.Fatalf("expected cached profile resolution, got %d calls", profileCalls)
	}
	// Direct UUID passthrough.
	id, _, err = c.ResolveAgentProfileID(context.Background(), "11111111-2222-3333-4444-555555555555")
	if err != nil || id != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("expected UUID passthrough, got %q %v", id, err)
	}
	// Unknown explicit profile name must return an error (never silently fall back).
	if _, _, err := c.ResolveAgentProfileID(context.Background(), "unknown-profile"); err == nil {
		t.Fatal("expected unknown profile name to return an error")
	}
}

func TestLargeFinalResponseNotTruncated(t *testing.T) {
	largeText := strings.Repeat("x", 16*1024) // > 4 KiB
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/conversations/conv-big/agent_final_response" {
			_ = json.NewEncoder(w).Encode(map[string]any{"response": largeText})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	c := newTestClient(t, srv, writeKeyFile(t, testKey))
	got, err := c.GetFinalResponse(context.Background(), "conv-big")
	if err != nil {
		t.Fatalf("GetFinalResponse large payload: %v", err)
	}
	if len(got) != len(largeText) || got != largeText {
		t.Fatalf("expected %d-byte response intact, got %d bytes", len(largeText), len(got))
	}
}

func TestStartGetResumeFinalInterruptConversation(t *testing.T) {
	var (
		startBody    map[string]any
		eventBody    map[string]any
		interruptHit int32
		statuses     = []string{"idle", "running", "finished"}
		pollCount    int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/conversations":
			_ = json.NewDecoder(r.Body).Decode(&startBody)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "conv-123", "execution_status": "idle"})
		case r.Method == http.MethodPost && r.URL.Path == "/api/conversations/conv-123/events":
			_ = json.NewDecoder(r.Body).Decode(&eventBody)
			w.WriteHeader(http.StatusAccepted)
		case r.Method == http.MethodGet && r.URL.Path == "/api/conversations/conv-123":
			status := statuses[len(statuses)-1]
			if pollCount < len(statuses) {
				status = statuses[pollCount]
			}
			pollCount++
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "conv-123", "execution_status": status})
		case r.Method == http.MethodGet && r.URL.Path == "/api/conversations/conv-123/agent_final_response":
			_ = json.NewEncoder(w).Encode(map[string]any{"response": "all done"})
		case r.Method == http.MethodPost && r.URL.Path == "/api/conversations/conv-123/interrupt":
			atomic.AddInt32(&interruptHit, 1)
			w.WriteHeader(http.StatusAccepted)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := newTestClient(t, srv, writeKeyFile(t, testKey))
	ctx := context.Background()

	info, err := c.StartConversation(ctx, StartConversationRequest{
		Workspace:      LocalWorkspace{WorkingDir: "/abs/workspace"},
		AgentProfileID: "11111111-2222-3333-4444-555555555555",
		InitialMessage: &SendMessageRequest{
			Role:    "user",
			Content: []TextContent{{Type: "text", Text: "do the thing"}},
			Run:     true,
		},
		Tags: map[string]string{"orch_task_id": "tsk_1"},
	})
	if err != nil {
		t.Fatalf("StartConversation: %v", err)
	}
	if info.ID != "conv-123" {
		t.Fatalf("unexpected conversation id %q", info.ID)
	}
	if startBody["agent_profile_id"] != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("unexpected start body: %v", startBody)
	}
	ws, _ := startBody["workspace"].(map[string]any)
	if ws == nil || ws["working_dir"] != "/abs/workspace" {
		t.Fatalf("unexpected workspace in start body: %v", startBody)
	}
	initMsg, _ := startBody["initial_message"].(map[string]any)
	if initMsg == nil || initMsg["run"] != true {
		t.Fatalf("expected initial_message.run=true: %v", startBody)
	}

	if err := c.SendMessage(ctx, "conv-123", SendMessageRequest{
		Role:    "user",
		Content: []TextContent{{Type: "text", Text: "follow-up"}},
		Run:     true,
	}); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	if eventBody == nil || eventBody["run"] != true {
		t.Fatalf("unexpected event body: %v", eventBody)
	}

	got, err := c.GetConversation(ctx, "conv-123")
	if err != nil || got.ExecutionStatus != "idle" {
		t.Fatalf("GetConversation: %v %+v", err, got)
	}
	got, err = c.GetConversation(ctx, "conv-123")
	if err != nil || got.ExecutionStatus != "running" {
		t.Fatalf("GetConversation running: %v %+v", err, got)
	}
	got, err = c.GetConversation(ctx, "conv-123")
	if err != nil || got.ExecutionStatus != "finished" {
		t.Fatalf("GetConversation finished: %v %+v", err, got)
	}

	resp, err := c.GetFinalResponse(ctx, "conv-123")
	if err != nil || resp != "all done" {
		t.Fatalf("GetFinalResponse: %q %v", resp, err)
	}

	if err := c.InterruptConversation(ctx, "conv-123"); err != nil {
		t.Fatalf("InterruptConversation: %v", err)
	}
	if atomic.LoadInt32(&interruptHit) != 1 {
		t.Fatal("expected /interrupt to be called")
	}
}

func TestInterruptFallsBackToPause(t *testing.T) {
	var pauseHit int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/conversations/conv-9/interrupt":
			w.WriteHeader(http.StatusNotFound)
		case "/api/conversations/conv-9/pause":
			atomic.AddInt32(&pauseHit, 1)
			w.WriteHeader(http.StatusAccepted)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := newTestClient(t, srv, writeKeyFile(t, testKey))
	if err := c.InterruptConversation(context.Background(), "conv-9"); err != nil {
		t.Fatalf("InterruptConversation fallback: %v", err)
	}
	if atomic.LoadInt32(&pauseHit) != 1 {
		t.Fatal("expected /pause fallback to be called")
	}
}

func TestGetLastErrorExtraction(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/conversations/conv-err/events/search" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"events": []map[string]any{
					{"kind": "ActionEvent", "source": "agent"},
					{"kind": "ConversationErrorEvent", "error": map[string]any{"code": "LLMAuthenticationError", "message": "You must provide an API key"}},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	c := newTestClient(t, srv, writeKeyFile(t, testKey))
	detail, err := c.GetLastError(context.Background(), "conv-err")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(detail, "LLMAuthenticationError") || !strings.Contains(detail, "You must provide an API key") {
		t.Fatalf("unexpected error detail %q", detail)
	}
}

func TestHTTPErrorStatusHandling(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"starting up"}`))
		case "/api/conversations/nope":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := newTestClient(t, srv, writeKeyFile(t, testKey))
	err := c.Health(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 503 || apiErr.IsFatal() {
		t.Fatalf("expected transient 503 APIError, got %v", err)
	}
	if !strings.Contains(err.Error(), "starting up") {
		t.Fatalf("expected error message extraction, got %v", err)
	}
	_, err = c.GetConversation(context.Background(), "nope")
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 404 || !apiErr.IsFatal() {
		t.Fatalf("expected fatal 404 APIError, got %v", err)
	}
}

func TestAutomationDispatchRunLookupCancel(t *testing.T) {
	var cancelBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/automation/v1/auto-1/dispatch":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "run-42", "status": "PENDING"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/automation/v1/auto-1/runs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"runs": []map[string]any{
					{"id": "run-41", "status": "COMPLETED"},
					{"id": "run-42", "status": "RUNNING"},
				},
				"total": 2,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/automation/v1/runs/run-42/cancel":
			_ = json.NewDecoder(r.Body).Decode(&cancelBody)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "CANCELLED"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := newTestClient(t, srv, writeKeyFile(t, testKey))
	ctx := context.Background()
	run, err := c.DispatchAutomation(ctx, "auto-1")
	if err != nil || run.ID != "run-42" || run.AutomationID != "auto-1" {
		t.Fatalf("DispatchAutomation: %+v %v", run, err)
	}
	latest, err := c.GetAutomationRun(ctx, "auto-1", "run-42")
	if err != nil || latest.Status != "RUNNING" {
		t.Fatalf("GetAutomationRun: %+v %v", latest, err)
	}
	if _, err := c.GetAutomationRun(ctx, "auto-1", "missing"); err == nil {
		t.Fatal("expected not-found for missing run")
	}
	if err := c.CancelAutomationRun(ctx, "run-42"); err != nil {
		t.Fatalf("CancelAutomationRun: %v", err)
	}
	_ = cancelBody
}

func TestCancelAutomationRunAlreadyFinishedIsNoop(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	c := newTestClient(t, srv, writeKeyFile(t, testKey))
	if err := c.CancelAutomationRun(context.Background(), "run-done"); err != nil {
		t.Fatalf("expected 404 cancel to be a no-op, got %v", err)
	}
}

func TestStartConversationValidatesWorkspace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("server must not be called for invalid workspace")
	}))
	defer srv.Close()
	c := newTestClient(t, srv, writeKeyFile(t, testKey))
	if _, err := c.StartConversation(context.Background(), StartConversationRequest{
		Workspace: LocalWorkspace{WorkingDir: "relative/path"},
	}); err == nil {
		t.Fatal("expected relative workspace rejected")
	}
	if _, err := c.StartConversation(context.Background(), StartConversationRequest{}); err == nil {
		t.Fatal("expected empty workspace rejected")
	}
}
