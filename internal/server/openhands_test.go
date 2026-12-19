package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/duzun/agy-orch/internal/config"
	"github.com/duzun/agy-orch/internal/openhands"
	"github.com/duzun/agy-orch/internal/policy"
	"github.com/duzun/agy-orch/internal/registry"
	"github.com/duzun/agy-orch/internal/state"
	"github.com/duzun/agy-orch/internal/worker"
)

type ohSrvMock struct {
	*httptest.Server
	mu        sync.Mutex
	starts    int32
	interrupt int32
	status    string
	healthOK  bool
}

func newOHSrvMock(t *testing.T, status string) *ohSrvMock {
	t.Helper()
	s := &ohSrvMock{status: status, healthOK: true}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/health":
			if !s.healthOK {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
		case r.Method == http.MethodPost && r.URL.Path == "/api/conversations":
			atomic.AddInt32(&s.starts, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "conv-srv-1", "execution_status": "idle"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/conversations/conv-srv-1":
			s.mu.Lock()
			status := s.status
			s.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "conv-srv-1", "execution_status": status})
		case r.Method == http.MethodGet && r.URL.Path == "/api/conversations/conv-srv-1/agent_final_response":
			_ = json.NewEncoder(w).Encode(map[string]any{"response": "srv done"})
		case r.Method == http.MethodPost && r.URL.Path == "/api/conversations/conv-srv-1/interrupt":
			atomic.AddInt32(&s.interrupt, 1)
			w.WriteHeader(http.StatusAccepted)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

type ohSrvEnv struct {
	ts   *httptest.Server
	tok  string
	ws   string
	st   *state.Store
	mock *ohSrvMock
	mgr  *worker.Manager
}

func newOHSrvEnv(t *testing.T, status string) *ohSrvEnv {
	t.Helper()
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "allowed")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(tmp, "api-key.txt")
	if err := os.WriteFile(keyFile, []byte("test-oh-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mock := newOHSrvMock(t, status)

	nodeCfg := config.DefaultNodeConfig()
	nodeCfg.NodeID = "node-a"
	nodeCfg.StateDB = filepath.Join(tmp, "state.db")
	nodeCfg.RuntimeDir = filepath.Join(tmp, "runtime")
	nodeCfg.AllowedPaths = []string{tmp}
	nodeCfg.DeniedPaths = []string{"/etc", filepath.Join(tmp, ".ssh")}
	nodeCfg.OpenHands = config.OpenHandsConfig{
		Enabled:      true,
		BaseURL:      mock.URL,
		APIKeyFile:   keyFile,
		PollInterval: "500ms",
	}

	bundle := &config.Bundle{
		LocalToken:   "test-secret-token-1234567890abcdef",
		Node:         nodeCfg,
		Capabilities: config.DefaultCapabilitiesConfig(),
	}
	st, err := state.Open(nodeCfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	pol := policy.New(nodeCfg.NodeID, nodeCfg.MaxHops, nodeCfg.AllowedPaths, nodeCfg.DeniedPaths, nodeCfg.ApprovalRequired)
	reg := registry.New(bundle.Capabilities.Capabilities, 30*time.Second)
	mgr := worker.New(nodeCfg, st, pol, reg)
	ohClient, err := openhands.NewClient(nodeCfg.OpenHands)
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetOpenHandsClient(ohClient)
	// Wire the health probe so openhands capabilities report available=true.
	// The mock /health can be toggled off to exercise probe failure.
	reg.SetHandlerProbe("openhands", func(ctx context.Context) error {
		if !mock.healthOK {
			return errors.New("mock openhands server down")
		}
		return ohClient.Probe(ctx)
	})

	srv := New(bundle, st, pol, reg, mgr, nil)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &ohSrvEnv{ts: ts, tok: bundle.LocalToken, ws: ws, st: st, mock: mock, mgr: mgr}
}

func decodeTaskResp(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	var env map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		t.Fatal(err)
	}
	task, _ := env["task"].(map[string]any)
	return task
}

func taskStatus(t *testing.T, env *ohSrvEnv, taskID string) string {
	t.Helper()
	task, err := env.st.GetTask(taskID)
	if err != nil {
		t.Fatal(err)
	}
	return task.Status
}

func waitTerminal(t *testing.T, env *ohSrvEnv, taskID string, timeout time.Duration) *state.Task {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		task, err := env.st.GetTask(taskID)
		if err == nil {
			switch task.Status {
			case "completed", "failed", "cancelled", "timed_out", "rejected":
				return task
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("task %s did not reach terminal status within %s", taskID, timeout)
	return nil
}

func TestOpenHandsSubmitAutoDispatchCompletes(t *testing.T) {
	env := newOHSrvEnv(t, "finished")
	env.mock.mu.Lock()
	env.mock.status = "finished"
	env.mock.mu.Unlock()

	body := map[string]any{
		"capability": "openhands.analyze",
		"context": map[string]any{
			"workspace": env.ws,
			"prompt":    "analyze the repo",
		},
	}
	resp := doReq(t, env.ts, env.tok, http.MethodPost, "/v1/tasks", body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for auto-dispatched openhands.analyze, got %d", resp.StatusCode)
	}
	task := decodeTaskResp(t, resp)
	taskID, _ := task["task_id"].(string)
	if taskID == "" {
		t.Fatalf("expected task_id in response: %v", task)
	}

	got := waitTerminal(t, env, taskID, 15*time.Second)
	if got.Status != "completed" {
		t.Fatalf("expected completed, got %q (error_text=%q)", got.Status, got.ErrorText)
	}
	if got.ConversationID != "conv-srv-1" {
		t.Fatalf("expected conversation_id persisted, got %q", got.ConversationID)
	}
	var res map[string]any
	_ = json.Unmarshal(got.Result, &res)
	if res["response_text"] != "srv done" {
		t.Fatalf("expected response_text in result, got %v", res)
	}
}

func TestOpenHandsImplementRequiresApprovalThenCompletes(t *testing.T) {
	env := newOHSrvEnv(t, "finished")
	env.mock.mu.Lock()
	env.mock.status = "finished"
	env.mock.mu.Unlock()

	body := map[string]any{
		"capability": "openhands.implement",
		"context": map[string]any{
			"workspace": env.ws,
			"prompt":    "implement the feature",
		},
	}
	resp := doReq(t, env.ts, env.tok, http.MethodPost, "/v1/tasks", body)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 awaiting_approval for openhands.implement, got %d", resp.StatusCode)
	}
	task := decodeTaskResp(t, resp)
	taskID, _ := task["task_id"].(string)
	if taskID == "" || task["status"] != "awaiting_approval" {
		t.Fatalf("expected awaiting_approval task: %v", task)
	}

	// Approval dispatches the task.
	approveResp := doReq(t, env.ts, env.tok, http.MethodPost, "/v1/tasks/"+taskID+"/approve", map[string]any{"decision": "approved"})
	if approveResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on approve, got %d", approveResp.StatusCode)
	}

	got := waitTerminal(t, env, taskID, 15*time.Second)
	if got.Status != "completed" {
		t.Fatalf("expected completed after approval, got %q (error_text=%q)", got.Status, got.ErrorText)
	}
}

func TestOpenHandsCancelInterruptsConversation(t *testing.T) {
	env := newOHSrvEnv(t, "running")

	body := map[string]any{
		"capability": "openhands.analyze",
		"context": map[string]any{
			"workspace": env.ws,
			"prompt":    "long running analysis",
		},
	}
	resp := doReq(t, env.ts, env.tok, http.MethodPost, "/v1/tasks", body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", resp.StatusCode)
	}
	task := decodeTaskResp(t, resp)
	taskID, _ := task["task_id"].(string)

	// Wait until the worker registered the conversation id on the task.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cur, err := env.st.GetTask(taskID); err == nil && cur.ConversationID != "" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	cancelResp := doReq(t, env.ts, env.tok, http.MethodPost, "/v1/tasks/"+taskID+"/cancel", nil)
	if cancelResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on cancel, got %d", cancelResp.StatusCode)
	}

	got := waitTerminal(t, env, taskID, 15*time.Second)
	if got.Status != "cancelled" {
		t.Fatalf("expected cancelled, got %q (error_text=%q)", got.Status, got.ErrorText)
	}
	if atomic.LoadInt32(&env.mock.interrupt) == 0 {
		t.Fatal("expected /interrupt to be called on cancel")
	}
}

func TestOpenHandsSubmitPolicyPrechecks(t *testing.T) {
	env := newOHSrvEnv(t, "running")

	cases := []struct {
		name       string
		capability string
		context    map[string]any
		wantStatus int
	}{
		{
			name:       "missing workspace",
			capability: "openhands.analyze",
			context:    map[string]any{"prompt": "x"},
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "denied path",
			capability: "openhands.analyze",
			context:    map[string]any{"workspace": "/etc", "prompt": "x"},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "outside allowed paths",
			capability: "openhands.analyze",
			context:    map[string]any{"workspace": "/nonexistent-dir-xyz", "prompt": "x"},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "bad conversation id format",
			capability: "openhands.analyze",
			context:    map[string]any{"workspace": env.ws, "prompt": "x", "conversation_id": "../evil"},
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "automation missing id",
			capability: "openhands.automation",
			context:    map[string]any{},
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "automation bad id",
			capability: "openhands.automation",
			context:    map[string]any{"automation_id": "../evil"},
			wantStatus: http.StatusBadRequest,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := doReq(t, env.ts, env.tok, http.MethodPost, "/v1/tasks", map[string]any{
				"capability": tc.capability,
				"context":    tc.context,
			})
			defer resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("expected %d, got %d", tc.wantStatus, resp.StatusCode)
			}
		})
	}

	// No conversation should have been started for any rejected submission.
	if atomic.LoadInt32(&env.mock.starts) != 0 {
		t.Fatalf("expected no conversation starts, got %d", env.mock.starts)
	}
}

func TestOpenHandsCapabilitiesUnavailableWhenProbeMissing(t *testing.T) {
	// A registry without the openhands probe must report available=false.
	tmp := t.TempDir()
	nodeCfg := config.DefaultNodeConfig()
	nodeCfg.NodeID = "node-a"
	nodeCfg.StateDB = filepath.Join(tmp, "state.db")
	nodeCfg.RuntimeDir = filepath.Join(tmp, "runtime")
	// OpenHands disabled: no client, no probe.
	st, err := state.Open(nodeCfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pol := policy.New(nodeCfg.NodeID, nodeCfg.MaxHops, nodeCfg.AllowedPaths, nodeCfg.DeniedPaths, nodeCfg.ApprovalRequired)
	bundle := &config.Bundle{LocalToken: "x", Node: nodeCfg, Capabilities: config.DefaultCapabilitiesConfig()}
	reg := registry.New(bundle.Capabilities.Capabilities, 30*time.Second)
	mgr := worker.New(nodeCfg, st, pol, reg)
	srv := New(bundle, st, pol, reg, mgr, nil)

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	r, err := http.NewRequest(http.MethodGet, ts.URL+"/v1/capabilities", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+bundle.LocalToken)
	httpResp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer httpResp.Body.Close()
	var env struct {
		Capabilities []struct {
			Name      string `json:"name"`
			Available bool   `json:"available"`
			Detail    string `json:"detail"`
		} `json:"capabilities"`
	}
	if err := json.NewDecoder(httpResp.Body).Decode(&env); err != nil {
		t.Fatal(err)
	}
	for _, c := range env.Capabilities {
		if len(c.Name) > 10 && c.Name[:10] == "openhands." {
			if c.Available {
				t.Fatalf("expected %s unavailable without probe, got %+v", c.Name, c)
			}
			if c.Detail != "openhands disabled in node.yaml" {
				t.Fatalf("expected fail-closed detail, got %+v", c)
			}
		}
	}
}

func TestOpenHandsHealthSummary(t *testing.T) {
	env := newOHSrvEnv(t, "running")
	r, err := http.NewRequest(http.MethodGet, env.ts.URL+"/v1/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+env.tok)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var health map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&health); err != nil {
		t.Fatal(err)
	}
	oh, ok := health["openhands"].(map[string]any)
	if !ok || oh["enabled"] != true {
		t.Fatalf("expected openhands health summary, got %v", health["openhands"])
	}
	if _, hasKey := oh["api_key"]; hasKey {
		t.Fatal("health summary must never expose API keys")
	}
}
