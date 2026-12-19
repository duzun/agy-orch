package worker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/duzun/agy-orch/internal/config"
	"github.com/duzun/agy-orch/internal/openhands"
	"github.com/duzun/agy-orch/internal/policy"
	"github.com/duzun/agy-orch/internal/registry"
	"github.com/duzun/agy-orch/internal/state"
)

type ohTestServer struct {
	*httptest.Server
	mu         sync.Mutex
	startReqs  []map[string]any
	eventReqs  []map[string]any
	statuses   []string
	pollCount  int
	interrupt  int32
	finalResp  string
	lastErr    string
	pinnedStat string
}

func newOHTestServer(t *testing.T, statuses []string, finalResp string) *ohTestServer {
	t.Helper()
	s := &ohTestServer{statuses: statuses, finalResp: finalResp}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/conversations":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			s.mu.Lock()
			s.startReqs = append(s.startReqs, body)
			s.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"conv-oh-1","execution_status":"idle"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/conversations/conv-oh-1/events":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			s.mu.Lock()
			s.eventReqs = append(s.eventReqs, body)
			s.mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
		case r.Method == http.MethodGet && r.URL.Path == "/api/conversations/conv-oh-1":
			s.mu.Lock()
			if s.pinnedStat != "" {
				status := s.pinnedStat
				s.mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{"id": "conv-oh-1", "execution_status": status})
				return
			}
			idx := s.pollCount
			if idx >= len(s.statuses) {
				idx = len(s.statuses) - 1
			}
			s.pollCount++
			status := s.statuses[idx]
			s.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "conv-oh-1", "execution_status": status})
		case r.Method == http.MethodGet && r.URL.Path == "/api/conversations/conv-oh-1/agent_final_response":
			s.mu.Lock()
			resp := s.finalResp
			s.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"response": resp})
		case r.Method == http.MethodGet && r.URL.Path == "/api/conversations/conv-oh-1/events/search":
			s.mu.Lock()
			lastErr := s.lastErr
			s.mu.Unlock()
			errObj := map[string]any{}
			if lastErr != "" {
				errObj = map[string]any{"code": "TestError", "message": lastErr}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"events": []map[string]any{
					{"kind": "ConversationErrorEvent", "error": errObj},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/conversations/conv-oh-1/interrupt":
			atomic.AddInt32(&s.interrupt, 1)
			w.WriteHeader(http.StatusAccepted)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

// pinStatus freezes the conversation status returned by every subsequent poll.
func (s *ohTestServer) pinStatus(status string) {
	s.mu.Lock()
	s.pinnedStat = status
	s.mu.Unlock()
}

type ohWorkerEnv struct {
	mgr  *Manager
	st   *state.Store
	srv  *ohTestServer
	ws   string
	node config.NodeConfig
}

func newOHWorkerEnv(t *testing.T, statuses []string, finalResp string, extraCtx map[string]any) *ohWorkerEnv {
	t.Helper()
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "workspace")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(tmp, "api-key.txt")
	if err := os.WriteFile(keyFile, []byte("test-oh-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := newOHTestServer(t, statuses, finalResp)

	nodeCfg := config.DefaultNodeConfig()
	nodeCfg.NodeID = "node-a"
	nodeCfg.StateDB = filepath.Join(tmp, "state.db")
	nodeCfg.RuntimeDir = filepath.Join(tmp, "runtime")
	nodeCfg.AllowedPaths = []string{tmp}
	nodeCfg.DeniedPaths = []string{"/etc"}
	nodeCfg.DefaultTimeoutSec = 30
	nodeCfg.OpenHands = config.OpenHandsConfig{
		Enabled:      true,
		BaseURL:      srv.URL,
		APIKeyFile:   keyFile,
		PollInterval: "500ms",
	}

	st, err := state.Open(nodeCfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	pol := policy.New(nodeCfg.NodeID, 4, nodeCfg.AllowedPaths, nodeCfg.DeniedPaths, nil)
	capDef := config.CapabilityDef{Name: "openhands.analyze", Handler: "openhands", Mode: "analyze", ReadOnly: true, Enabled: true}
	reg := registry.New([]config.CapabilityDef{capDef}, 30*time.Second)
	mgr := New(nodeCfg, st, pol, reg)
	mgr.SetKillGrace(300 * time.Millisecond)
	ohClient, err := openhands.NewClient(nodeCfg.OpenHands)
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetOpenHandsClient(ohClient)

	ctxMap := map[string]any{"workspace": ws, "prompt": "analyze this"}
	for k, v := range extraCtx {
		ctxMap[k] = v
	}
	ctxRaw, _ := json.Marshal(ctxMap)
	task := &state.Task{
		TaskID:      "tsk_oh_test",
		TraceID:     "trc_oh_test",
		HopChain:    []string{"node-a"},
		MaxHops:     4,
		Capability:  "openhands.analyze",
		Description: "test openhands run",
		Context:     ctxRaw,
		Status:      "queued",
	}
	if err := st.CreateTask(task); err != nil {
		t.Fatal(err)
	}
	cs, _ := reg.Get("openhands.analyze")
	if err := mgr.Dispatch(task, cs); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	return &ohWorkerEnv{mgr: mgr, st: st, srv: srv, ws: ws, node: nodeCfg}
}

func waitTaskStatus(t *testing.T, st *state.Store, taskID string, timeout time.Duration) *state.Task {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		task, err := st.GetTask(taskID)
		if err == nil && task.Status != "" {
			switch task.Status {
			case "completed", "failed", "cancelled", "timed_out", "rejected":
				return task
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("task %s did not reach a terminal status within %s", taskID, timeout)
	return nil
}

func TestOpenHandsHappyPath(t *testing.T) {
	env := newOHWorkerEnv(t, []string{"idle", "running", "finished"}, "analysis complete", nil)

	task := waitTaskStatus(t, env.st, "tsk_oh_test", 10*time.Second)
	if task.Status != "completed" {
		t.Fatalf("expected completed, got %q (error_text=%q)", task.Status, task.ErrorText)
	}
	var res map[string]any
	if err := json.Unmarshal(task.Result, &res); err != nil {
		t.Fatal(err)
	}
	if res["handler"] != "openhands" || res["conversation_id"] != "conv-oh-1" || res["response_text"] != "analysis complete" {
		t.Fatalf("unexpected result: %v", res)
	}
	if res["workspace"] != env.ws {
		t.Fatalf("expected workspace %q in result, got %v", env.ws, res["workspace"])
	}
	if task.ConversationID != "conv-oh-1" {
		t.Fatalf("expected task.conversation_id persisted, got %q", task.ConversationID)
	}

	// Sessions row upserted with terminal status and preserved OwnerPrincipal.
	sess, err := env.st.GetSession("conv-oh-1")
	if err != nil || sess.Status != "completed" || sess.TaskID != "tsk_oh_test" || sess.OwnerPrincipal != "local" {
		t.Fatalf("unexpected session row: %+v %v", sess, err)
	}

	// Start request carried the prompt and orch tags.
	env.srv.mu.Lock()
	defer env.srv.mu.Unlock()
	if len(env.srv.startReqs) != 1 {
		t.Fatalf("expected exactly one conversation start, got %d", len(env.srv.startReqs))
	}
	tags, _ := env.srv.startReqs[0]["tags"].(map[string]any)
	if tags == nil || tags["orchtaskid"] != "tsk_oh_test" || tags["orchnode"] != "node-a" {
		t.Fatalf("expected orchtaskid/orchnode tags, got %v", env.srv.startReqs[0]["tags"])
	}
}

func TestOpenHandsResumeConversation(t *testing.T) {
	env := newOHWorkerEnv(t, []string{"running", "finished"}, "resumed response", map[string]any{
		"conversation_id": "conv-oh-1",
	})

	task := waitTaskStatus(t, env.st, "tsk_oh_test", 10*time.Second)
	if task.Status != "completed" {
		t.Fatalf("expected completed, got %q (error_text=%q)", task.Status, task.ErrorText)
	}
	env.srv.mu.Lock()
	defer env.srv.mu.Unlock()
	if len(env.srv.startReqs) != 0 {
		t.Fatalf("resume must not POST /api/conversations, got %d starts", len(env.srv.startReqs))
	}
	if len(env.srv.eventReqs) != 1 {
		t.Fatalf("expected one POST /events for resume, got %d", len(env.srv.eventReqs))
	}
	if env.srv.eventReqs[0]["run"] != true {
		t.Fatalf("expected run=true on resume message, got %v", env.srv.eventReqs[0])
	}
}

func TestOpenHandsFailureStates(t *testing.T) {
	for _, tc := range []struct {
		name       string
		statuses   []string
		lastErr    string
		wantStatus string
		wantErrHas string
	}{
		{"error", []string{"error"}, "boom from agent", "failed", "boom from agent"},
		{"stuck", []string{"stuck"}, "", "failed", "stuck"},
		{"waiting_for_confirmation", []string{"waiting_for_confirmation"}, "", "failed", "waiting_for_confirmation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newOHWorkerEnv(t, tc.statuses, "", nil)
			env.srv.mu.Lock()
			env.srv.lastErr = tc.lastErr
			env.srv.mu.Unlock()

			task := waitTaskStatus(t, env.st, "tsk_oh_test", 10*time.Second)
			if task.Status != tc.wantStatus {
				t.Fatalf("expected %q, got %q (error_text=%q)", tc.wantStatus, task.Status, task.ErrorText)
			}
			if !strings.Contains(task.ErrorText, tc.wantErrHas) {
				t.Fatalf("expected error_text containing %q, got %q", tc.wantErrHas, task.ErrorText)
			}
		})
	}
}

// waitForActiveProc waits until the task has a registered runningProc whose
// conversation id and cancelFn are attached.
func waitForActiveProc(t *testing.T, mgr *Manager, taskID string) *runningProc {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mgr.mu.Lock()
		rp := mgr.active[taskID]
		mgr.mu.Unlock()
		if rp != nil {
			rp.mu.Lock()
			convID, cancelFn := rp.convID, rp.cancelFn
			rp.mu.Unlock()
			if convID == "conv-oh-1" && cancelFn != nil {
				return rp
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("task %s did not register an active openhands proc", taskID)
	return nil
}

func TestOpenHandsCancelInterrupts(t *testing.T) {
	env := newOHWorkerEnv(t, []string{"running"}, "", nil)
	waitForActiveProc(t, env.mgr, "tsk_oh_test")

	ok, err := env.mgr.Cancel("tsk_oh_test")
	if err != nil || !ok {
		t.Fatalf("Cancel: ok=%v err=%v", ok, err)
	}
	task := waitTaskStatus(t, env.st, "tsk_oh_test", 10*time.Second)
	if task.Status != "cancelled" {
		t.Fatalf("expected cancelled, got %q (error_text=%q)", task.Status, task.ErrorText)
	}
	if atomic.LoadInt32(&env.srv.interrupt) == 0 {
		t.Fatal("expected /interrupt to be called on cancel")
	}
	if env.mgr.ActiveCount() != 0 {
		t.Fatalf("expected active count 0 after cancel, got %d", env.mgr.ActiveCount())
	}
}

func TestOpenHandsTimeout(t *testing.T) {
	// Use a tiny task timeout so the real runCtx deadline fires while the
	// conversation is still pinned to "running".
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "workspace")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(tmp, "api-key.txt")
	if err := os.WriteFile(keyFile, []byte("test-oh-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := newOHTestServer(t, []string{"running"}, "")
	srv.pinStatus("running")

	nodeCfg := config.DefaultNodeConfig()
	nodeCfg.NodeID = "node-a"
	nodeCfg.StateDB = filepath.Join(tmp, "state.db")
	nodeCfg.RuntimeDir = filepath.Join(tmp, "runtime")
	nodeCfg.AllowedPaths = []string{tmp}
	nodeCfg.DeniedPaths = []string{"/etc"}
	nodeCfg.DefaultTimeoutSec = 1 // runCtx deadline fires after ~1s+5s... keep it tight
	nodeCfg.OpenHands = config.OpenHandsConfig{Enabled: true, BaseURL: srv.URL, APIKeyFile: keyFile, PollInterval: "500ms"}

	st, err := state.Open(nodeCfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pol := policy.New(nodeCfg.NodeID, 4, nodeCfg.AllowedPaths, nodeCfg.DeniedPaths, nil)
	capDef := config.CapabilityDef{Name: "openhands.analyze", Handler: "openhands", Mode: "analyze", Enabled: true}
	reg := registry.New([]config.CapabilityDef{capDef}, 30*time.Second)
	mgr := New(nodeCfg, st, pol, reg)
	mgr.SetKillGrace(300 * time.Millisecond)
	ohClient, err := openhands.NewClient(nodeCfg.OpenHands)
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetOpenHandsClient(ohClient)

	ctxRaw, _ := json.Marshal(map[string]any{"workspace": ws, "prompt": "analyze"})
	task := &state.Task{
		TaskID:      "tsk_oh_timeout",
		TraceID:     "trc_oh_timeout",
		HopChain:    []string{"node-a"},
		MaxHops:     4,
		Capability:  "openhands.analyze",
		Description: "timeout test",
		Context:     ctxRaw,
		Constraints: json.RawMessage(`{"timeout_sec":1}`),
		Status:      "queued",
	}
	if err := st.CreateTask(task); err != nil {
		t.Fatal(err)
	}
	cs, _ := reg.Get("openhands.analyze")
	if err := mgr.Dispatch(task, cs); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}

	got := waitTaskStatus(t, st, "tsk_oh_timeout", 15*time.Second)
	if got.Status != "timed_out" {
		t.Fatalf("expected timed_out, got %q (error_text=%q)", got.Status, got.ErrorText)
	}
	if !strings.Contains(got.ErrorText, "timeout") {
		t.Fatalf("expected timeout error text, got %q", got.ErrorText)
	}
	if atomic.LoadInt32(&srv.interrupt) == 0 {
		t.Fatal("expected /interrupt to be called on timeout")
	}
}

func TestOpenHandsPolicyRejectsBadWorkspace(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "workspace")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(tmp, "api-key.txt")
	if err := os.WriteFile(keyFile, []byte("test-oh-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var httpCalls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&httpCalls, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	nodeCfg := config.DefaultNodeConfig()
	nodeCfg.NodeID = "node-a"
	nodeCfg.StateDB = filepath.Join(tmp, "state.db")
	nodeCfg.RuntimeDir = filepath.Join(tmp, "runtime")
	nodeCfg.AllowedPaths = []string{tmp}
	nodeCfg.DeniedPaths = []string{"/etc"}
	nodeCfg.OpenHands = config.OpenHandsConfig{Enabled: true, BaseURL: srv.URL, APIKeyFile: keyFile, PollInterval: "500ms"}

	st, err := state.Open(nodeCfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pol := policy.New(nodeCfg.NodeID, 4, nodeCfg.AllowedPaths, nodeCfg.DeniedPaths, nil)
	capDef := config.CapabilityDef{Name: "openhands.analyze", Handler: "openhands", Mode: "analyze", Enabled: true}
	reg := registry.New([]config.CapabilityDef{capDef}, 30*time.Second)
	mgr := New(nodeCfg, st, pol, reg)
	ohClient, err := openhands.NewClient(nodeCfg.OpenHands)
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetOpenHandsClient(ohClient)

	ctxRaw, _ := json.Marshal(map[string]any{"workspace": "/etc", "prompt": "nope"})
	task := &state.Task{
		TaskID:     "tsk_oh_denied",
		TraceID:    "trc_oh_denied",
		HopChain:   []string{"node-a"},
		MaxHops:    4,
		Capability: "openhands.analyze",
		Context:    ctxRaw,
		Status:     "queued",
	}
	if err := st.CreateTask(task); err != nil {
		t.Fatal(err)
	}
	cs, _ := reg.Get("openhands.analyze")
	if err := mgr.Dispatch(task, cs); err == nil {
		t.Fatal("expected denied workspace to fail dispatch")
	}
	stored, _ := st.GetTask("tsk_oh_denied")
	if stored.Status != "failed" || !strings.Contains(stored.ErrorText, "denied") {
		t.Fatalf("expected failed task with denied error, got %+v", stored)
	}
	if atomic.LoadInt32(&httpCalls) != 0 {
		t.Fatalf("expected no OpenHands HTTP calls for denied workspace, got %d", httpCalls)
	}
}

func TestOpenHandsDispatchFailsWhenDisabled(t *testing.T) {
	tmp := t.TempDir()
	nodeCfg := config.DefaultNodeConfig()
	nodeCfg.NodeID = "node-a"
	nodeCfg.StateDB = filepath.Join(tmp, "state.db")
	nodeCfg.RuntimeDir = filepath.Join(tmp, "runtime")
	// OpenHands intentionally NOT enabled and no client wired.

	st, err := state.Open(nodeCfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pol := policy.New(nodeCfg.NodeID, 4, nodeCfg.AllowedPaths, nodeCfg.DeniedPaths, nil)
	capDef := config.CapabilityDef{Name: "openhands.analyze", Handler: "openhands", Mode: "analyze", Enabled: true}
	reg := registry.New([]config.CapabilityDef{capDef}, 30*time.Second)
	mgr := New(nodeCfg, st, pol, reg)

	task := &state.Task{
		TaskID:     "tsk_oh_disabled",
		TraceID:    "trc_oh_disabled",
		HopChain:   []string{"node-a"},
		MaxHops:    4,
		Capability: "openhands.analyze",
		Context:    json.RawMessage(`{"workspace":"` + tmp + `","prompt":"x"}`),
		Status:     "queued",
	}
	if err := st.CreateTask(task); err != nil {
		t.Fatal(err)
	}
	cs, _ := reg.Get("openhands.analyze")
	if err := mgr.Dispatch(task, cs); err == nil {
		t.Fatal("expected dispatch failure when openhands disabled")
	}
	stored, _ := st.GetTask("tsk_oh_disabled")
	if stored.Status != "failed" || !strings.Contains(stored.ErrorText, "not enabled") {
		t.Fatalf("expected failed task, got %+v", stored)
	}
}

func TestOpenHandsAutomationDispatch(t *testing.T) {
	tmp := t.TempDir()
	keyFile := filepath.Join(tmp, "api-key.txt")
	if err := os.WriteFile(keyFile, []byte("test-oh-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var dispatched, cancelled int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/automation/v1/auto-1/dispatch":
			atomic.AddInt32(&dispatched, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "run-1", "status": "PENDING"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/automation/v1/auto-1/runs":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"runs":  []map[string]any{{"id": "run-1", "status": "COMPLETED"}},
				"total": 1,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/automation/v1/runs/run-1/cancel":
			atomic.AddInt32(&cancelled, 1)
			w.WriteHeader(http.StatusAccepted)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	nodeCfg := config.DefaultNodeConfig()
	nodeCfg.NodeID = "node-a"
	nodeCfg.StateDB = filepath.Join(tmp, "state.db")
	nodeCfg.RuntimeDir = filepath.Join(tmp, "runtime")
	nodeCfg.OpenHands = config.OpenHandsConfig{Enabled: true, BaseURL: srv.URL, APIKeyFile: keyFile, PollInterval: "500ms"}

	st, err := state.Open(nodeCfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pol := policy.New(nodeCfg.NodeID, 4, nodeCfg.AllowedPaths, nodeCfg.DeniedPaths, nil)
	capDef := config.CapabilityDef{Name: "openhands.automation", Handler: "openhands", Mode: "automation", Enabled: true}
	reg := registry.New([]config.CapabilityDef{capDef}, 30*time.Second)
	mgr := New(nodeCfg, st, pol, reg)
	ohClient, err := openhands.NewClient(nodeCfg.OpenHands)
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetOpenHandsClient(ohClient)

	task := &state.Task{
		TaskID:     "tsk_oh_auto",
		TraceID:    "trc_oh_auto",
		HopChain:   []string{"node-a"},
		MaxHops:    4,
		Capability: "openhands.automation",
		Context:    json.RawMessage(`{"automation_id":"auto-1"}`),
		Status:     "queued",
	}
	if err := st.CreateTask(task); err != nil {
		t.Fatal(err)
	}
	cs, _ := reg.Get("openhands.automation")
	if err := mgr.Dispatch(task, cs); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}

	got := waitTaskStatus(t, st, "tsk_oh_auto", 10*time.Second)
	if got.Status != "completed" {
		t.Fatalf("expected completed, got %q (error_text=%q)", got.Status, got.ErrorText)
	}
	if atomic.LoadInt32(&dispatched) != 1 {
		t.Fatalf("expected one dispatch, got %d", dispatched)
	}
	var res map[string]any
	_ = json.Unmarshal(got.Result, &res)
	if res["automation_id"] != "auto-1" || res["run_id"] != "run-1" || res["run_status"] != "COMPLETED" {
		t.Fatalf("unexpected automation result: %v", res)
	}
}

func TestOpenHandsAutomationRejectsBadID(t *testing.T) {
	tmp := t.TempDir()
	nodeCfg := config.DefaultNodeConfig()
	nodeCfg.NodeID = "node-a"
	nodeCfg.StateDB = filepath.Join(tmp, "state.db")
	nodeCfg.RuntimeDir = filepath.Join(tmp, "runtime")
	nodeCfg.OpenHands = config.OpenHandsConfig{Enabled: true, BaseURL: "http://127.0.0.1:1", APIKeyFile: filepath.Join(tmp, "k.txt")}

	st, err := state.Open(nodeCfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pol := policy.New(nodeCfg.NodeID, 4, nodeCfg.AllowedPaths, nodeCfg.DeniedPaths, nil)
	capDef := config.CapabilityDef{Name: "openhands.automation", Handler: "openhands", Mode: "automation", Enabled: true}
	reg := registry.New([]config.CapabilityDef{capDef}, 30*time.Second)
	mgr := New(nodeCfg, st, pol, reg)
	ohClient, err := openhands.NewClient(config.OpenHandsConfig{Enabled: true, BaseURL: "http://127.0.0.1:1", APIKeyFile: filepath.Join(tmp, "k.txt")})
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetOpenHandsClient(ohClient)

	for _, bad := range []string{"", "../escape", "has/slash"} {
		task := &state.Task{
			TaskID:     "tsk_oh_bad_" + strings.ReplaceAll(bad, "/", "_"),
			TraceID:    "trc",
			HopChain:   []string{"node-a"},
			MaxHops:    4,
			Capability: "openhands.automation",
			Context:    json.RawMessage(`{"automation_id":"` + bad + `"}`),
			Status:     "queued",
		}
		if err := st.CreateTask(task); err != nil {
			t.Fatal(err)
		}
		cs, _ := reg.Get("openhands.automation")
		if err := mgr.Dispatch(task, cs); err == nil {
			t.Fatalf("expected bad automation_id %q rejected", bad)
		}
	}
	_ = context.Background()
}
