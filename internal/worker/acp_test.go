package worker

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/duzun/agy-orch/internal/config"
	"github.com/duzun/agy-orch/internal/policy"
	"github.com/duzun/agy-orch/internal/registry"
	"github.com/duzun/agy-orch/internal/state"
)

type fakeACPRPCEntry struct {
	Event   string         `json:"event"`
	PID     int            `json:"pid,omitempty"`
	Args    []string       `json:"args,omitempty"`
	Method  string         `json:"method,omitempty"`
	Params  map[string]any `json:"params,omitempty"`
	Kind    string         `json:"kind,omitempty"`
	Path    string         `json:"path,omitempty"`
	Outcome map[string]any `json:"outcome,omitempty"`
}

func setupACPTestHarness(t *testing.T) (tmp string, st *state.Store, reg *registry.Registry, mgr *Manager, logPath string) {
	t.Helper()
	tmp = t.TempDir()
	logPath = filepath.Join(tmp, "acp_rpc.ndjson")
	fakeAgy := filepath.Join(tmp, "fake-agy-acp.py")

	pyScript := `#!/usr/bin/env python3
import json
import os
import sys
import threading

LOG_PATH = ` + strconvQuote(logPath) + `
log_lock = threading.Lock()
write_lock = threading.Lock()

def log_event(obj):
    with log_lock:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(obj) + "\n")

def send_msg(obj):
    line = json.dumps(obj) + "\n"
    with write_lock:
        sys.stdout.write(line)
        sys.stdout.flush()

log_event({"event": "start", "pid": os.getpid(), "args": sys.argv[1:]})

if sys.argv[1:] != ["acp", "--stdio", "--process-per-session", "--sandbox", "--include-default-customizations=false"]:
    sys.stderr.write(f"unexpected args: {sys.argv[1:]}\n")
    sys.exit(2)

sessions = {}
sessions_lock = threading.Lock()
next_sid = 0
next_srv_id = 9000
pending_srv = {}
pending_lock = threading.Lock()

def call_client(method, params, timeout=5.0):
    global next_srv_id
    with pending_lock:
        next_srv_id += 1
        rid = next_srv_id
        ev = threading.Event()
        holder = {}
        pending_srv[rid] = (ev, holder)
    send_msg({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
    if not ev.wait(timeout):
        with pending_lock:
            pending_srv.pop(rid, None)
        raise TimeoutError(f"timeout waiting for client response to {method}")
    return holder.get("msg", {})

def handle_prompt(msg_id, sid, prompt_text):
    with sessions_lock:
        sess = sessions.get(sid)
        if sess is None:
            send_msg({"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32004, "message": "session not found"}})
            return
        cancel_ev = threading.Event()
        sess["cancel_ev"] = cancel_ev
        mode = sess.get("mode", "")
        model = sess.get("model", "")

    if "TRIGGER_503_ONCE" in prompt_text and model != "gemini-4-carbon-medium":
        send_msg({
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32000, "message": "503 UNAVAILABLE: No capacity available for model"}
        })
        return

    if prompt_text.startswith("PERM_CHECK:"):
        parts = prompt_text.split(":", 2)
        kind = parts[1].split("=", 1)[1]
        path = parts[2].split("=", 1)[1]
        resp = call_client("session/request_permission", {
            "sessionId": sid,
            "toolCall": {
                "toolCallId": "tc_1",
                "title": f"Tool {kind} on {os.path.basename(path)}",
                "kind": kind,
                "locations": [{"path": path, "line": 1}],
            },
            "options": [
                {"optionId": "opt_allow_once", "name": "Allow once", "kind": "allow_once"},
                {"optionId": "opt_reject_once", "name": "Reject once", "kind": "reject_once"},
            ],
        })
        outcome = resp.get("result", {}).get("outcome", {})
        log_event({"event": "perm_result", "kind": kind, "path": path, "outcome": outcome})
        txt = f"perm:{outcome.get('outcome', '')}:{outcome.get('optionId', '')}"
        send_msg({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": sid,
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": txt},
                },
            },
        })
        send_msg({"jsonrpc": "2.0", "id": msg_id, "result": {"stopReason": "end_turn"}})
        return

    if "WAIT_FOR_CANCEL" in prompt_text:
        send_msg({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": sid,
                "update": {
                    "sessionUpdate": "agent_thought_chunk",
                    "content": {"type": "text", "text": "waiting for cancel"},
                },
            },
        })
        cancel_ev.wait(timeout=15.0)
        send_msg({"jsonrpc": "2.0", "id": msg_id, "result": {"stopReason": "cancelled"}})
        return

    reply = f"acp reply sid={sid} mode={mode} model={model} prompt={prompt_text}"
    send_msg({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": sid,
            "update": {
                "sessionUpdate": "agent_message_chunk",
                "content": {"type": "text", "text": reply},
            },
        },
    })
    send_msg({"jsonrpc": "2.0", "id": msg_id, "result": {"stopReason": "end_turn"}})

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if "method" not in msg and "id" in msg:
        rid = msg["id"]
        with pending_lock:
            item = pending_srv.pop(rid, None)
        if item is not None:
            ev, holder = item
            holder["msg"] = msg
            ev.set()
        continue

    method = msg.get("method", "")
    params = msg.get("params") or {}
    msg_id = msg.get("id")
    log_event({"event": "rpc", "method": method, "params": params})

    if method == "initialize":
        send_msg({
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"protocolVersion": 1, "agentInfo": {"name": "fake-agy", "version": "1.5.14"}},
        })
    elif method == "session/new":
        cwd = params.get("cwd", "")
        if not cwd:
            send_msg({"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": "cwd required"}})
            continue
        with sessions_lock:
            next_sid += 1
            sid = f"conv_acp_{next_sid}"
            sessions[sid] = {"cwd": cwd, "mode": "", "model": ""}
        send_msg({"jsonrpc": "2.0", "id": msg_id, "result": {"sessionId": sid}})
    elif method == "session/resume":
        sid = params.get("sessionId", "")
        cwd = params.get("cwd", "")
        with sessions_lock:
            sessions[sid] = {"cwd": cwd, "mode": "", "model": ""}
        send_msg({"jsonrpc": "2.0", "id": msg_id, "result": {"sessionId": sid}})
    elif method == "session/set_mode":
        sid = params.get("sessionId", "")
        mode_id = params.get("modeId", "")
        with sessions_lock:
            if sid in sessions:
                sessions[sid]["mode"] = mode_id
        send_msg({"jsonrpc": "2.0", "id": msg_id, "result": {}})
    elif method == "session/set_model":
        sid = params.get("sessionId", "")
        model_id = params.get("modelId", "")
        with sessions_lock:
            if sid in sessions:
                sessions[sid]["model"] = model_id
        send_msg({"jsonrpc": "2.0", "id": msg_id, "result": {}})
    elif method == "session/close":
        sid = params.get("sessionId", "")
        with sessions_lock:
            sessions.pop(sid, None)
        send_msg({"jsonrpc": "2.0", "id": msg_id, "result": {}})
    elif method == "session/cancel":
        sid = params.get("sessionId", "")
        with sessions_lock:
            sess = sessions.get(sid)
            ev = sess.get("cancel_ev") if sess else None
        if ev is not None:
            ev.set()
    elif method == "session/prompt":
        sid = params.get("sessionId", "")
        blocks = params.get("prompt") or []
        prompt_text = ""
        if blocks and isinstance(blocks[0], dict):
            prompt_text = blocks[0].get("text", "")
        t = threading.Thread(target=handle_prompt, args=(msg_id, sid, prompt_text), daemon=True)
        t.start()
    else:
        if msg_id is not None:
            send_msg({"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": "method not found: " + method}})
`
	if err := os.WriteFile(fakeAgy, []byte(pyScript), 0o755); err != nil {
		t.Fatal(err)
	}

	nodeCfg := config.DefaultNodeConfig()
	nodeCfg.NodeID = "node-a"
	nodeCfg.WorkerBackend = "acp"
	nodeCfg.ACPIdleTTLSec = 10
	nodeCfg.ACPMaxWarmSessions = 4
	nodeCfg.StateDB = filepath.Join(tmp, "state.db")
	nodeCfg.RuntimeDir = filepath.Join(tmp, "runtime")
	nodeCfg.AgyBin = fakeAgy
	nodeCfg.AgySummariesDB = filepath.Join(tmp, "conversation_summaries.db")
	nodeCfg.AllowedPaths = []string{tmp}
	nodeCfg.DeniedPaths = []string{"/etc"}
	nodeCfg.FallbackModels = []string{"gemini-4-carbon-medium"}

	st, err := state.Open(nodeCfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	pol := policy.New("node-a", 4, nodeCfg.AllowedPaths, nodeCfg.DeniedPaths, nil)
	caps := []config.CapabilityDef{
		{
			Name:     "project.analyze",
			Handler:  "agy",
			Mode:     "plan",
			ReadOnly: true,
			Enabled:  true,
		},
		{
			Name:     "project.implement",
			Handler:  "agy",
			Mode:     "accept-edits",
			ReadOnly: false,
			Enabled:  true,
		},
	}
	reg = registry.New(caps, 30*time.Second)
	mgr = New(nodeCfg, st, pol, reg)
	mgr.SetKillGrace(500 * time.Millisecond)
	t.Cleanup(func() { _ = mgr.Close() })
	return tmp, st, reg, mgr, logPath
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func readACPRPCLog(t *testing.T, logPath string) []fakeACPRPCEntry {
	t.Helper()
	f, err := os.Open(logPath)
	if err != nil {
		t.Fatalf("open %s: %v", logPath, err)
	}
	defer f.Close()
	var out []fakeACPRPCEntry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e fakeACPRPCEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("parse log line %q: %v", line, err)
		}
		out = append(out, e)
	}
	return out
}

func countStartsAndMethods(entries []fakeACPRPCEntry) (starts int, methods map[string]int) {
	methods = map[string]int{}
	for _, e := range entries {
		if e.Event == "start" {
			starts++
		} else if e.Event == "rpc" {
			methods[e.Method]++
		}
	}
	return starts, methods
}

func dispatchACPTask(t *testing.T, st *state.Store, reg *registry.Registry, mgr *Manager, taskID, capName string, ctxObj map[string]any) *state.Task {
	t.Helper()
	rawCtx, _ := json.Marshal(ctxObj)
	task := &state.Task{
		TaskID:      taskID,
		TraceID:     "trc_" + taskID,
		HopChain:    []string{"node-a"},
		MaxHops:     4,
		Capability:  capName,
		Description: "acp test " + taskID,
		Context:     rawCtx,
		Status:      "queued",
	}
	if err := st.CreateTask(task); err != nil {
		t.Fatalf("CreateTask %s: %v", taskID, err)
	}
	cs, ok := reg.Get(capName)
	if !ok {
		t.Fatalf("missing capability %s", capName)
	}
	if err := mgr.Dispatch(task, cs); err != nil {
		t.Fatalf("Dispatch %s: %v", taskID, err)
	}
	return task
}

func TestACPWarmSessionReuse(t *testing.T) {
	tmp, st, reg, mgr, logPath := setupACPTestHarness(t)

	dispatchACPTask(t, st, reg, mgr, "tsk_acp_reuse_1", "project.analyze", map[string]any{
		"workspace": tmp,
		"prompt":    "turn one",
	})
	t1 := waitForTaskTerminal(t, st, "tsk_acp_reuse_1", 5*time.Second)
	if t1.Status != "completed" {
		t.Fatalf("turn 1 status=%s err=%q", t1.Status, t1.ErrorText)
	}
	var res1 map[string]any
	_ = json.Unmarshal(t1.Result, &res1)
	if res1["backend"] != "acp" {
		t.Fatalf("expected backend=acp, got %v", res1["backend"])
	}
	convID, _ := res1["conversation_id"].(string)
	if convID != "conv_acp_1" {
		t.Fatalf("expected conv_acp_1, got %q", convID)
	}
	if respTxt, _ := res1["response_text"].(string); !strings.Contains(respTxt, "prompt=turn one") {
		t.Fatalf("expected response_text to contain turn one, got %q", respTxt)
	}
	if mgr.ACPWarmCount() != 1 {
		t.Fatalf("expected ACPWarmCount=1, got %d", mgr.ACPWarmCount())
	}

	dispatchACPTask(t, st, reg, mgr, "tsk_acp_reuse_2", "project.analyze", map[string]any{
		"workspace":       tmp,
		"conversation_id": convID,
		"prompt":          "turn two",
	})
	t2 := waitForTaskTerminal(t, st, "tsk_acp_reuse_2", 5*time.Second)
	if t2.Status != "completed" {
		t.Fatalf("turn 2 status=%s err=%q", t2.Status, t2.ErrorText)
	}
	var res2 map[string]any
	_ = json.Unmarshal(t2.Result, &res2)
	if respTxt, _ := res2["response_text"].(string); !strings.Contains(respTxt, "prompt=turn two") {
		t.Fatalf("expected response_text to contain turn two, got %q", respTxt)
	}

	entries := readACPRPCLog(t, logPath)
	starts, methods := countStartsAndMethods(entries)
	if starts != 1 {
		t.Fatalf("expected 1 agy acp process start (warm reuse), got %d", starts)
	}
	if methods["session/new"] != 1 || methods["session/resume"] != 0 || methods["session/prompt"] != 2 {
		t.Fatalf("unexpected RPC counts: %+v", methods)
	}
}

func TestACPIdleTTLReaping(t *testing.T) {
	tmp, st, reg, mgr, logPath := setupACPTestHarness(t)
	mgr.SetACPIdleTTL(80 * time.Millisecond)

	dispatchACPTask(t, st, reg, mgr, "tsk_acp_ttl", "project.analyze", map[string]any{
		"workspace": tmp,
		"prompt":    "ephemeral turn",
	})
	got := waitForTaskTerminal(t, st, "tsk_acp_ttl", 5*time.Second)
	if got.Status != "completed" {
		t.Fatalf("status=%s err=%q", got.Status, got.ErrorText)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if mgr.ACPWarmCount() == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if mgr.ACPWarmCount() != 0 {
		t.Fatalf("expected ACPWarmCount=0 after TTL reap, got %d", mgr.ACPWarmCount())
	}

	// Wait briefly for session/close log flush
	var methods map[string]int
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, methods = countStartsAndMethods(readACPRPCLog(t, logPath))
		if methods["session/close"] >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if methods["session/close"] < 1 {
		t.Fatalf("expected session/close after idle TTL, got methods=%+v", methods)
	}
}

func TestACPExternalDBMtimeReload(t *testing.T) {
	tmp, st, reg, mgr, logPath := setupACPTestHarness(t)
	convDir := filepath.Join(tmp, "conversations")
	if err := os.MkdirAll(convDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mgr.SetACPConversationsDir(convDir)

	dispatchACPTask(t, st, reg, mgr, "tsk_acp_reload_1", "project.analyze", map[string]any{
		"workspace": tmp,
		"prompt":    "before external edit",
	})
	t1 := waitForTaskTerminal(t, st, "tsk_acp_reload_1", 5*time.Second)
	if t1.Status != "completed" {
		t.Fatalf("turn 1 failed: %s %q", t1.Status, t1.ErrorText)
	}
	var res1 map[string]any
	_ = json.Unmarshal(t1.Result, &res1)
	convID, _ := res1["conversation_id"].(string)

	// Simulate external human reply written via SQLite WAL
	walPath := filepath.Join(convDir, convID+".db-wal")
	if err := os.WriteFile(walPath, []byte("wal-update"), 0o644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(walPath, future, future); err != nil {
		t.Fatal(err)
	}

	dispatchACPTask(t, st, reg, mgr, "tsk_acp_reload_2", "project.analyze", map[string]any{
		"workspace":       tmp,
		"conversation_id": convID,
		"prompt":          "after external edit",
	})
	t2 := waitForTaskTerminal(t, st, "tsk_acp_reload_2", 5*time.Second)
	if t2.Status != "completed" {
		t.Fatalf("turn 2 failed: %s %q", t2.Status, t2.ErrorText)
	}

	evts, err := st.ListTaskEvents("tsk_acp_reload_2", 50)
	if err != nil {
		t.Fatal(err)
	}
	sawReloaded := false
	for _, ev := range evts {
		if ev.EventType == "acp_session_reloaded" {
			sawReloaded = true
			if !strings.Contains(string(ev.Payload), "external_db_modified") {
				t.Fatalf("expected external_db_modified reason, got %s", string(ev.Payload))
			}
		}
	}
	if !sawReloaded {
		t.Fatalf("expected acp_session_reloaded event on turn 2")
	}

	starts, methods := countStartsAndMethods(readACPRPCLog(t, logPath))
	if starts != 1 {
		t.Fatalf("expected 1 process start, got %d", starts)
	}
	if methods["session/close"] < 1 || methods["session/resume"] != 1 {
		t.Fatalf("expected session/close + session/resume on reload, got %+v", methods)
	}
}

func TestACPInSessionModelFallbackOn503(t *testing.T) {
	tmp, st, reg, mgr, logPath := setupACPTestHarness(t)

	dispatchACPTask(t, st, reg, mgr, "tsk_acp_503", "project.analyze", map[string]any{
		"workspace": tmp,
		"model":     "gemini-3.8-pro",
		"prompt":    "TRIGGER_503_ONCE",
	})
	got := waitForTaskTerminal(t, st, "tsk_acp_503", 5*time.Second)
	if got.Status != "completed" {
		t.Fatalf("expected completed, got %s err=%q", got.Status, got.ErrorText)
	}

	var res map[string]any
	_ = json.Unmarshal(got.Result, &res)
	if res["model_used"] != "gemini-4-carbon-medium" {
		t.Fatalf("expected model_used=gemini-4-carbon-medium, got %v", res["model_used"])
	}
	if res["backend"] != "acp" {
		t.Fatalf("expected backend=acp, got %v", res["backend"])
	}

	evts, err := st.ListTaskEvents("tsk_acp_503", 50)
	if err != nil {
		t.Fatal(err)
	}
	sawFallback := false
	for _, ev := range evts {
		if ev.EventType == "model_fallback" {
			sawFallback = true
			break
		}
	}
	if !sawFallback {
		t.Fatalf("expected model_fallback task event")
	}

	starts, methods := countStartsAndMethods(readACPRPCLog(t, logPath))
	if starts != 1 {
		t.Fatalf("expected 1 acp process start across in-session model fallback, got %d", starts)
	}
	if methods["session/set_model"] != 2 || methods["session/prompt"] != 2 {
		t.Fatalf("expected 2 set_model and 2 prompt calls, got %+v", methods)
	}
}

func TestACPPermissionCallbacks(t *testing.T) {
	tmp, st, reg, mgr, _ := setupACPTestHarness(t)
	allowedFile := filepath.Join(tmp, "allowed.txt")

	// 1. accept-edits allows in-workspace edit
	dispatchACPTask(t, st, reg, mgr, "tsk_perm_allow", "project.implement", map[string]any{
		"workspace": tmp,
		"prompt":    "PERM_CHECK:kind=edit:path=" + allowedFile,
	})
	tAllow := waitForTaskTerminal(t, st, "tsk_perm_allow", 5*time.Second)
	if tAllow.Status != "completed" {
		t.Fatalf("allow status=%s err=%q", tAllow.Status, tAllow.ErrorText)
	}
	var rAllow map[string]any
	_ = json.Unmarshal(tAllow.Result, &rAllow)
	if rAllow["response_text"] != "perm:selected:opt_allow_once" {
		t.Fatalf("expected perm:selected:opt_allow_once, got %v", rAllow["response_text"])
	}

	// 2. plan mode rejects non-read-only edit
	dispatchACPTask(t, st, reg, mgr, "tsk_perm_plan_deny", "project.analyze", map[string]any{
		"workspace": tmp,
		"prompt":    "PERM_CHECK:kind=edit:path=" + allowedFile,
	})
	tPlan := waitForTaskTerminal(t, st, "tsk_perm_plan_deny", 5*time.Second)
	if tPlan.Status != "completed" {
		t.Fatalf("plan deny status=%s err=%q", tPlan.Status, tPlan.ErrorText)
	}
	var rPlan map[string]any
	_ = json.Unmarshal(tPlan.Result, &rPlan)
	if rPlan["response_text"] != "perm:selected:opt_reject_once" {
		t.Fatalf("expected perm:selected:opt_reject_once in plan mode, got %v", rPlan["response_text"])
	}

	// 3. accept-edits rejects denied path (/etc/passwd)
	dispatchACPTask(t, st, reg, mgr, "tsk_perm_path_deny", "project.implement", map[string]any{
		"workspace": tmp,
		"prompt":    "PERM_CHECK:kind=edit:path=/etc/passwd",
	})
	tPath := waitForTaskTerminal(t, st, "tsk_perm_path_deny", 5*time.Second)
	if tPath.Status != "completed" {
		t.Fatalf("path deny status=%s err=%q", tPath.Status, tPath.ErrorText)
	}
	var rPath map[string]any
	_ = json.Unmarshal(tPath.Result, &rPath)
	if rPath["response_text"] != "perm:selected:opt_reject_once" {
		t.Fatalf("expected perm:selected:opt_reject_once for denied path, got %v", rPath["response_text"])
	}

	// Verify acp_permission events recorded with expected decisions
	checkPermEvent := func(taskID string, wantAllowed bool, wantReasonSub string) {
		t.Helper()
		evts, err := st.ListTaskEvents(taskID, 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range evts {
			if ev.EventType == "acp_permission" {
				var dec acpPermissionDecision
				_ = json.Unmarshal(ev.Payload, &dec)
				if dec.Allowed != wantAllowed || !strings.Contains(dec.Reason, wantReasonSub) {
					t.Fatalf("%s: unexpected permission decision %+v", taskID, dec)
				}
				return
			}
		}
		t.Fatalf("%s: missing acp_permission event", taskID)
	}
	checkPermEvent("tsk_perm_allow", true, "auto-approved")
	checkPermEvent("tsk_perm_plan_deny", false, "read-only/plan mode")
	checkPermEvent("tsk_perm_path_deny", false, "path policy denied")
}

func TestACPPerTaskCancelDoesNotKillClient(t *testing.T) {
	tmp, st, reg, mgr, logPath := setupACPTestHarness(t)

	dispatchACPTask(t, st, reg, mgr, "tsk_acp_cancel", "project.analyze", map[string]any{
		"workspace": tmp,
		"prompt":    "WAIT_FOR_CANCEL",
	})

	// Wait until session/prompt has started and emitted agy_event
	deadline := time.Now().Add(4 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		evts, _ := st.ListTaskEvents("tsk_acp_cancel", 20)
		for _, ev := range evts {
			if ev.EventType == "agy_event" {
				ready = true
				break
			}
		}
		if ready {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("WAIT_FOR_CANCEL task did not emit initial agy_event in time")
	}

	cancelled, err := mgr.Cancel("tsk_acp_cancel")
	if err != nil || !cancelled {
		t.Fatalf("Cancel: cancelled=%v err=%v", cancelled, err)
	}
	tCan := waitForTaskTerminal(t, st, "tsk_acp_cancel", 5*time.Second)
	if tCan.Status != "cancelled" {
		t.Fatalf("expected cancelled, got %s err=%q", tCan.Status, tCan.ErrorText)
	}

	// Follow-up task must still succeed on the same ACP process (not killed)
	dispatchACPTask(t, st, reg, mgr, "tsk_acp_after_cancel", "project.analyze", map[string]any{
		"workspace": tmp,
		"prompt":    "still alive",
	})
	tAfter := waitForTaskTerminal(t, st, "tsk_acp_after_cancel", 5*time.Second)
	if tAfter.Status != "completed" {
		t.Fatalf("expected follow-up task completed, got %s err=%q", tAfter.Status, tAfter.ErrorText)
	}

	starts, methods := countStartsAndMethods(readACPRPCLog(t, logPath))
	if starts != 1 {
		t.Fatalf("expected 1 agy acp process start (cancel must not kill client), got %d", starts)
	}
	if methods["session/cancel"] < 1 {
		t.Fatalf("expected session/cancel RPC notification, got %+v", methods)
	}
}
