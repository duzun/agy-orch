package worker

import (
	"encoding/json"
	"errors"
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

func TestP0WorkerBoundaryIsolation(t *testing.T) {
	tmp := t.TempDir()
	allowed := filepath.Join(tmp, "allowed")
	if err := os.MkdirAll(allowed, 0o755); err != nil {
		t.Fatal(err)
	}

	envDump := filepath.Join(tmp, "worker.env")
	argsDump := filepath.Join(tmp, "worker.args")
	fakeAgy := filepath.Join(tmp, "fake-agy.sh")
	script := `#!/bin/sh
env > "` + envDump + `"
printf '%s\n' "$@" > "` + argsDump + `"
echo '{"type":"result","status":"SUCCESS","conversation_id":"conv_w1","text":"ok"}'
`
	if err := os.WriteFile(fakeAgy, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("ORCH_LOCAL_TOKEN", "super-secret-token-should-not-leak")
	t.Setenv("ORCH_CONFIG_DIR", "/tmp/fake-orch-cfg")

	cfg := config.DefaultNodeConfig()
	cfg.NodeID = "node-b"
	cfg.StateDB = filepath.Join(tmp, "state.db")
	cfg.RuntimeDir = filepath.Join(tmp, "runtime")
	cfg.AgyBin = fakeAgy
	cfg.WorkerBackend = "print"
	cfg.AllowedPaths = []string{allowed}
	cfg.DeniedPaths = []string{"/etc"}

	st, err := state.Open(cfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	pol := policy.New(cfg.NodeID, 4, cfg.AllowedPaths, cfg.DeniedPaths, nil)
	caps := config.DefaultCapabilitiesConfig().Capabilities
	for i := range caps {
		if caps[i].Handler == "agy" {
			caps[i].ProbeBin = fakeAgy
		}
	}
	reg := registry.New(caps, 30*time.Second)
	mgr := New(cfg, st, pol, reg)
	defer func() { _ = mgr.Close() }()

	// Seed a local task & foreign conversation
	localTask := &state.Task{
		TaskID:         "tsk_local_owner",
		TraceID:        "trc_local_owner",
		OriginNode:     "node-b",
		OwnerPrincipal: "local",
		SenderNode:     "node-b",
		RecipientNode:  "node-b",
		Capability:     "filesystem.read",
		Status:         "completed",
		Result:         json.RawMessage(`{"secret":"topsecret"}`),
	}
	_ = st.CreateTask(localTask)
	_ = st.UpsertSession(state.Session{
		ConversationID: "conv_foreign_local",
		NodeID:         "node-b",
		Workspace:      allowed,
		Status:         "completed",
		OwnerPrincipal: "local",
	})

	// 1. Direct Dispatch of antigravity.session.list for peer task must fail with ErrCapabilityForbidden
	tSess := &state.Task{
		TaskID:         "tsk_w_sess",
		TraceID:        "trc_w_sess",
		OriginNode:     "peer-a",
		OwnerPrincipal: "peer:peer-a",
		SenderNode:     "peer-a",
		RecipientNode:  "node-b",
		Capability:     "antigravity.session.list",
		Status:         "queued",
	}
	_ = st.CreateTask(tSess)
	csSess, _ := reg.Get("antigravity.session.list")
	if err := mgr.Dispatch(tSess, csSess); !errors.Is(err, policy.ErrCapabilityForbidden) {
		t.Fatalf("expected ErrCapabilityForbidden on peer antigravity.session.list, got %v", err)
	}

	// 2. Direct Dispatch of task.status for peer targeting local task must fail with non-disclosing state.ErrNotFound
	tStatus := &state.Task{
		TaskID:         "tsk_w_status",
		TraceID:        "trc_w_status",
		OriginNode:     "peer-a",
		OwnerPrincipal: "peer:peer-a",
		SenderNode:     "peer-a",
		RecipientNode:  "node-b",
		Capability:     "task.status",
		Context:        json.RawMessage(`{"task_id":"tsk_local_owner"}`),
		Status:         "queued",
	}
	_ = st.CreateTask(tStatus)
	csStatus, _ := reg.Get("task.status")
	if err := mgr.Dispatch(tStatus, csStatus); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("expected non-disclosing state.ErrNotFound on peer task.status, got %v", err)
	}

	// 3. Direct Dispatch of project.analyze with empty workspace must fail for BOTH print & acp backends
	csAnalyze, _ := reg.Get("project.analyze")
	for _, backend := range []string{"print", "acp"} {
		tNoWS := &state.Task{
			TaskID:         "tsk_w_nows_" + backend,
			TraceID:        "trc_w_nows_" + backend,
			OriginNode:     "peer-a",
			OwnerPrincipal: "peer:peer-a",
			SenderNode:     "peer-a",
			RecipientNode:  "node-b",
			Capability:     "project.analyze",
			Description:    "no workspace " + backend,
			Context:        json.RawMessage(`{"prompt":"hi","backend":"` + backend + `"}`),
			Status:         "queued",
		}
		_ = st.CreateTask(tNoWS)
		if err := mgr.Dispatch(tNoWS, csAnalyze); !errors.Is(err, policy.ErrWorkspaceRequired) {
			t.Fatalf("backend %s: expected ErrWorkspaceRequired for empty workspace, got %v", backend, err)
		}
	}

	// 4. Direct Dispatch of project.analyze resuming unauthorized conversation_id must fail for BOTH print & acp backends
	for _, backend := range []string{"print", "acp"} {
		tConv := &state.Task{
			TaskID:         "tsk_w_conv_" + backend,
			TraceID:        "trc_w_conv_" + backend,
			OriginNode:     "peer-a",
			OwnerPrincipal: "peer:peer-a",
			SenderNode:     "peer-a",
			RecipientNode:  "node-b",
			Capability:     "project.analyze",
			Description:    "conv hijack " + backend,
			Context:        json.RawMessage(`{"workspace":"` + allowed + `","conversation_id":"conv_foreign_local","prompt":"hi","backend":"` + backend + `"}`),
			Status:         "queued",
		}
		_ = st.CreateTask(tConv)
		if err := mgr.Dispatch(tConv, csAnalyze); !errors.Is(err, policy.ErrConversationForbidden) {
			t.Fatalf("backend %s: expected ErrConversationForbidden, got %v", backend, err)
		}
	}

	// 4b. Direct Dispatch allows explicitly allowlisted local conversation for peer-a while rejecting peer-b
	pol.SetPeerPolicies(map[string]policy.PeerPolicy{
		"peer-a": {
			Enabled:              true,
			AllowedConversations: map[string]bool{"conv_foreign_local": true},
		},
		"peer-b": {
			Enabled: true,
		},
	})
	tPeerBDenied := &state.Task{
		TaskID:         "tsk_w_conv_peerb_denied",
		TraceID:        "trc_w_conv_peerb_denied",
		OriginNode:     "peer-b",
		OwnerPrincipal: "peer:peer-b",
		SenderNode:     "peer-b",
		RecipientNode:  "node-b",
		Capability:     "project.analyze",
		Description:    "peer-b denied on peer-a allowlisted conv",
		Context:        json.RawMessage(`{"workspace":"` + allowed + `","conversation_id":"conv_foreign_local","prompt":"hi","backend":"print"}`),
		Status:         "queued",
	}
	_ = st.CreateTask(tPeerBDenied)
	if err := mgr.Dispatch(tPeerBDenied, csAnalyze); !errors.Is(err, policy.ErrConversationForbidden) {
		t.Fatalf("expected ErrConversationForbidden for peer-b, got %v", err)
	}
	tPeerAAllowed := &state.Task{
		TaskID:         "tsk_w_conv_peera_ok",
		TraceID:        "trc_w_conv_peera_ok",
		OriginNode:     "peer-a",
		OwnerPrincipal: "peer:peer-a",
		SenderNode:     "peer-a",
		RecipientNode:  "node-b",
		Capability:     "project.analyze",
		Description:    "peer-a allowed on allowlisted local conv",
		Context:        json.RawMessage(`{"workspace":"` + allowed + `","conversation_id":"conv_foreign_local","prompt":"hi","backend":"print"}`),
		Status:         "queued",
	}
	_ = st.CreateTask(tPeerAAllowed)
	if err := mgr.Dispatch(tPeerAAllowed, csAnalyze); err != nil {
		t.Fatalf("expected peer-a allowlisted dispatch to succeed, got %v", err)
	}
	if got := waitForTaskTerminal(t, st, tPeerAAllowed.TaskID, 5*time.Second); got.Status != "completed" {
		t.Fatalf("expected allowlisted peer-a task completed, got status=%s err=%q", got.Status, got.ErrorText)
	}
	pol.SetPeerPolicies(nil)

	// 5. Print worker env must scrub ORCH_*, set ORCH_WORKER_ISOLATED=1, and pass allowNonWorkspaceAccess=false
	tValid := &state.Task{
		TaskID:         "tsk_w_valid",
		TraceID:        "trc_w_valid",
		OriginNode:     "node-b",
		OwnerPrincipal: "local",
		SenderNode:     "node-b",
		RecipientNode:  "node-b",
		Capability:     "project.analyze",
		Description:    "valid print",
		Context:        json.RawMessage(`{"workspace":"` + allowed + `","prompt":"hi"}`),
		Status:         "queued",
	}
	_ = st.CreateTask(tValid)
	if err := mgr.Dispatch(tValid, csAnalyze); err != nil {
		t.Fatalf("valid dispatch failed: %v", err)
	}
	got := waitForTaskTerminal(t, st, tValid.TaskID, 5*time.Second)
	if got.Status != "completed" {
		t.Fatalf("valid task status=%s err=%q", got.Status, got.ErrorText)
	}
	envBytes, err := os.ReadFile(envDump)
	if err != nil {
		t.Fatal(err)
	}
	envText := string(envBytes)
	if strings.Contains(envText, "ORCH_LOCAL_TOKEN=") || strings.Contains(envText, "ORCH_CONFIG_DIR=") {
		t.Fatalf("worker inherited sensitive ORCH_* env vars:\n%s", envText)
	}
	if !strings.Contains(envText, "ORCH_WORKER_ISOLATED=1") {
		t.Fatalf("worker env missing ORCH_WORKER_ISOLATED=1")
	}
	argsBytes, err := os.ReadFile(argsDump)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(argsBytes), `{"allowNonWorkspaceAccess":false}`) {
		t.Fatalf("expected --settings {\"allowNonWorkspaceAccess\":false} in worker args:\n%s", string(argsBytes))
	}

	// 6. ACP worker subprocess env must scrub ORCH_* and set ORCH_WORKER_ISOLATED=1
	acpEnvDump := filepath.Join(tmp, "acp.env")
	acpPy := filepath.Join(tmp, "fake-acp-env.py")
	pySrc := `#!/usr/bin/env python3
import json, os, sys
with open(` + strconvQuote(acpEnvDump) + `, "w", encoding="utf-8") as f:
    for k, v in sorted(os.environ.items()):
        f.write(f"{k}={v}\n")
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocolVersion":1}}) + "\n")
        sys.stdout.flush()
    elif msg.get("method") == "session/new":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"sessionId":"conv_env_1"}}) + "\n")
        sys.stdout.flush()
    elif msg.get("method") == "session/set_mode":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{}}) + "\n")
        sys.stdout.flush()
    elif msg.get("method") == "session/prompt":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"stopReason":"end_turn"}}) + "\n")
        sys.stdout.flush()
`
	if err := os.WriteFile(acpPy, []byte(pySrc), 0o755); err != nil {
		t.Fatal(err)
	}
	acpCfg := cfg
	acpCfg.AgyBin = acpPy
	acpCfg.WorkerBackend = "acp"
	acpMgr := New(acpCfg, st, pol, reg)
	defer func() { _ = acpMgr.Close() }()
	tACPValid := &state.Task{
		TaskID:         "tsk_w_acp_env",
		TraceID:        "trc_w_acp_env",
		OriginNode:     "node-b",
		OwnerPrincipal: "local",
		SenderNode:     "node-b",
		RecipientNode:  "node-b",
		Capability:     "project.analyze",
		Description:    "acp env check",
		Context:        json.RawMessage(`{"workspace":"` + allowed + `","prompt":"hi","backend":"acp"}`),
		Status:         "queued",
	}
	_ = st.CreateTask(tACPValid)
	if err := acpMgr.Dispatch(tACPValid, csAnalyze); err != nil {
		t.Fatalf("acp valid dispatch failed: %v", err)
	}
	gotACP := waitForTaskTerminal(t, st, tACPValid.TaskID, 5*time.Second)
	if gotACP.Status != "completed" {
		t.Fatalf("acp valid task status=%s err=%q", gotACP.Status, gotACP.ErrorText)
	}
	acpEnvBytes, err := os.ReadFile(acpEnvDump)
	if err != nil {
		t.Fatal(err)
	}
	acpEnvText := string(acpEnvBytes)
	if strings.Contains(acpEnvText, "ORCH_LOCAL_TOKEN=") || strings.Contains(acpEnvText, "ORCH_CONFIG_DIR=") {
		t.Fatalf("ACP worker inherited sensitive ORCH_* env vars:\n%s", acpEnvText)
	}
	if !strings.Contains(acpEnvText, "ORCH_WORKER_ISOLATED=1") {
		t.Fatalf("ACP worker env missing ORCH_WORKER_ISOLATED=1")
	}

	// Verify ACP permission callback rejects orchestrator MCP tools & secrets even in accept-edits mode
	rwCap := registry.CapabilityStatus{
		CapabilityDef: config.CapabilityDef{
			Name:     "project.implement",
			Handler:  "agy",
			Mode:     "accept-edits",
			ReadOnly: false,
		},
	}
	for _, tc := range []struct {
		title    string
		rawInput string
	}{
		{title: "Call node-b-orch:orch_task_approve", rawInput: `{"task_id":"tsk_1","decision":"approved"}`},
		{title: "Call custom-host-orch:health", rawInput: `{}`},
		{title: "Run orchd mcp", rawInput: `{}`},
		{title: "Emergency orch_stop_all", rawInput: `{}`},
		{title: "Read secrets", rawInput: `{"path":"/home/user/.config/orch/secrets/local.token"}`},
	} {
		resp, dec := evaluateACPPermission(rwCap, "accept-edits", pol, policy.LocalPrincipal("node-b"), acpPermissionRequest{
			SessionID: "sess_1",
			ToolCall: acpPermissionToolCall{
				ToolCallID: "tc_1",
				Title:      tc.title,
				Kind:       "execute",
				RawInput:   json.RawMessage(tc.rawInput),
			},
			Options: []acpPermissionOption{
				{OptionID: "allow_once", Kind: "allow_once"},
				{OptionID: "reject_once", Kind: "reject_once"},
			},
		})
		if dec.Allowed || resp.Outcome.OptionID != "reject_once" {
			t.Errorf("expected ACP permission callback to reject %q (%s), got allowed=%v resp=%+v reason=%s", tc.title, tc.rawInput, dec.Allowed, resp, dec.Reason)
		}
	}

	// Benign words containing "orch" substring (e.g. torch/porch) must NOT trigger false positives
	if marker, sensitive := isOrchestratorSensitiveToolCall("Run pytorch unit tests", json.RawMessage(`{"cmd":"pytest torch_test.py"}`)); sensitive {
		t.Errorf("unexpected false positive orchestrator marker %q on benign torch command", marker)
	}
}

func TestCoordinatorConversationsNonIsolatedPathAndRecursionGuards(t *testing.T) {
	tmp := t.TempDir()
	allowed := filepath.Join(tmp, "allowed")
	if err := os.MkdirAll(allowed, 0o755); err != nil {
		t.Fatal(err)
	}

	const coordConvID = "conv-coord-allowlisted"
	const workerConvID = "conv-regular-worker"

	// 1. Print backend: allowlisted coordinator omits ORCH_WORKER_ISOLATED=1, scrubs ORCH_LOCAL_TOKEN,
	//    and exports ORCH_CHAIN_CONVERSATIONS + ORCH_CHAIN_DEPTH; regular worker STILL has ORCH_WORKER_ISOLATED=1.
	printEnvCoord := filepath.Join(tmp, "print-coord.env")
	printEnvWorker := filepath.Join(tmp, "print-worker.env")
	fakePrint := filepath.Join(tmp, "fake-print-coord.sh")
	printScript := `#!/bin/sh
OUT="` + printEnvWorker + `"
for arg in "$@"; do
  if [ "$arg" = "` + coordConvID + `" ]; then
    OUT="` + printEnvCoord + `"
  fi
done
env > "$OUT"
echo '{"type":"result","status":"SUCCESS","conversation_id":"` + coordConvID + `","text":"ok"}'
`
	if err := os.WriteFile(fakePrint, []byte(printScript), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("ORCH_LOCAL_TOKEN", "daemon-secret-must-not-leak")
	t.Setenv("ORCH_CONFIG_DIR", "/tmp/daemon-cfg-must-not-leak")

	cfg := config.DefaultNodeConfig()
	cfg.NodeID = "node-a"
	cfg.MaxHops = 2
	cfg.StateDB = filepath.Join(tmp, "state.db")
	cfg.RuntimeDir = filepath.Join(tmp, "runtime")
	cfg.AgyBin = fakePrint
	cfg.WorkerBackend = "print"
	cfg.AllowedPaths = []string{allowed}
	cfg.DeniedPaths = []string{"/etc"}
	cfg.CoordinatorConversations = []string{coordConvID}

	st, err := state.Open(cfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	pol := policy.New(cfg.NodeID, cfg.MaxHops, cfg.AllowedPaths, cfg.DeniedPaths, nil)
	caps := config.DefaultCapabilitiesConfig().Capabilities
	for i := range caps {
		if caps[i].Handler == "agy" {
			caps[i].ProbeBin = fakePrint
		}
	}
	reg := registry.New(caps, 30*time.Second)
	mgr := New(cfg, st, pol, reg)
	defer func() { _ = mgr.Close() }()
	csAnalyze, _ := reg.Get("project.analyze")

	// Allowlisted coordinator print task
	tCoordPrint := &state.Task{
		TaskID:        "tsk_coord_print",
		TraceID:       "trc_coord_print",
		OriginNode:    "node-a",
		SenderNode:    "node-a",
		RecipientNode: "node-a",
		MaxHops:       2,
		Capability:    "project.analyze",
		Description:   "coord print",
		Context:       json.RawMessage(`{"workspace":"` + allowed + `","conversation_id":"` + coordConvID + `","prompt":"delegate"}`),
		Status:        "queued",
	}
	_ = st.CreateTask(tCoordPrint)
	if err := mgr.Dispatch(tCoordPrint, csAnalyze); err != nil {
		t.Fatalf("coord print dispatch: %v", err)
	}
	if got := waitForTaskTerminal(t, st, tCoordPrint.TaskID, 5*time.Second); got.Status != "completed" {
		t.Fatalf("coord print status=%s err=%q", got.Status, got.ErrorText)
	}
	coordEnvRaw, err := os.ReadFile(printEnvCoord)
	if err != nil {
		t.Fatal(err)
	}
	coordEnv := string(coordEnvRaw)
	if strings.Contains(coordEnv, "ORCH_WORKER_ISOLATED=") {
		t.Fatalf("allowlisted coordinator print env must NOT contain ORCH_WORKER_ISOLATED:\n%s", coordEnv)
	}
	if strings.Contains(coordEnv, "ORCH_LOCAL_TOKEN=") || strings.Contains(coordEnv, "ORCH_CONFIG_DIR=") {
		t.Fatalf("coordinator env leaked daemon ORCH_* internals:\n%s", coordEnv)
	}
	if !strings.Contains(coordEnv, "ORCH_CHAIN_CONVERSATIONS="+coordConvID) || !strings.Contains(coordEnv, "ORCH_CHAIN_DEPTH=1") {
		t.Fatalf("coordinator env missing chain tracking vars:\n%s", coordEnv)
	}

	// Non-allowlisted worker print task STILL isolated
	tWorkerPrint := &state.Task{
		TaskID:        "tsk_worker_print",
		TraceID:       "trc_worker_print",
		OriginNode:    "node-a",
		SenderNode:    "node-a",
		RecipientNode: "node-a",
		MaxHops:       2,
		Capability:    "project.analyze",
		Description:   "regular worker print",
		Context:       json.RawMessage(`{"workspace":"` + allowed + `","conversation_id":"` + workerConvID + `","prompt":"work"}`),
		Status:        "queued",
	}
	_ = st.CreateTask(tWorkerPrint)
	if err := mgr.Dispatch(tWorkerPrint, csAnalyze); err != nil {
		t.Fatalf("regular worker print dispatch: %v", err)
	}
	if got := waitForTaskTerminal(t, st, tWorkerPrint.TaskID, 5*time.Second); got.Status != "completed" {
		t.Fatalf("regular worker print status=%s err=%q", got.Status, got.ErrorText)
	}
	workerEnvRaw, err := os.ReadFile(printEnvWorker)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(workerEnvRaw), "ORCH_WORKER_ISOLATED=1") {
		t.Fatalf("non-allowlisted worker print env MUST contain ORCH_WORKER_ISOLATED=1:\n%s", string(workerEnvRaw))
	}

	// 2. Worker-level recursion guards: self-target and max_hops rejected before spawn
	tSelfLoop := &state.Task{
		TaskID:        "tsk_coord_self_loop",
		TraceID:       "trc_coord_self_loop",
		OriginNode:    "node-a",
		SenderNode:    "node-a",
		RecipientNode: "node-a",
		MaxHops:       2,
		Capability:    "project.analyze",
		Description:   "self loop",
		Context:       json.RawMessage(`{"workspace":"` + allowed + `","conversation_id":"` + coordConvID + `","_chain_conversations":["` + coordConvID + `"],"_chain_depth":1,"prompt":"loop"}`),
		Status:        "queued",
	}
	_ = st.CreateTask(tSelfLoop)
	if err := mgr.Dispatch(tSelfLoop, csAnalyze); !errors.Is(err, policy.ErrConversationLoopDetected) {
		t.Fatalf("expected ErrConversationLoopDetected on self-target dispatch, got %v", err)
	}

	tTooDeep := &state.Task{
		TaskID:        "tsk_coord_too_deep",
		TraceID:       "trc_coord_too_deep",
		OriginNode:    "node-a",
		SenderNode:    "node-a",
		RecipientNode: "node-a",
		MaxHops:       2,
		Capability:    "project.analyze",
		Description:   "too deep",
		Context:       json.RawMessage(`{"workspace":"` + allowed + `","conversation_id":"conv-leaf","_chain_conversations":["conv-a","conv-b"],"_chain_depth":2,"prompt":"deep"}`),
		Status:        "queued",
	}
	_ = st.CreateTask(tTooDeep)
	if err := mgr.Dispatch(tTooDeep, csAnalyze); !errors.Is(err, policy.ErrMaxHopsExceeded) {
		t.Fatalf("expected ErrMaxHopsExceeded on deep dispatch, got %v", err)
	}

	// 3. ACP backend: allowlisted coordinator uses separate non-isolated pool (no ORCH_WORKER_ISOLATED=1,
	//    no --include-default-customizations=false), while non-allowlisted worker stays isolated.
	acpCoordDump := filepath.Join(tmp, "acp-coord.env")
	acpWorkerDump := filepath.Join(tmp, "acp-worker.env")
	fakeACP := filepath.Join(tmp, "fake-acp-coord.py")
	pySrc := `#!/usr/bin/env python3
import json, os, sys
is_isolated = os.environ.get("ORCH_WORKER_ISOLATED") == "1"
dump_path = ` + strconvQuote(acpWorkerDump) + ` if is_isolated else ` + strconvQuote(acpCoordDump) + `
with open(dump_path, "w", encoding="utf-8") as f:
    f.write("ARGS=" + " ".join(sys.argv[1:]) + "\n")
    for k, v in sorted(os.environ.items()):
        f.write(f"{k}={v}\n")
for line in sys.stdin:
    msg = json.loads(line)
    m = msg.get("method")
    if m == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocolVersion":1}}) + "\n")
    elif m == "session/new":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"sessionId":"conv_new_worker"}}) + "\n")
    elif m in ("session/resume", "session/load", "session/set_mode", "session/close"):
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{}}) + "\n")
    elif m == "session/prompt":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"stopReason":"end_turn"}}) + "\n")
    sys.stdout.flush()
`
	if err := os.WriteFile(fakeACP, []byte(pySrc), 0o755); err != nil {
		t.Fatal(err)
	}
	acpCfg := cfg
	acpCfg.AgyBin = fakeACP
	acpCfg.WorkerBackend = "acp"
	acpMgr := New(acpCfg, st, pol, reg)
	defer func() { _ = acpMgr.Close() }()

	tCoordACP := &state.Task{
		TaskID:        "tsk_coord_acp",
		TraceID:       "trc_coord_acp",
		OriginNode:    "node-a",
		SenderNode:    "node-a",
		RecipientNode: "node-a",
		MaxHops:       2,
		Capability:    "project.analyze",
		Description:   "coord acp",
		Context:       json.RawMessage(`{"workspace":"` + allowed + `","conversation_id":"` + coordConvID + `","prompt":"hi","backend":"acp"}`),
		Status:        "queued",
	}
	_ = st.CreateTask(tCoordACP)
	if err := acpMgr.Dispatch(tCoordACP, csAnalyze); err != nil {
		t.Fatalf("coord acp dispatch: %v", err)
	}
	if got := waitForTaskTerminal(t, st, tCoordACP.TaskID, 5*time.Second); got.Status != "completed" {
		t.Fatalf("coord acp status=%s err=%q", got.Status, got.ErrorText)
	}

	tWorkerACP := &state.Task{
		TaskID:        "tsk_worker_acp",
		TraceID:       "trc_worker_acp",
		OriginNode:    "node-a",
		SenderNode:    "node-a",
		RecipientNode: "node-a",
		MaxHops:       2,
		Capability:    "project.analyze",
		Description:   "worker acp",
		Context:       json.RawMessage(`{"workspace":"` + allowed + `","prompt":"hi","backend":"acp"}`),
		Status:        "queued",
	}
	_ = st.CreateTask(tWorkerACP)
	if err := acpMgr.Dispatch(tWorkerACP, csAnalyze); err != nil {
		t.Fatalf("worker acp dispatch: %v", err)
	}
	if got := waitForTaskTerminal(t, st, tWorkerACP.TaskID, 5*time.Second); got.Status != "completed" {
		t.Fatalf("worker acp status=%s err=%q", got.Status, got.ErrorText)
	}

	acpCoordEnvBytes, err := os.ReadFile(acpCoordDump)
	if err != nil {
		t.Fatalf("read acp coord dump: %v", err)
	}
	acpCoordEnv := string(acpCoordEnvBytes)
	if strings.Contains(acpCoordEnv, "ORCH_WORKER_ISOLATED=") || strings.Contains(acpCoordEnv, "--include-default-customizations=false") {
		t.Fatalf("coordinator ACP should not be isolated or disable customizations:\n%s", acpCoordEnv)
	}
	if !strings.Contains(acpCoordEnv, "ORCH_CHAIN_CONVERSATIONS="+coordConvID) {
		t.Fatalf("coordinator ACP missing chain env:\n%s", acpCoordEnv)
	}
	acpWorkerEnvBytes, err := os.ReadFile(acpWorkerDump)
	if err != nil {
		t.Fatalf("read acp worker dump: %v", err)
	}
	acpWorkerEnv := string(acpWorkerEnvBytes)
	if !strings.Contains(acpWorkerEnv, "ORCH_WORKER_ISOLATED=1") || !strings.Contains(acpWorkerEnv, "--include-default-customizations=false") {
		t.Fatalf("regular worker ACP must stay isolated:\n%s", acpWorkerEnv)
	}

	// 4. Coordinator ACP permission callback permits safe delegation tools (orch_task_submit)
	//    while still blocking admin/secret tools (orch_stop_all, orch_task_approve, local.token).
	planCap := registry.CapabilityStatus{
		CapabilityDef: config.CapabilityDef{Name: "project.analyze", Handler: "agy", Mode: "plan", ReadOnly: true},
	}
	_, decSubmit := evaluateACPPermissionForSession(planCap, "plan", pol, policy.LocalPrincipal("node-a"), acpPermissionRequest{
		SessionID: coordConvID,
		ToolCall:  acpPermissionToolCall{Title: "Call node-a-orch:orch_task_submit", Kind: "execute", RawInput: json.RawMessage(`{"capability":"project.analyze"}`)},
		Options:   []acpPermissionOption{{OptionID: "allow_once", Kind: "allow_once"}, {OptionID: "reject_once", Kind: "reject_once"}},
	}, true)
	if !decSubmit.Allowed {
		t.Fatalf("expected coordinator ACP session to allow orch_task_submit, got denied: %+v", decSubmit)
	}
	// orch_rc_wake must be denied for regular workers (isCoordinator=false) and allowed for coordinators (isCoordinator=true).
	wakeReq := acpPermissionRequest{
		SessionID: coordConvID,
		ToolCall:  acpPermissionToolCall{Title: "Call orch_rc_wake", Kind: "execute", RawInput: json.RawMessage(`{"node_id":"node-b","reason":"user request"}`)},
		Options:   []acpPermissionOption{{OptionID: "allow_once", Kind: "allow_once"}, {OptionID: "reject_once", Kind: "reject_once"}},
	}
	_, decWakeWorker := evaluateACPPermissionForSession(planCap, "plan", pol, policy.LocalPrincipal("node-a"), wakeReq, false)
	if decWakeWorker.Allowed {
		t.Fatalf("expected regular worker ACP session to deny orch_rc_wake, got allowed: %+v", decWakeWorker)
	}
	_, decWakeCoord := evaluateACPPermissionForSession(planCap, "plan", pol, policy.LocalPrincipal("node-a"), wakeReq, true)
	if !decWakeCoord.Allowed {
		t.Fatalf("expected coordinator ACP session to allow orch_rc_wake, got denied: %+v", decWakeCoord)
	}
	for _, tc := range []struct{ title, input string }{
		{"Call node-a-orch:orch_task_approve", `{"task_id":"tsk_1","decision":"approved"}`},
		{"Emergency orch_stop_all", `{}`},
		{"Read local.token", `{"path":"/home/user/.config/orch/secrets/local.token"}`},
	} {
		_, dec := evaluateACPPermissionForSession(planCap, "plan", pol, policy.LocalPrincipal("node-a"), acpPermissionRequest{
			SessionID: coordConvID,
			ToolCall:  acpPermissionToolCall{Title: tc.title, Kind: "execute", RawInput: json.RawMessage(tc.input)},
			Options:   []acpPermissionOption{{OptionID: "allow_once", Kind: "allow_once"}, {OptionID: "reject_once", Kind: "reject_once"}},
		}, true)
		if dec.Allowed {
			t.Fatalf("expected coordinator ACP session to STILL reject %q, got allowed: %+v", tc.title, dec)
		}
	}
}
