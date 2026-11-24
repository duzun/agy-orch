package worker

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agy-orch/internal/config"
	"agy-orch/internal/policy"
	"agy-orch/internal/registry"
	"agy-orch/internal/state"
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
