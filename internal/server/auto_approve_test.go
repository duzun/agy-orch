package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/duzun/agy-orch/internal/config"
	"github.com/duzun/agy-orch/internal/peer"
	"github.com/duzun/agy-orch/internal/policy"
	"github.com/duzun/agy-orch/internal/registry"
	"github.com/duzun/agy-orch/internal/state"
	"github.com/duzun/agy-orch/internal/worker"
)

func TestLocalAutoApproveSkipsAwaitingApprovalAndAudits(t *testing.T) {
	tmp := t.TempDir()
	allowed := filepath.Join(tmp, "allowed")
	if err := os.MkdirAll(allowed, 0o755); err != nil {
		t.Fatal(err)
	}

	nodeCfg := config.DefaultNodeConfig()
	nodeCfg.NodeID = "node-a"
	nodeCfg.StateDB = filepath.Join(tmp, "state.db")
	nodeCfg.RuntimeDir = filepath.Join(tmp, "runtime")
	nodeCfg.AllowedPaths = []string{allowed}
	nodeCfg.DeniedPaths = []string{"/etc"}
	bundle := &config.Bundle{
		LocalToken:   "test-local-auto-approve-token-0123456789",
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
	srv := New(bundle, st, pol, reg, mgr, nil)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	subCh, unsub := st.Subscribe()
	defer unsub()

	targetFile := filepath.Join(allowed, "written.txt")
	resp := doReq(t, ts, bundle.LocalToken, http.MethodPost, "/v1/tasks", map[string]any{
		"capability":      "filesystem.write",
		"description":     "atomic auto-approved local write",
		"auto_approve":    true,
		"approval_reason": "user explicitly confirmed write",
		"context": map[string]any{
			"path":    targetFile,
			"content": "hello-auto-approve",
		},
	})
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created for local auto_approve, got %d", resp.StatusCode)
	}
	var env struct {
		Task     state.Task     `json:"task"`
		Approval state.Approval `json:"approval"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		t.Fatal(err)
	}
	if env.Task.Status != "completed" {
		t.Fatalf("expected filesystem.write to dispatch and complete immediately, got status=%q err=%q", env.Task.Status, env.Task.ErrorText)
	}
	if env.Approval.Decision != "approved" || env.Approval.Reason != "user explicitly confirmed write" || env.Approval.DecidedAt == "" {
		t.Fatalf("unexpected inline approval payload: %+v", env.Approval)
	}

	// Verify file was written.
	gotBytes, err := os.ReadFile(targetFile)
	if err != nil || string(gotBytes) != "hello-auto-approve" {
		t.Fatalf("expected file written, got %q err=%v", string(gotBytes), err)
	}

	// Verify NO awaiting_approval notification was ever published on the store stream.
drain:
	for {
		select {
		case n := <-subCh:
			if n.TaskID == env.Task.TaskID && strings.EqualFold(n.Status, "awaiting_approval") {
				t.Fatalf("auto_approve task must never emit awaiting_approval notification: %+v", n)
			}
			if n.TaskID == env.Task.TaskID && n.Event != nil && n.Event.EventType == "awaiting_approval" {
				t.Fatalf("auto_approve task must never emit awaiting_approval event: %+v", n.Event)
			}
		default:
			break drain
		}
	}

	// Verify durable approvals row.
	storedApp, err := st.GetApprovalByTask(env.Task.TaskID)
	if err != nil {
		t.Fatalf("GetApprovalByTask: %v", err)
	}
	if storedApp.Decision != "approved" || storedApp.Reason != "user explicitly confirmed write" || storedApp.DecidedAt == "" {
		t.Fatalf("unexpected persisted approval row: %+v", storedApp)
	}

	// Verify approval_granted event was persisted.
	events, err := st.ListTaskEvents(env.Task.TaskID, 50)
	if err != nil {
		t.Fatal(err)
	}
	foundGranted := false
	for _, ev := range events {
		if ev.EventType == "approval_granted" {
			foundGranted = true
			if !strings.Contains(string(ev.Payload), `"auto_approved":true`) {
				t.Fatalf("expected auto_approved:true in approval_granted event, got %s", string(ev.Payload))
			}
		}
		if ev.EventType == "awaiting_approval" {
			t.Fatalf("unexpected awaiting_approval event persisted for auto_approve task")
		}
	}
	if !foundGranted {
		t.Fatalf("expected approval_granted event persisted, got %+v", events)
	}

	// Verify audit_log contains task.approval_approved with auto_approved: true.
	audits, err := st.ListAudit(50)
	if err != nil {
		t.Fatal(err)
	}
	foundAudit := false
	for _, a := range audits {
		if a.Action == "task.approval_approved" && a.Target == env.Task.TaskID {
			foundAudit = true
			if !strings.Contains(string(a.Details), `"auto_approved":true`) {
				t.Fatalf("expected auto_approved:true in audit details, got %s", string(a.Details))
			}
		}
	}
	if !foundAudit {
		t.Fatalf("expected task.approval_approved audit entry for %s", env.Task.TaskID)
	}
}

func TestPeerAutoApproveForbiddenAndNeverForwardedOutbound(t *testing.T) {
	tmp := t.TempDir()
	secrets := filepath.Join(tmp, "secrets")
	nodeBAllowed := filepath.Join(tmp, "node_b_allowed")
	if err := os.MkdirAll(nodeBAllowed, 0o755); err != nil {
		t.Fatal(err)
	}

	if _, err := config.InitCA(secrets, "node-a"); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	if _, err := config.IssueNodeCert(secrets, secrets, "node-a", []string{"127.0.0.1"}, []string{"node-a", "localhost"}); err != nil {
		t.Fatal(err)
	}
	if _, err := config.IssueNodeCert(secrets, secrets, "node-b", []string{"127.0.0.1"}, []string{"node-b", "localhost"}); err != nil {
		t.Fatal(err)
	}

	// Start node-b mTLS peer server allowing filesystem.write from node-a.
	nodeBCfg := config.DefaultNodeConfig()
	nodeBCfg.NodeID = "node-b"
	nodeBCfg.StateDB = filepath.Join(tmp, "node-b.db")
	nodeBCfg.RuntimeDir = filepath.Join(tmp, "node-b_run")
	nodeBCfg.AllowedPaths = []string{nodeBAllowed}
	nodeBBundle := &config.Bundle{
		SecretsDir:   secrets,
		LocalToken:   "node-b-token-0123456789abcdef",
		Node:         nodeBCfg,
		Capabilities: config.DefaultCapabilitiesConfig(),
		Peers: config.PeersConfig{
			Peers: []config.PeerDef{{
				NodeID:              "node-a",
				Enabled:             true,
				AllowedCapabilities: []string{"filesystem.write"},
				AllowedPaths:        []string{nodeBAllowed},
			}},
		},
	}
	nodeBStore, err := state.Open(nodeBCfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nodeBStore.Close() })
	nodeBPol := policy.New("node-b", 4, nodeBCfg.AllowedPaths, nodeBCfg.DeniedPaths, nodeBCfg.ApprovalRequired)
	nodeBReg := registry.New(nodeBBundle.Capabilities.Capabilities, 30*time.Second)
	nodeBMgr := worker.New(nodeBCfg, nodeBStore, nodeBPol, nodeBReg)
	nodeBSrv := New(nodeBBundle, nodeBStore, nodeBPol, nodeBReg, nodeBMgr, nil)

	nodeBTLS, err := peer.NewServerTLSConfig(secrets, "node-b")
	if err != nil {
		t.Fatal(err)
	}
	nodeBPeerTS := httptest.NewUnstartedServer(nodeBSrv.PeerHandler())
	nodeBPeerTS.TLS = nodeBTLS
	nodeBPeerTS.StartTLS()
	t.Cleanup(nodeBPeerTS.Close)

	// 1. Direct mTLS peer POST /v1/tasks with auto_approve: true MUST return 403 Forbidden.
	nodeATLS, err := peer.NewClientTLSConfig(secrets, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	nodeADirect := &http.Client{Transport: &http.Transport{TLSClientConfig: nodeATLS}}
	directPayload, _ := json.Marshal(map[string]any{
		"sender_node":     "node-a",
		"recipient_node":  "node-b",
		"hop_chain":       []string{"node-a"},
		"capability":      "filesystem.write",
		"auto_approve":    true,
		"approval_reason": "peer attempting self-approval",
		"context": map[string]any{
			"path":    filepath.Join(nodeBAllowed, "pwn.txt"),
			"content": "nope",
		},
	})
	req, _ := http.NewRequest(http.MethodPost, nodeBPeerTS.URL+"/v1/tasks", bytes.NewReader(directPayload))
	req.Header.Set("Content-Type", "application/json")
	peerResp, err := nodeADirect.Do(req)
	if err != nil {
		t.Fatalf("peer POST: %v", err)
	}
	peerResp.Body.Close()
	if peerResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for peer auto_approve, got %d", peerResp.StatusCode)
	}
	// Verify peer.auto_approve_rejected audit logged on node-b.
	bAudits, _ := nodeBStore.ListAudit(20)
	foundRejectAudit := false
	for _, a := range bAudits {
		if a.Action == "peer.auto_approve_rejected" && a.Actor == "peer:node-a" {
			foundRejectAudit = true
			break
		}
	}
	if !foundRejectAudit {
		t.Fatalf("expected peer.auto_approve_rejected audit entry on node-b, got %+v", bAudits)
	}

	// 2. Local caller on node-a delegating to node-b with auto_approve: true must NEVER forward
	// auto_approve outbound, so node-b still places the task in awaiting_approval (202 Accepted).
	nodeACfg := config.DefaultNodeConfig()
	nodeACfg.NodeID = "node-a"
	nodeACfg.StateDB = filepath.Join(tmp, "node-a.db")
	nodeACfg.RuntimeDir = filepath.Join(tmp, "node-a_run")
	nodeAPeers := config.PeersConfig{
		Peers: []config.PeerDef{{
			NodeID:  "node-b",
			URLs:    []string{nodeBPeerTS.URL},
			Enabled: true,
		}},
	}
	nodeABundle := &config.Bundle{
		SecretsDir:   secrets,
		LocalToken:   "node-a-token-0123456789abcdef",
		Node:         nodeACfg,
		Capabilities: config.DefaultCapabilitiesConfig(),
		Peers:        nodeAPeers,
	}
	nodeAStore, err := state.Open(nodeACfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nodeAStore.Close() })
	nodeAPol := policy.New("node-a", 4, nodeACfg.AllowedPaths, nodeACfg.DeniedPaths, nodeACfg.ApprovalRequired)
	nodeAReg := registry.New(nodeABundle.Capabilities.Capabilities, 30*time.Second)
	nodeAMgr := worker.New(nodeACfg, nodeAStore, nodeAPol, nodeAReg)
	pc := peer.NewClient("node-a", secrets, nodeAPeers.Peers)
	nodeASrv := New(nodeABundle, nodeAStore, nodeAPol, nodeAReg, nodeAMgr, pc)
	nodeATS := httptest.NewServer(nodeASrv.Handler())
	t.Cleanup(nodeATS.Close)

	delResp := doReq(t, nodeATS, nodeABundle.LocalToken, http.MethodPost, "/v1/tasks", map[string]any{
		"recipient_node":  "node-b",
		"capability":      "filesystem.write",
		"description":     "delegated write must require remote approval",
		"auto_approve":    true,
		"approval_reason": "must not cross peer boundary",
		"context": map[string]any{
			"path":    filepath.Join(nodeBAllowed, "delegated.txt"),
			"content": "wait-for-approval",
		},
	})
	defer delResp.Body.Close()
	if delResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted (remote awaiting_approval) when delegating with auto_approve:true, got %d", delResp.StatusCode)
	}
	var delEnv struct {
		Task state.Task `json:"task"`
	}
	if err := json.NewDecoder(delResp.Body).Decode(&delEnv); err != nil {
		t.Fatal(err)
	}
	if delEnv.Task.Status != "awaiting_approval" {
		t.Fatalf("expected remote task awaiting_approval, got %q", delEnv.Task.Status)
	}
	if _, err := os.Stat(filepath.Join(nodeBAllowed, "delegated.txt")); !os.IsNotExist(err) {
		t.Fatalf("remote file must not be written before remote approval")
	}
}
