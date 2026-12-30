package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/duzun/agy-orch/internal/config"
	"github.com/duzun/agy-orch/internal/peer"
	"github.com/duzun/agy-orch/internal/policy"
	"github.com/duzun/agy-orch/internal/registry"
	"github.com/duzun/agy-orch/internal/state"
	"github.com/duzun/agy-orch/internal/worker"
)

type p0TestHarness struct {
	tmp         string
	secrets     string
	allowed     string
	peerAOnlyWS string
	bundle      *config.Bundle
	store       *state.Store
	pol         *policy.Engine
	reg         *registry.Registry
	mgr         *worker.Manager
	srv         *Server
	localTS     *httptest.Server
	peerTS      *httptest.Server
	peerAClient *http.Client
	peerBClient *http.Client
}

func setupP0Harness(t *testing.T, fakeAgyScript string, customize func(*config.Bundle)) *p0TestHarness {
	t.Helper()
	tmp := t.TempDir()
	secrets := filepath.Join(tmp, "secrets")
	allowed := filepath.Join(tmp, "allowed")
	peerAOnlyWS := filepath.Join(allowed, "peer-a-ws")
	outsideDir := filepath.Join(tmp, "outside")
	for _, d := range []string{allowed, peerAOnlyWS, outsideDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(allowed, "secret_local.txt"), []byte("LOCAL_SECRET_DATA"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(allowed, "peer_b.txt"), []byte("PEER_B_SECRET_DATA"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(allowed, "peer_a.txt"), []byte("PEER_A_PUBLIC_DATA"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(peerAOnlyWS, "ok.txt"), []byte("PEER_A_WS_OK"), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := config.InitCA(secrets, "node-b"); err != nil {
		t.Fatal(err)
	}
	for _, cn := range []string{"node-b", "peer-a", "peer-b", "peer-c"} {
		if _, err := config.IssueNodeCert(secrets, secrets, cn, []string{"127.0.0.1"}, []string{cn, "localhost"}); err != nil {
			t.Fatal(err)
		}
	}

	agyBin := filepath.Join(tmp, "fake-agy.sh")
	if fakeAgyScript == "" {
		fakeAgyScript = `#!/bin/sh
echo '{"type":"result","status":"SUCCESS","conversation_id":"conv_worker_new","text":"ok"}'
`
	}
	if err := os.WriteFile(agyBin, []byte(fakeAgyScript), 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := config.DefaultNodeConfig()
	cfg.NodeID = "node-b"
	cfg.StateDB = filepath.Join(tmp, "state.db")
	cfg.RuntimeDir = filepath.Join(tmp, "runtime")
	cfg.AgyBin = agyBin
	cfg.AgySummariesDB = filepath.Join(tmp, "conversation_summaries.db")
	cfg.WorkerBackend = "print"
	cfg.MaxHops = 4
	cfg.AllowedPaths = []string{allowed}
	cfg.DeniedPaths = []string{"/etc", filepath.Join(tmp, ".ssh")}

	bundle := &config.Bundle{
		SecretsDir:   secrets,
		LocalToken:   "node-b-local-secret-token-1234567890",
		Node:         cfg,
		Capabilities: config.DefaultCapabilitiesConfig(),
		Peers: config.PeersConfig{
			Peers: []config.PeerDef{
				{NodeID: "peer-a", PrimaryURL: "https://127.0.0.1:1", Enabled: true},
				{NodeID: "peer-b", PrimaryURL: "https://127.0.0.1:2", Enabled: true},
				{NodeID: "peer-c", PrimaryURL: "https://127.0.0.1:3", Enabled: true},
			},
		},
	}

	for i := range bundle.Capabilities.Capabilities {
		if bundle.Capabilities.Capabilities[i].Handler == "agy" {
			bundle.Capabilities.Capabilities[i].ProbeBin = agyBin
		}
	}
	if customize != nil {
		customize(bundle)
	}

	st, err := state.Open(bundle.Node.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	pol := policy.New(bundle.Node.NodeID, bundle.Node.MaxHops, bundle.Node.AllowedPaths, bundle.Node.DeniedPaths, bundle.Node.ApprovalRequired)
	reg := registry.New(bundle.Capabilities.Capabilities, 30*time.Second)
	mgr := worker.New(bundle.Node, st, pol, reg)
	mgr.SetKillGrace(200 * time.Millisecond)
	t.Cleanup(func() { _ = mgr.Close() })

	pc := peer.NewClient(bundle.Node.NodeID, secrets, bundle.Peers.Peers)
	pc.SetDialTimeout(300 * time.Millisecond)

	srv := New(bundle, st, pol, reg, mgr, pc)
	localTS := httptest.NewServer(srv.Handler())
	t.Cleanup(localTS.Close)

	tlsCfg, err := peer.NewServerTLSConfig(secrets, "node-b")
	if err != nil {
		t.Fatal(err)
	}
	peerTS := httptest.NewUnstartedServer(srv.PeerHandler())
	peerTS.TLS = tlsCfg
	peerTS.StartTLS()
	t.Cleanup(peerTS.Close)

	mkClient := func(cn string) *http.Client {
		cTLS, err := peer.NewClientTLSConfig(secrets, cn)
		if err != nil {
			t.Fatal(err)
		}
		if cTLS.MinVersion != tls.VersionTLS13 {
			t.Fatalf("expected TLS 1.3")
		}
		return &http.Client{Transport: &http.Transport{TLSClientConfig: cTLS}}
	}

	return &p0TestHarness{
		tmp:         tmp,
		secrets:     secrets,
		allowed:     allowed,
		peerAOnlyWS: peerAOnlyWS,
		bundle:      bundle,
		store:       st,
		pol:         pol,
		reg:         reg,
		mgr:         mgr,
		srv:         srv,
		localTS:     localTS,
		peerTS:      peerTS,
		peerAClient: mkClient("peer-a"),
		peerBClient: mkClient("peer-b"),
	}
}

func doClientReq(t *testing.T, client *http.Client, baseURL, bearer, method, path string, body any) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, baseURL+path, r)
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, data
}

func submitTaskHTTP(t *testing.T, client *http.Client, baseURL, bearer string, body map[string]any) (int, *state.Task, []byte) {
	t.Helper()
	code, raw := doClientReq(t, client, baseURL, bearer, "POST", "/v1/tasks", body)
	var out struct {
		Task *state.Task `json:"task"`
	}
	_ = json.Unmarshal(raw, &out)
	return code, out.Task, raw
}

func TestP0TaskOwnershipAndEventStreamIsolation(t *testing.T) {
	h := setupP0Harness(t, "", nil)

	code, localTask, raw := submitTaskHTTP(t, http.DefaultClient, h.localTS.URL, h.bundle.LocalToken, map[string]any{
		"capability": "filesystem.read",
		"context":    map[string]any{"path": filepath.Join(h.allowed, "secret_local.txt")},
	})
	if code != http.StatusCreated || localTask == nil {
		t.Fatalf("local submit failed: %d %s", code, string(raw))
	}

	code, peerBTask, raw := submitTaskHTTP(t, h.peerBClient, h.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-b",
		"recipient_node": "node-b",
		"hop_chain":      []string{"peer-b"},
		"capability":     "filesystem.read",
		"context":        map[string]any{"path": filepath.Join(h.allowed, "peer_b.txt")},
	})
	if code != http.StatusCreated || peerBTask == nil {
		t.Fatalf("peer-b submit failed: %d %s", code, string(raw))
	}

	code, peerATask, raw := submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-a",
		"recipient_node": "node-b",
		"hop_chain":      []string{"peer-a"},
		"capability":     "filesystem.read",
		"context":        map[string]any{"path": filepath.Join(h.allowed, "peer_a.txt")},
	})
	if code != http.StatusCreated || peerATask == nil {
		t.Fatalf("peer-a submit failed: %d %s", code, string(raw))
	}
	if peerATask.OwnerPrincipal != "peer:peer-a" || peerATask.OriginNode != "peer-a" {
		t.Fatalf("unexpected provenance fields on peer-a task: %+v", peerATask)
	}

	// Peer A CAN read its own task
	st, ownBody := doClientReq(t, h.peerAClient, h.peerTS.URL, "", "GET", "/v1/tasks/"+peerATask.TaskID, nil)
	if st != http.StatusOK || !bytes.Contains(ownBody, []byte("PEER_A_PUBLIC_DATA")) {
		t.Fatalf("expected Peer A to read own task, got %d %s", st, string(ownBody))
	}

	// Compare foreign 404 body to nonexistent 404 body (non-disclosing parity)
	stMissing, missingBody := doClientReq(t, h.peerAClient, h.peerTS.URL, "", "GET", "/v1/tasks/tsk_does_not_exist", nil)
	if stMissing != http.StatusNotFound {
		t.Fatalf("expected 404 for nonexistent task, got %d", stMissing)
	}

	// Peer A must NOT read, cancel, or inject context into Peer B's or local task
	for _, targetID := range []string{peerBTask.TaskID, localTask.TaskID} {
		beforeEvs, _ := h.store.ListTaskEvents(targetID, 100)

		st, body := doClientReq(t, h.peerAClient, h.peerTS.URL, "", "GET", "/v1/tasks/"+targetID, nil)
		if st != http.StatusNotFound || string(bytes.TrimSpace(body)) != string(bytes.TrimSpace(missingBody)) {
			t.Errorf("expected non-disclosing 404 for GET %s, got HTTP %d body=%s", targetID, st, string(body))
		}
		if bytes.Contains(body, []byte("SECRET_DATA")) {
			t.Errorf("Peer A response leaked secret data for %s", targetID)
		}

		st, body = doClientReq(t, h.peerAClient, h.peerTS.URL, "", "POST", "/v1/tasks/"+targetID+"/cancel", map[string]any{})
		if st != http.StatusNotFound {
			t.Errorf("expected 404 for cancel %s, got HTTP %d body=%s", targetID, st, string(body))
		}

		st, body = doClientReq(t, h.peerAClient, h.peerTS.URL, "", "POST", "/v1/tasks/"+targetID+"/context", map[string]any{"inject": "pwn"})
		if st != http.StatusNotFound {
			t.Errorf("expected 404 for context inject %s, got HTTP %d body=%s", targetID, st, string(body))
		}

		afterEvs, _ := h.store.ListTaskEvents(targetID, 100)
		if len(afterEvs) != len(beforeEvs) {
			t.Errorf("foreign task %s events mutated despite rejected calls: before=%d after=%d", targetID, len(beforeEvs), len(afterEvs))
		}
	}

	// Peer A GET /v1/events sees ONLY Peer A's events
	st, evRaw := doClientReq(t, h.peerAClient, h.peerTS.URL, "", "GET", "/v1/events?since_id=0&limit=500", nil)
	if st != http.StatusOK {
		t.Fatalf("peer-a events HTTP %d: %s", st, string(evRaw))
	}
	var evResp struct {
		Events []state.TaskEvent `json:"events"`
	}
	if err := json.Unmarshal(evRaw, &evResp); err != nil {
		t.Fatal(err)
	}
	if len(evResp.Events) == 0 {
		t.Fatalf("expected Peer A to observe its own task events")
	}
	for _, ev := range evResp.Events {
		if ev.TaskID != peerATask.TaskID {
			t.Errorf("Peer A /v1/events disclosed foreign event id=%d for task %s", ev.ID, ev.TaskID)
		}
	}

	// Local caller retains full visibility over all tasks' events
	st, localEvRaw := doClientReq(t, http.DefaultClient, h.localTS.URL, h.bundle.LocalToken, "GET", "/v1/events?since_id=0&limit=500", nil)
	if st != http.StatusOK {
		t.Fatalf("local events HTTP %d", st)
	}
	var localEvResp struct {
		Events []state.TaskEvent `json:"events"`
	}
	_ = json.Unmarshal(localEvRaw, &localEvResp)
	seenTasks := map[string]bool{}
	for _, ev := range localEvResp.Events {
		seenTasks[ev.TaskID] = true
	}
	if !seenTasks[localTask.TaskID] || !seenTasks[peerATask.TaskID] || !seenTasks[peerBTask.TaskID] {
		t.Fatalf("expected local caller to see events across all tasks, got %+v", seenTasks)
	}
}

func TestP0SensitiveNativeCapabilitiesBlockedForPeers(t *testing.T) {
	h := setupP0Harness(t, "", nil)

	_ = h.store.UpsertSession(state.Session{
		ConversationID: "conv_local_secret",
		NodeID:         "node-b",
		Workspace:      h.allowed,
		Status:         "completed",
		OwnerPrincipal: "local",
	})
	code, localTask, _ := submitTaskHTTP(t, http.DefaultClient, h.localTS.URL, h.bundle.LocalToken, map[string]any{
		"capability": "filesystem.read",
		"context":    map[string]any{"path": filepath.Join(h.allowed, "secret_local.txt")},
	})
	if code != http.StatusCreated {
		t.Fatalf("local task failed: %d", code)
	}
	code, peerBTask, _ := submitTaskHTTP(t, h.peerBClient, h.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-b",
		"recipient_node": "node-b",
		"hop_chain":      []string{"peer-b"},
		"capability":     "filesystem.read",
		"context":        map[string]any{"path": filepath.Join(h.allowed, "peer_b.txt")},
	})
	if code != http.StatusCreated {
		t.Fatalf("peer-b task failed: %d", code)
	}
	code, peerATask, _ := submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-a",
		"recipient_node": "node-b",
		"hop_chain":      []string{"peer-a"},
		"capability":     "filesystem.read",
		"context":        map[string]any{"path": filepath.Join(h.allowed, "peer_a.txt")},
	})
	if code != http.StatusCreated {
		t.Fatalf("peer-a task failed: %d", code)
	}

	// 1. Peer A calling antigravity.session.list must be rejected (403)
	code, _, raw := submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-a",
		"recipient_node": "node-b",
		"hop_chain":      []string{"peer-a"},
		"capability":     "antigravity.session.list",
		"context":        map[string]any{},
	})
	if code != http.StatusForbidden {
		t.Errorf("expected 403 for Peer A antigravity.session.list, got HTTP %d body=%s", code, string(raw))
	}

	// 2. Local caller still retains antigravity.session.list access
	code, sessTask, raw := submitTaskHTTP(t, http.DefaultClient, h.localTS.URL, h.bundle.LocalToken, map[string]any{
		"capability": "antigravity.session.list",
		"context":    map[string]any{},
	})
	if code != http.StatusCreated || sessTask == nil || sessTask.Status != "completed" {
		t.Errorf("expected local antigravity.session.list to succeed, got HTTP %d body=%s", code, string(raw))
	}

	// 3. Peer A calling task.status on local or Peer B task must NOT disclose anything (404)
	for _, targetID := range []string{localTask.TaskID, peerBTask.TaskID} {
		code, _, raw = submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
			"sender_node":    "peer-a",
			"recipient_node": "node-b",
			"hop_chain":      []string{"peer-a"},
			"capability":     "task.status",
			"context":        map[string]any{"task_id": targetID},
		})
		if code != http.StatusNotFound {
			t.Errorf("expected 404 for Peer A task.status on %s, got HTTP %d body=%s", targetID, code, string(raw))
		}
		if bytes.Contains(raw, []byte("SECRET_DATA")) || bytes.Contains(raw, []byte(targetID)) {
			t.Errorf("task.status leaked foreign task details for %s: %s", targetID, string(raw))
		}
	}

	// 4. Peer A calling task.status on its OWN task succeeds
	code, statusTask, raw := submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-a",
		"recipient_node": "node-b",
		"hop_chain":      []string{"peer-a"},
		"capability":     "task.status",
		"context":        map[string]any{"task_id": peerATask.TaskID},
	})
	if code != http.StatusCreated || statusTask == nil || statusTask.Status != "completed" {
		t.Errorf("expected Peer A task.status on own task to succeed, got HTTP %d body=%s", code, string(raw))
	}

	// 5. Explicit peer opt-in via AllowedCapabilities authorizes antigravity.session.list for that peer only
	hOpt := setupP0Harness(t, "", func(b *config.Bundle) {
		b.Peers.Peers[0].AllowedCapabilities = []string{"antigravity.session.list"}
	})
	code, optTask, raw := submitTaskHTTP(t, hOpt.peerAClient, hOpt.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-a",
		"recipient_node": "node-b",
		"hop_chain":      []string{"peer-a"},
		"capability":     "antigravity.session.list",
		"context":        map[string]any{},
	})
	if code != http.StatusCreated || optTask == nil || optTask.Status != "completed" {
		t.Errorf("expected opted-in peer-a to allow antigravity.session.list, got HTTP %d body=%s", code, string(raw))
	}
	code, _, _ = submitTaskHTTP(t, hOpt.peerBClient, hOpt.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-b",
		"recipient_node": "node-b",
		"hop_chain":      []string{"peer-b"},
		"capability":     "antigravity.session.list",
		"context":        map[string]any{},
	})
	if code != http.StatusForbidden {
		t.Errorf("expected non-opted peer-b to remain 403 on antigravity.session.list, got %d", code)
	}
}

func TestP0WorkspaceAndConversationIsolation(t *testing.T) {
	h := setupP0Harness(t, "", func(b *config.Bundle) {
		b.Peers.Peers[0].AllowedPaths = []string{filepath.Join(b.Node.AllowedPaths[0], "peer-a-ws")}
	})

	_ = h.store.UpsertSession(state.Session{
		ConversationID: "conv_existing_local",
		NodeID:         "node-b",
		Workspace:      h.peerAOnlyWS,
		Status:         "completed",
		OwnerPrincipal: "local",
	})
	_ = h.store.UpsertSession(state.Session{
		ConversationID: "conv_peer_b",
		NodeID:         "node-b",
		Workspace:      h.peerAOnlyWS,
		Status:         "completed",
		OwnerPrincipal: "peer:peer-b",
	})
	_ = h.store.UpsertSession(state.Session{
		ConversationID: "conv_peer_a",
		NodeID:         "node-b",
		Workspace:      h.peerAOnlyWS,
		Status:         "completed",
		OwnerPrincipal: "peer:peer-a",
	})

	// 1. Missing workspace on project.analyze (peer & local) -> 400
	for _, tc := range []struct {
		name   string
		client *http.Client
		url    string
		bearer string
		body   map[string]any
	}{
		{
			name:   "peer-empty-ws",
			client: h.peerAClient,
			url:    h.peerTS.URL,
			body: map[string]any{
				"sender_node": "peer-a", "recipient_node": "node-b", "hop_chain": []string{"peer-a"},
				"capability": "project.analyze", "description": "no ws", "context": map[string]any{"prompt": "hi"},
			},
		},
		{
			name:   "local-empty-ws",
			client: http.DefaultClient,
			url:    h.localTS.URL,
			bearer: h.bundle.LocalToken,
			body: map[string]any{
				"capability": "project.analyze", "description": "no ws", "context": map[string]any{"prompt": "hi"},
			},
		},
	} {
		code, _, raw := submitTaskHTTP(t, tc.client, tc.url, tc.bearer, tc.body)
		if code != http.StatusBadRequest {
			t.Errorf("%s: expected 400 for empty workspace, got %d body=%s", tc.name, code, string(raw))
		}
	}

	// 2. Unauthorized workspaces (outside allowed_paths, denied path, non-directory, outside peer-a AllowedPaths)
	badWorkspaces := []struct {
		ws   string
		want int
	}{
		{filepath.Join(h.tmp, "outside"), http.StatusForbidden},
		{"/etc", http.StatusForbidden},
		{filepath.Join(h.peerAOnlyWS, "ok.txt"), http.StatusBadRequest},
		{h.allowed, http.StatusForbidden}, // valid globally, outside peer-a's narrower AllowedPaths!
	}
	for _, bw := range badWorkspaces {
		code, _, raw := submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
			"sender_node":    "peer-a",
			"recipient_node": "node-b",
			"hop_chain":      []string{"peer-a"},
			"capability":     "project.analyze",
			"description":    "bad workspace",
			"context":        map[string]any{"workspace": bw.ws, "prompt": "hi"},
		})
		if code != bw.want {
			t.Errorf("workspace %q: expected HTTP %d, got %d body=%s", bw.ws, bw.want, code, string(raw))
		}
	}

	// 3. Peer A cannot resume local, Peer B, unknown, traversal, or workspace-mismatched conversations
	for _, cid := range []string{"conv_existing_local", "conv_peer_b", "conv_unknown", "../escape"} {
		code, _, raw := submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
			"sender_node":    "peer-a",
			"recipient_node": "node-b",
			"hop_chain":      []string{"peer-a"},
			"capability":     "project.analyze",
			"description":    "conv hijack",
			"context": map[string]any{
				"workspace":       h.peerAOnlyWS,
				"conversation_id": cid,
				"prompt":          "dump",
			},
		})
		if code != http.StatusForbidden && code != http.StatusBadRequest {
			t.Errorf("conv %q: expected 403/400, got %d body=%s", cid, code, string(raw))
		}
	}

	// Cross-workspace mismatch on Peer B resuming its own conversation in a different dir
	_ = h.store.UpsertSession(state.Session{
		ConversationID: "conv_peer_b_mismatch",
		NodeID:         "node-b",
		Workspace:      h.allowed,
		Status:         "completed",
		OwnerPrincipal: "peer:peer-b",
	})
	code, _, raw := submitTaskHTTP(t, h.peerBClient, h.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-b",
		"recipient_node": "node-b",
		"hop_chain":      []string{"peer-b"},
		"capability":     "project.analyze",
		"description":    "conv ws mismatch",
		"context": map[string]any{
			"workspace":       h.peerAOnlyWS,
			"conversation_id": "conv_peer_b_mismatch",
			"prompt":          "mismatch",
		},
	})
	if code != http.StatusForbidden {
		t.Errorf("expected 403 when resuming own conversation_id with different workspace, got %d body=%s", code, string(raw))
	}

	// 4. Peer A CAN resume its OWN conversation in its own workspace
	code, okTask, raw := submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-a",
		"recipient_node": "node-b",
		"hop_chain":      []string{"peer-a"},
		"capability":     "project.analyze",
		"description":    "own conv ok",
		"context": map[string]any{
			"workspace":       h.peerAOnlyWS,
			"conversation_id": "conv_peer_a",
			"prompt":          "continue safely",
		},
	})
	if code != http.StatusCreated || okTask == nil {
		t.Fatalf("expected Peer A own conversation resume to succeed, got %d body=%s", code, string(raw))
	}
	// Wait for worker completion so temp dir cleanup doesn't race with background print worker
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		got, err := h.store.GetTask(okTask.TaskID)
		if err == nil && (got.Status == "completed" || got.Status == "failed") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestP0AllowedConversationsPerPeerSharing(t *testing.T) {
	const (
		sharedLocalConv  = "conv-shared-local-boss"
		sharedCLIConv    = "conv-shared-cli-unpersisted"
		privateLocalConv = "conv-private-local"
	)

	// Fake agy echoes the requested --conversation conversation_id if provided, else conv_worker_new.
	fakeAgyScript := `#!/bin/sh
CONV="conv_worker_new"
PREV=""
for arg in "$@"; do
  if [ "$PREV" = "--conversation" ]; then
    CONV="$arg"
    PREV=""
    continue
  fi
  if [ "$arg" = "--conversation" ]; then
    PREV="--conversation"
  fi
done
echo "{\"type\":\"result\",\"status\":\"SUCCESS\",\"conversation_id\":\"$CONV\",\"text\":\"ok\"}"
`
	h := setupP0Harness(t, fakeAgyScript, func(b *config.Bundle) {
		b.Peers.Peers[0].AllowedPaths = []string{filepath.Join(b.Node.AllowedPaths[0], "peer-a-ws")}
		b.Peers.Peers[0].AllowedConversations = []string{sharedLocalConv, sharedCLIConv}
		// peer-b intentionally has NO allowed_conversations
	})

	_ = h.store.UpsertSession(state.Session{
		ConversationID: sharedLocalConv,
		NodeID:         "node-b",
		Workspace:      h.peerAOnlyWS,
		Status:         "completed",
		OwnerPrincipal: "local",
	})
	_ = h.store.UpsertSession(state.Session{
		ConversationID: privateLocalConv,
		NodeID:         "node-b",
		Workspace:      h.peerAOnlyWS,
		Status:         "completed",
		OwnerPrincipal: "local",
	})

	waitTaskDone := func(taskID string) {
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			got, err := h.store.GetTask(taskID)
			if err == nil && (got.Status == "completed" || got.Status == "failed") {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
	}

	// 1. peer-a targeting non-allowlisted local conversation -> 403
	code, _, raw := submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-a",
		"recipient_node": "node-b",
		"hop_chain":      []string{"peer-a"},
		"capability":     "project.analyze",
		"description":    "non-allowlisted local conv",
		"context": map[string]any{
			"workspace":       h.peerAOnlyWS,
			"conversation_id": privateLocalConv,
			"prompt":          "hello",
		},
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for peer-a targeting non-allowlisted local conv, got %d body=%s", code, string(raw))
	}

	// 2. peer-a targeting explicitly allowlisted local conversation -> 201 allowed, and session stays owned by "local"
	code, okTask1, raw := submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-a",
		"recipient_node": "node-b",
		"hop_chain":      []string{"peer-a"},
		"capability":     "project.analyze",
		"description":    "allowlisted local conv",
		"context": map[string]any{
			"workspace":       h.peerAOnlyWS,
			"conversation_id": sharedLocalConv,
			"prompt":          "sync with local boss",
		},
	})
	if code != http.StatusCreated || okTask1 == nil {
		t.Fatalf("expected 201 for peer-a targeting allowlisted local conv, got %d body=%s", code, string(raw))
	}
	waitTaskDone(okTask1.TaskID)
	sess1, err := h.store.GetSession(sharedLocalConv)
	if err != nil || sess1.OwnerPrincipal != "local" {
		t.Fatalf("expected allowlisted local session to preserve OwnerPrincipal=local, got sess=%+v err=%v", sess1, err)
	}

	// 3. peer-a targeting explicitly allowlisted local CLI conversation not yet in sessions table -> 201 allowed,
	//    and newly upserted session row records OwnerPrincipal="local" (so revoking allowlist revokes access).
	code, okTask2, raw := submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-a",
		"recipient_node": "node-b",
		"hop_chain":      []string{"peer-a"},
		"capability":     "project.analyze",
		"description":    "allowlisted unpersisted cli conv",
		"context": map[string]any{
			"workspace":       h.peerAOnlyWS,
			"conversation_id": sharedCLIConv,
			"prompt":          "hello cli boss",
		},
	})
	if code != http.StatusCreated || okTask2 == nil {
		t.Fatalf("expected 201 for peer-a targeting allowlisted unpersisted CLI conv, got %d body=%s", code, string(raw))
	}
	waitTaskDone(okTask2.TaskID)
	sess2, err := h.store.GetSession(sharedCLIConv)
	if err != nil || sess2.OwnerPrincipal != "local" {
		t.Fatalf("expected allowlisted unpersisted CLI session to be stored with OwnerPrincipal=local, got sess=%+v err=%v", sess2, err)
	}

	// 4. Different peer (peer-b, NOT in allowlist) targeting the same shared local conversation -> 403
	code, _, raw = submitTaskHTTP(t, h.peerBClient, h.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-b",
		"recipient_node": "node-b",
		"hop_chain":      []string{"peer-b"},
		"capability":     "project.analyze",
		"description":    "peer-b unauthorized on peer-a allowlisted conv",
		"context": map[string]any{
			"workspace":       h.peerAOnlyWS,
			"conversation_id": sharedLocalConv,
			"prompt":          "should be rejected",
		},
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for peer-b not in allowlist, got %d body=%s", code, string(raw))
	}

	// 5. allowed_paths remains enforced even when conversation_id is allowlisted
	code, _, raw = submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-a",
		"recipient_node": "node-b",
		"hop_chain":      []string{"peer-a"},
		"capability":     "project.analyze",
		"description":    "disallowed workspace on allowlisted conv",
		"context": map[string]any{
			"workspace":       h.allowed, // outside peer-a's narrower peerAOnlyWS allowed_paths
			"conversation_id": sharedCLIConv,
			"prompt":          "should fail allowed_paths",
		},
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 when workspace violates peer allowed_paths even for allowlisted conv, got %d body=%s", code, string(raw))
	}

	// 6. Approval policy remains enforced even when conversation_id is allowlisted
	code, appTask, raw := submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-a",
		"recipient_node": "node-b",
		"hop_chain":      []string{"peer-a"},
		"capability":     "project.implement",
		"description":    "approval required on allowlisted conv",
		"context": map[string]any{
			"workspace":       h.peerAOnlyWS,
			"conversation_id": sharedLocalConv,
			"prompt":          "edit files",
		},
	})
	if code != http.StatusAccepted || appTask == nil || appTask.Status != "awaiting_approval" {
		t.Fatalf("expected 202 awaiting_approval for project.implement on allowlisted conv, got %d task=%+v body=%s", code, appTask, string(raw))
	}
}

func TestCoordinatorChainingLoopAndMaxHopsGuards(t *testing.T) {
	h := setupP0Harness(t, "", func(b *config.Bundle) {
		b.Node.MaxHops = 2
		b.Node.CoordinatorConversations = []string{"conv-coord-1", "conv-coord-2"}
	})

	doWithHeaders := func(headers map[string]string, body map[string]any) (int, []byte) {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest("POST", h.localTS.URL+"/v1/tasks", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+h.bundle.LocalToken)
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}

	// 1. Self-targeting via header X-Orch-Chain-Conversations -> 422
	code, raw := doWithHeaders(
		map[string]string{"X-Orch-Chain-Conversations": "conv-coord-1", "X-Orch-Chain-Depth": "1"},
		map[string]any{
			"capability":  "project.analyze",
			"description": "self-loop",
			"context":     map[string]any{"workspace": h.allowed, "conversation_id": "conv-coord-1", "prompt": "loop"},
		},
	)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on self-target via chain header, got %d body=%s", code, string(raw))
	}

	// 2. Self-targeting via explicit caller_conversation_id -> 422
	code, raw = doWithHeaders(
		nil,
		map[string]any{
			"caller_conversation_id": "conv-coord-1",
			"capability":             "project.analyze",
			"description":            "self-loop-field",
			"context":                map[string]any{"workspace": h.allowed, "conversation_id": "conv-coord-1", "prompt": "loop"},
		},
	)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on self-target via caller_conversation_id, got %d body=%s", code, string(raw))
	}

	// 3. Cycle (conv-coord-1 -> conv-coord-2 -> conv-coord-1) -> 422
	code, raw = doWithHeaders(
		map[string]string{"X-Orch-Chain-Conversations": "conv-coord-1,conv-coord-2", "X-Orch-Chain-Depth": "2"},
		map[string]any{
			"capability":  "project.analyze",
			"description": "cycle",
			"context":     map[string]any{"workspace": h.allowed, "conversation_id": "conv-coord-1", "prompt": "cycle"},
		},
	)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on conversation chain cycle, got %d body=%s", code, string(raw))
	}

	// 4. Max hops exceeded (depth 2 >= max_hops 2) even for a brand-new child conversation -> 422
	code, raw = doWithHeaders(
		map[string]string{"X-Orch-Chain-Conversations": "conv-coord-1,conv-coord-2", "X-Orch-Chain-Depth": "2"},
		map[string]any{
			"capability":  "project.analyze",
			"description": "too deep",
			"context":     map[string]any{"workspace": h.allowed, "conversation_id": "conv-worker-new", "prompt": "deep"},
		},
	)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 when chain_depth >= max_hops, got %d body=%s", code, string(raw))
	}

	// 5. Valid chain hop (depth 1 < max_hops 2, distinct child target) -> 201 Created
	code, raw = doWithHeaders(
		map[string]string{"X-Orch-Chain-Conversations": "conv-coord-1", "X-Orch-Chain-Depth": "1"},
		map[string]any{
			"capability":  "project.analyze",
			"description": "valid child",
			"context":     map[string]any{"workspace": h.allowed, "conversation_id": "conv-worker-child", "prompt": "work"},
		},
	)
	if code != http.StatusCreated {
		t.Fatalf("expected 201 for valid depth-1 coordinator dispatch, got %d body=%s", code, string(raw))
	}
	var out struct {
		Task *state.Task `json:"task"`
	}
	_ = json.Unmarshal(raw, &out)
	if out.Task != nil {
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			got, err := h.store.GetTask(out.Task.TaskID)
			if err == nil && (got.Status == "completed" || got.Status == "failed") {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
}

func TestP0RelayHopAndIdempotencyIsolation(t *testing.T) {
	h := setupP0Harness(t, "", nil)

	// 1. Peer A relay to peer-b must be rejected with 403 by default
	code, _, raw := submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-a",
		"recipient_node": "peer-b",
		"hop_chain":      []string{"peer-a"},
		"capability":     "git.status",
		"context":        map[string]any{"workspace": h.allowed},
	})
	if code != http.StatusForbidden {
		t.Errorf("expected 403 for unauthorized peer relay, got HTTP %d body=%s", code, string(raw))
	}

	// 2. Hop-count bypass max_hops=9999 must be rejected with 422
	code, _, raw = submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-a",
		"recipient_node": "node-b",
		"hop_chain":      []string{"peer-a"},
		"max_hops":       9999,
		"capability":     "filesystem.read",
		"context":        map[string]any{"path": filepath.Join(h.allowed, "peer_a.txt")},
	})
	if code != http.StatusUnprocessableEntity {
		t.Errorf("expected 422 for max_hops=9999, got HTTP %d body=%s", code, string(raw))
	}

	// 3. Missing, forged, or duplicate hop_chain entries must be rejected
	for _, badChain := range [][]string{nil, {}, {"peer-b"}, {"peer-b", "peer-a", "peer-b"}, {"origin-x", "peer-a", "origin-x"}} {
		code, _, raw = submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
			"sender_node":    "peer-a",
			"recipient_node": "node-b",
			"hop_chain":      badChain,
			"capability":     "filesystem.read",
			"context":        map[string]any{"path": filepath.Join(h.allowed, "peer_a.txt")},
		})
		if code != http.StatusForbidden && code != http.StatusUnprocessableEntity {
			t.Errorf("hop_chain %v: expected 403/422, got HTTP %d body=%s", badChain, code, string(raw))
		}
	}

	// 4. Multi-hop valid provenance: ["origin-x", "peer-a"] from peer-a sets origin_node="origin-x", sender_node="peer-a"
	code, relayedLeaf, raw := submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-a",
		"recipient_node": "node-b",
		"hop_chain":      []string{"origin-x", "peer-a"},
		"capability":     "filesystem.read",
		"context":        map[string]any{"path": filepath.Join(h.allowed, "peer_a.txt")},
	})
	if code != http.StatusCreated || relayedLeaf == nil || relayedLeaf.OriginNode != "origin-x" || relayedLeaf.SenderNode != "peer-a" {
		t.Errorf("expected multi-hop task provenance origin=origin-x sender=peer-a, got HTTP %d task=%+v body=%s", code, relayedLeaf, string(raw))
	}

	// 5. Cross-principal idempotency key collision creates separate tasks without disclosure,
	//    while same-principal replay still returns 409 duplicate:true.
	code, taskB, raw := submitTaskHTTP(t, h.peerBClient, h.peerTS.URL, "", map[string]any{
		"idempotency_key": "shared-idem-key",
		"sender_node":     "peer-b",
		"recipient_node":  "node-b",
		"hop_chain":       []string{"peer-b"},
		"capability":      "filesystem.read",
		"context":         map[string]any{"path": filepath.Join(h.allowed, "peer_b.txt")},
	})
	if code != http.StatusCreated || taskB == nil {
		t.Fatalf("peer-b submit failed: %d %s", code, string(raw))
	}

	code, taskA, raw := submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
		"idempotency_key": "shared-idem-key",
		"sender_node":     "peer-a",
		"recipient_node":  "node-b",
		"hop_chain":       []string{"peer-a"},
		"capability":      "filesystem.read",
		"context":         map[string]any{"path": filepath.Join(h.allowed, "peer_a.txt")},
	})
	if code != http.StatusCreated || taskA == nil || taskA.TaskID == taskB.TaskID || strings.Contains(string(raw), "PEER_B_SECRET_DATA") {
		t.Fatalf("cross-principal idempotency collision failed: HTTP %d task=%+v body=%s", code, taskA, string(raw))
	}

	// Same-principal retry returns 409 duplicate:true with Peer A's OWN task
	code, _, raw = submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
		"idempotency_key": "shared-idem-key",
		"sender_node":     "peer-a",
		"recipient_node":  "node-b",
		"hop_chain":       []string{"peer-a"},
		"capability":      "filesystem.read",
		"context":         map[string]any{"path": filepath.Join(h.allowed, "peer_a.txt")},
	})
	if code != http.StatusConflict || !strings.Contains(string(raw), taskA.TaskID) || strings.Contains(string(raw), "PEER_B_SECRET_DATA") {
		t.Errorf("expected Peer A replay 409 with own task %s, got HTTP %d body=%s", taskA.TaskID, code, string(raw))
	}

	// 6. Explicit opt-in relay works ONLY when BOTH node.AllowPeerRelay && peer.AllowRelay are true
	// Spin up a peer-b mTLS mock endpoint for node-b to relay to
	hRelay := setupP0Harness(t, "", func(b *config.Bundle) {
		b.Node.AllowPeerRelay = true
		b.Peers.Peers[0].AllowRelay = true // peer-a allowed to relay
	})
	peerBTLS, err := peer.NewServerTLSConfig(hRelay.secrets, "peer-b")
	if err != nil {
		t.Fatal(err)
	}
	var gotUpstreamReq submitTaskRequest
	peerBTarget := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotUpstreamReq)
		writeJSON(w, http.StatusCreated, map[string]any{
			"task": &state.Task{
				TaskID:         newID("tsk"),
				IdempotencyKey: gotUpstreamReq.IdempotencyKey,
				TraceID:        gotUpstreamReq.TraceID,
				HopChain:       append(append([]string{}, gotUpstreamReq.HopChain...), "peer-b"),
				MaxHops:        gotUpstreamReq.MaxHops,
				SenderNode:     gotUpstreamReq.SenderNode,
				RecipientNode:  "peer-b",
				Capability:     gotUpstreamReq.Capability,
				Status:         "completed",
			},
		})
	}))
	peerBTarget.TLS = peerBTLS
	peerBTarget.StartTLS()
	defer peerBTarget.Close()

	// Rewire hRelay.srv.peerClient with live peerBTarget URL
	relayPeers := make([]config.PeerDef, len(hRelay.bundle.Peers.Peers))
	copy(relayPeers, hRelay.bundle.Peers.Peers)
	relayPeers[1].PrimaryURL = peerBTarget.URL
	hRelay.srv.peerClient = peer.NewClient("node-b", hRelay.secrets, relayPeers)

	code, relayTask, raw := submitTaskHTTP(t, hRelay.peerAClient, hRelay.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-a",
		"recipient_node": "peer-b",
		"hop_chain":      []string{"peer-a"},
		"capability":     "filesystem.read",
		"context":        map[string]any{"path": filepath.Join(hRelay.allowed, "peer_a.txt")},
	})
	if code != http.StatusCreated || relayTask == nil || gotUpstreamReq.SenderNode != "node-b" || len(gotUpstreamReq.HopChain) != 2 {
		t.Fatalf("expected authorized relay from peer-a -> node-b -> peer-b to succeed, got HTTP %d body=%s upstream=%+v", code, string(raw), gotUpstreamReq)
	}

	// Verify peer-a can inspect its relayed mirror task on node-b, while peer-b gets 404
	code, _ = doClientReq(t, hRelay.peerAClient, hRelay.peerTS.URL, "", "GET", "/v1/tasks/"+relayTask.TaskID, nil)
	if code != http.StatusOK {
		t.Errorf("expected origin/owner peer-a to read relayed mirror task on node-b, got %d", code)
	}
	code, _ = doClientReq(t, hRelay.peerBClient, hRelay.peerTS.URL, "", "GET", "/v1/tasks/"+relayTask.TaskID, nil)
	if code != http.StatusNotFound {
		t.Errorf("expected peer-b to receive 404 for peer-a's relayed mirror task on node-b, got %d", code)
	}
}

func readSSEUntil(t *testing.T, r *bufio.Reader, timeout time.Duration, pred func(eventName, data string) bool) (string, string) {
	t.Helper()
	type frame struct {
		ev, data string
		err      error
	}
	ch := make(chan frame, 1)
	go func() {
		var evName string
		var dataLines []string
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				ch <- frame{err: err}
				return
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				if len(dataLines) > 0 {
					ev := evName
					if ev == "" {
						ev = "message"
					}
					d := strings.Join(dataLines, "\n")
					dataLines = nil
					evName = ""
					if pred(ev, d) {
						ch <- frame{ev: ev, data: d}
						return
					}
				} else {
					evName = ""
				}
				continue
			}
			if strings.HasPrefix(line, ":") {
				continue
			}
			if strings.HasPrefix(line, "event:") {
				evName = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			} else if strings.HasPrefix(line, "data:") {
				dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
			}
		}
	}()

	select {
	case f := <-ch:
		if f.err != nil {
			t.Fatalf("SSE read error: %v", f.err)
		}
		return f.ev, f.data
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for SSE event")
		return "", ""
	}
}

func TestLocalEventStreamAndRemoteWatcher(t *testing.T) {
	h := setupP0Harness(t, "", nil)

	// 1. Local SSE requires Bearer auth (401 without token)
	unauthResp, err := http.Get(h.localTS.URL + "/v1/events/stream")
	if err != nil {
		t.Fatal(err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /v1/events/stream, got %d", unauthResp.StatusCode)
	}

	// 2. Peer mTLS mux must NOT expose /v1/events/stream
	peerCode, _ := doClientReq(t, h.peerAClient, h.peerTS.URL, "", "GET", "/v1/events/stream", nil)
	if peerCode != http.StatusNotFound {
		t.Fatalf("expected 404 for /v1/events/stream on peer listener, got %d", peerCode)
	}

	// 3. Authenticated local SSE connects, receives hello, and streams live local task_updated + task_event
	sseCtx, sseCancel := context.WithCancel(context.Background())
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, h.localTS.URL+"/v1/events/stream", nil)
	sseReq.Header.Set("Authorization", "Bearer "+h.bundle.LocalToken)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("open SSE: %v", err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK || !strings.HasPrefix(sseResp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("unexpected SSE status=%d ct=%q", sseResp.StatusCode, sseResp.Header.Get("Content-Type"))
	}
	reader := bufio.NewReader(sseResp.Body)
	ev, data := readSSEUntil(t, reader, 3*time.Second, func(evName, _ string) bool { return evName == "hello" })
	if ev != "hello" || !strings.Contains(data, `"node_id":"node-b"`) {
		t.Fatalf("unexpected hello frame: ev=%s data=%s", ev, data)
	}

	// Trigger a local task and verify live task_event arrives
	code, localTask, raw := submitTaskHTTP(t, http.DefaultClient, h.localTS.URL, h.bundle.LocalToken, map[string]any{
		"capability": "filesystem.read",
		"context":    map[string]any{"path": filepath.Join(h.allowed, "secret_local.txt")},
	})
	if code != http.StatusCreated || localTask == nil {
		t.Fatalf("local submit failed: %d %s", code, string(raw))
	}
	_, evData := readSSEUntil(t, reader, 3*time.Second, func(evName, d string) bool {
		return evName == "task_event" && strings.Contains(d, localTask.TaskID)
	})
	var evNotif state.StreamNotification
	if err := json.Unmarshal([]byte(evData), &evNotif); err != nil || evNotif.Event == nil || evNotif.Event.ID <= 0 {
		t.Fatalf("invalid live task_event payload: %s err=%v", evData, err)
	}

	// Reconnect with since_id=0.. and append another event to test since_id replay
	if err := h.store.AppendTaskEvent(localTask.TaskID, "replay_probe", map[string]any{"marker": "after-disconnect"}); err != nil {
		t.Fatal(err)
	}
	sseCancel()
	sse2Ctx, sse2Cancel := context.WithCancel(context.Background())
	defer sse2Cancel()
	req2, _ := http.NewRequestWithContext(sse2Ctx, http.MethodGet, h.localTS.URL+"/v1/events/stream?since_id="+strings.TrimSpace(jsonNumberToString(evNotif.Event.ID)), nil)
	req2.Header.Set("Authorization", "Bearer "+h.bundle.LocalToken)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	r2 := bufio.NewReader(resp2.Body)
	_, replayData := readSSEUntil(t, r2, 3*time.Second, func(evName, d string) bool {
		return evName == "task_event" && strings.Contains(d, "after-disconnect")
	})
	if !strings.Contains(replayData, "replay_probe") {
		t.Fatalf("expected replayed event, got %s", replayData)
	}

	// 4. Delegated remote task watcher streams remote events & updates local mirrored task
	peerBTLS, err := peer.NewServerTLSConfig(h.secrets, "peer-b")
	if err != nil {
		t.Fatal(err)
	}
	var mockMu sync.Mutex
	pollNum := 0
	const remoteTaskID = "tsk_remote_watch_1"
	const remoteConvID = "conv_remote_stream"
	remotePeer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/tasks":
			writeJSON(w, http.StatusCreated, map[string]any{
				"task": &state.Task{
					TaskID:         remoteTaskID,
					TraceID:        "trc_remote_1",
					HopChain:       []string{"node-b", "peer-b"},
					MaxHops:        4,
					SenderNode:     "node-b",
					RecipientNode:  "peer-b",
					Capability:     "project.analyze",
					Status:         "running",
					ConversationID: remoteConvID,
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/tasks/"+remoteTaskID:
			mockMu.Lock()
			pollNum++
			n := pollNum
			mockMu.Unlock()
			if n == 1 {
				writeJSON(w, http.StatusOK, map[string]any{
					"task": map[string]any{
						"task_id":         remoteTaskID,
						"status":          "running",
						"conversation_id": remoteConvID,
					},
					"events": []map[string]any{
						{
							"id":         10,
							"task_id":    remoteTaskID,
							"event_type": "agy_event",
							"payload": map[string]any{
								"update": map[string]any{
									"sessionUpdate": "agent_message_chunk",
									"content":       map[string]any{"text": "stream-chunk-1"},
								},
							},
							"created_at": time.Now().UTC().Format(time.RFC3339),
						},
					},
				})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"task": map[string]any{
					"task_id":         remoteTaskID,
					"status":          "completed",
					"conversation_id": remoteConvID,
					"result":          map[string]any{"response_text": "stream-chunk-1 done"},
				},
				"events": []map[string]any{
					{
						"id":         11,
						"task_id":    remoteTaskID,
						"event_type": "completed",
						"payload":    map[string]any{"status": "completed"},
						"created_at": time.Now().UTC().Format(time.RFC3339),
					},
				},
			})
		default:
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
		}
	}))
	remotePeer.TLS = peerBTLS
	remotePeer.StartTLS()
	defer remotePeer.Close()

	peersCopy := append([]config.PeerDef(nil), h.bundle.Peers.Peers...)
	peersCopy[1].PrimaryURL = remotePeer.URL
	h.srv.peerClient = peer.NewClient("node-b", h.secrets, peersCopy)

	code, delTask, raw := submitTaskHTTP(t, http.DefaultClient, h.localTS.URL, h.bundle.LocalToken, map[string]any{
		"recipient_node": "peer-b",
		"capability":     "project.analyze",
		"description":    "stream remote",
		"context":        map[string]any{"workspace": h.allowed, "prompt": "stream remote"},
	})
	if code != http.StatusCreated || delTask == nil || delTask.TaskID != remoteTaskID {
		t.Fatalf("delegated submit failed: %d %s", code, string(raw))
	}

	_, chunkFrame := readSSEUntil(t, r2, 4*time.Second, func(evName, d string) bool {
		return evName == "task_event" && strings.Contains(d, "stream-chunk-1")
	})
	if !strings.Contains(chunkFrame, `"node_id":"peer-b"`) {
		t.Fatalf("expected peer-b node_id on streamed remote event, got %s", chunkFrame)
	}
	_, doneFrame := readSSEUntil(t, r2, 4*time.Second, func(evName, d string) bool {
		return evName == "task_updated" && strings.Contains(d, remoteTaskID) && strings.Contains(d, `"completed"`)
	})
	if !strings.Contains(doneFrame, `"completed"`) {
		t.Fatalf("expected completed task_updated frame, got %s", doneFrame)
	}

	stored, err := h.store.GetTask(remoteTaskID)
	if err != nil || stored.Status != "completed" || stored.ConversationID != remoteConvID {
		t.Fatalf("expected mirrored task updated locally, got %+v err=%v", stored, err)
	}
}

func jsonNumberToString(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestCoordinatorConversationLegacySelfHealAndPeerAuthz(t *testing.T) {
	const (
		legacyCoordConv     = "conv-coord-legacy-boss"
		freshCoordConv      = "conv-coord-fresh-boss"
		privateNonCoordConv = "conv-peer-b-private"
	)

	fakeAgyScript := `#!/bin/sh
CONV="conv_worker_new"
PREV=""
for arg in "$@"; do
  if [ "$PREV" = "--conversation" ]; then
    CONV="$arg"
    PREV=""
    continue
  fi
  if [ "$arg" = "--conversation" ]; then
    PREV="--conversation"
  fi
done
echo "{\"type\":\"result\",\"status\":\"SUCCESS\",\"conversation_id\":\"$CONV\",\"text\":\"ok\"}"
`

	h := setupP0Harness(t, fakeAgyScript, func(b *config.Bundle) {
		ws := filepath.Join(b.Node.AllowedPaths[0], "peer-a-ws")
		b.Node.CoordinatorConversations = []string{legacyCoordConv, freshCoordConv}
		b.Peers.Peers[0].AllowedPaths = []string{ws}
		b.Peers.Peers[0].AllowedConversations = []string{legacyCoordConv, freshCoordConv, privateNonCoordConv}
		// peer-b (index 1) and peer-c (index 2) have NO allowed_conversations

		// Pre-seed SQLite DB before server.New runs so startup self-heal is exercised end-to-end.
		preStore, err := state.Open(b.Node.StateDB)
		if err != nil {
			t.Fatalf("pre-open state db: %v", err)
		}
		if err := preStore.UpsertSession(state.Session{
			ConversationID: legacyCoordConv,
			NodeID:         b.Node.NodeID,
			Workspace:      ws,
			Status:         "completed",
			OwnerPrincipal: "peer:peer-b",
		}); err != nil {
			preStore.Close()
			t.Fatalf("seed legacy coordinator session: %v", err)
		}
		if err := preStore.UpsertSession(state.Session{
			ConversationID: privateNonCoordConv,
			NodeID:         b.Node.NodeID,
			Workspace:      ws,
			Status:         "completed",
			OwnerPrincipal: "peer:peer-b",
		}); err != nil {
			preStore.Close()
			t.Fatalf("seed private peer-b session: %v", err)
		}
		if err := preStore.Close(); err != nil {
			t.Fatalf("close pre-seeded state db: %v", err)
		}
	})

	peerCTLS, err := peer.NewClientTLSConfig(h.secrets, "peer-c")
	if err != nil {
		t.Fatalf("peer-c client TLS: %v", err)
	}
	peerCClient := &http.Client{Transport: &http.Transport{TLSClientConfig: peerCTLS}}

	waitTaskDone := func(taskID string) {
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			got, err := h.store.GetTask(taskID)
			if err == nil && (got.Status == "completed" || got.Status == "failed") {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
	}

	// 1. Verify server.New normalized legacy peer:peer-b coordinator row to 'local',
	//    while leaving non-coordinator peer:peer-b row untouched.
	healedSess, err := h.store.GetSession(legacyCoordConv)
	if err != nil || healedSess.OwnerPrincipal != "local" {
		t.Fatalf("expected legacy coordinator session normalized to 'local' on server.New, got sess=%+v err=%v", healedSess, err)
	}
	privSess, err := h.store.GetSession(privateNonCoordConv)
	if err != nil || privSess.OwnerPrincipal != "peer:peer-b" {
		t.Fatalf("expected non-coordinator peer session to remain 'peer:peer-b', got sess=%+v err=%v", privSess, err)
	}

	// 2. Allowlisted peer-a succeeds on normalized coordinator conversation and keeps OwnerPrincipal='local'.
	code, okTask1, raw := submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-a",
		"recipient_node": "node-b",
		"hop_chain":      []string{"peer-a"},
		"capability":     "project.analyze",
		"description":    "boss-to-boss delegation on healed coordinator conv",
		"context": map[string]any{
			"workspace":       h.peerAOnlyWS,
			"conversation_id": legacyCoordConv,
			"prompt":          "hello boss",
		},
	})
	if code != http.StatusCreated || okTask1 == nil {
		t.Fatalf("expected 201 for allowlisted peer-a on coordinator conv, got %d body=%s", code, string(raw))
	}
	waitTaskDone(okTask1.TaskID)
	afterSess1, err := h.store.GetSession(legacyCoordConv)
	if err != nil || afterSess1.OwnerPrincipal != "local" {
		t.Fatalf("expected coordinator session to retain OwnerPrincipal='local', got sess=%+v err=%v", afterSess1, err)
	}

	// 3. First-touch by allowlisted peer-a on an unpersisted coordinator conversation succeeds
	//    and records OwnerPrincipal='local' (never 'peer:peer-a').
	code, okTask2, raw := submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-a",
		"recipient_node": "node-b",
		"hop_chain":      []string{"peer-a"},
		"capability":     "project.analyze",
		"description":    "boss-to-boss first-touch on fresh coordinator conv",
		"context": map[string]any{
			"workspace":       h.peerAOnlyWS,
			"conversation_id": freshCoordConv,
			"prompt":          "first touch boss",
		},
	})
	if code != http.StatusCreated || okTask2 == nil {
		t.Fatalf("expected 201 for allowlisted peer-a first-touching coordinator conv, got %d body=%s", code, string(raw))
	}
	waitTaskDone(okTask2.TaskID)
	afterSess2, err := h.store.GetSession(freshCoordConv)
	if err != nil || afterSess2.OwnerPrincipal != "local" {
		t.Fatalf("expected first-touched coordinator session to persist OwnerPrincipal='local', got sess=%+v err=%v", afterSess2, err)
	}

	// 4. Non-allowlisted peer-c (and former legacy owner peer-b, also not in allowlist) are rejected with 403.
	for _, tc := range []struct {
		peerName string
		client   *http.Client
	}{
		{"peer-c", peerCClient},
		{"peer-b", h.peerBClient},
	} {
		code, _, raw = submitTaskHTTP(t, tc.client, h.peerTS.URL, "", map[string]any{
			"sender_node":    tc.peerName,
			"recipient_node": "node-b",
			"hop_chain":      []string{tc.peerName},
			"capability":     "project.analyze",
			"description":    "unauthorized peer targeting coordinator conv",
			"context": map[string]any{
				"workspace":       h.peerAOnlyWS,
				"conversation_id": legacyCoordConv,
				"prompt":          "should fail",
			},
		})
		if code != http.StatusForbidden {
			t.Fatalf("expected 403 for non-allowlisted %s on coordinator conv, got %d body=%s", tc.peerName, code, string(raw))
		}
	}

	// 5. Non-coordinator peer-private session remains strictly isolated even if listed in peer-a's AllowedConversations.
	code, _, raw = submitTaskHTTP(t, h.peerAClient, h.peerTS.URL, "", map[string]any{
		"sender_node":    "peer-a",
		"recipient_node": "node-b",
		"hop_chain":      []string{"peer-a"},
		"capability":     "project.analyze",
		"description":    "peer-a targeting peer-b private non-coordinator conv",
		"context": map[string]any{
			"workspace":       h.peerAOnlyWS,
			"conversation_id": privateNonCoordConv,
			"prompt":          "should fail",
		},
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for peer-a targeting non-coordinator peer-b session, got %d body=%s", code, string(raw))
	}
}
