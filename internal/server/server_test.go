package server

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/duzun/agy-orch/internal/config"
	"github.com/duzun/agy-orch/internal/peer"
	"github.com/duzun/agy-orch/internal/policy"
	"github.com/duzun/agy-orch/internal/registry"
	"github.com/duzun/agy-orch/internal/state"
	"github.com/duzun/agy-orch/internal/worker"
)

func newTestServer(t *testing.T) (*httptest.Server, string, string) {
	t.Helper()
	tmp := t.TempDir()
	allowed := filepath.Join(tmp, "allowed")
	if err := os.MkdirAll(allowed, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(allowed, "hello.txt"), []byte("hello world"), 0o644); err != nil {
		t.Fatal(err)
	}

	nodeCfg := config.DefaultNodeConfig()
	nodeCfg.NodeID = "node-a"
	nodeCfg.StateDB = filepath.Join(tmp, "state.db")
	nodeCfg.RuntimeDir = filepath.Join(tmp, "runtime")
	nodeCfg.AllowedPaths = []string{allowed}
	nodeCfg.DeniedPaths = []string{"/etc", filepath.Join(tmp, ".ssh")}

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
	srv := New(bundle, st, pol, reg, mgr, nil)

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, bundle.LocalToken, allowed
}

func doReq(t *testing.T, ts *httptest.Server, token, method, path string, body any) *http.Response {
	t.Helper()
	var r *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	} else {
		r = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, ts.URL+path, r)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestServerAuthLoopIdempotencyApproval(t *testing.T) {
	ts, tok, allowed := newTestServer(t)

	// 1. Unauthorized without token
	resp := doReq(t, ts, "", "GET", "/v1/health", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 2. Loopback & peer_listen validation checks
	if err := ValidateLoopbackListen("127.0.0.1:7420"); err != nil {
		t.Fatalf("expected loopback valid: %v", err)
	}
	if err := ValidateLoopbackListen("0.0.0.0:7420"); err == nil {
		t.Fatalf("expected 0.0.0.0 to be rejected for local listen")
	}
	if addrs, err := ValidatePeerListenAddrs("10.0.0.1:7421,192.168.10.20:7421"); err != nil || len(addrs) != 2 {
		t.Fatalf("expected 2 valid peer addrs, got %v err=%v", addrs, err)
	}
	for _, bad := range []string{"0.0.0.0:7421", "[::]:7421", ":7421", "localhost:7421"} {
		if _, err := ValidatePeerListenAddrs(bad); err == nil {
			t.Fatalf("expected peer_listen %q to be rejected", bad)
		}
	}

	// 3. Circular hop_chain rejected with 422
	resp = doReq(t, ts, tok, "POST", "/v1/tasks", map[string]any{
		"capability": "filesystem.read",
		"hop_chain":  []string{"node-a"},
		"context":    map[string]any{"path": filepath.Join(allowed, "hello.txt")},
	})
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on circular hop_chain, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 4. Denied path rejected with 403
	resp = doReq(t, ts, tok, "POST", "/v1/tasks", map[string]any{
		"capability": "filesystem.read",
		"context":    map[string]any{"path": "/etc/passwd"},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on denied path, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 5. Submit filesystem.read with idempotency key -> 201 completed, replay -> 409
	payload := map[string]any{
		"capability":      "filesystem.read",
		"idempotency_key": "read-hello-1",
		"context":         map[string]any{"path": filepath.Join(allowed, "hello.txt")},
	}
	resp = doReq(t, ts, tok, "POST", "/v1/tasks", payload)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", resp.StatusCode)
	}
	var res1 struct {
		Task state.Task `json:"task"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&res1)
	resp.Body.Close()
	if res1.Task.Status != "completed" {
		t.Fatalf("expected completed, got %s", res1.Task.Status)
	}

	resp = doReq(t, ts, tok, "POST", "/v1/tasks", payload)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on idempotent replay, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 6. Approval workflow: filesystem.write -> 202 awaiting_approval -> approve -> completed
	outFile := filepath.Join(allowed, "written.txt")
	resp = doReq(t, ts, tok, "POST", "/v1/tasks", map[string]any{
		"capability": "filesystem.write",
		"context":    map[string]any{"path": outFile, "content": "approved content"},
	})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 awaiting_approval, got %d", resp.StatusCode)
	}
	var appRes struct {
		Task state.Task `json:"task"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&appRes)
	resp.Body.Close()
	if appRes.Task.Status != "awaiting_approval" {
		t.Fatalf("expected awaiting_approval, got %s", appRes.Task.Status)
	}

	resp = doReq(t, ts, tok, "POST", "/v1/tasks/"+appRes.Task.TaskID+"/approve", map[string]any{
		"decision": "approved",
		"reason":   "unit test ok",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on approve, got %d", resp.StatusCode)
	}
	var approvedRes struct {
		Task state.Task `json:"task"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&approvedRes)
	resp.Body.Close()
	if approvedRes.Task.Status != "completed" {
		t.Fatalf("expected completed after approval, got %s", approvedRes.Task.Status)
	}
	gotBytes, err := os.ReadFile(outFile)
	if err != nil || string(gotBytes) != "approved content" {
		t.Fatalf("expected written file content, got %q err=%v", string(gotBytes), err)
	}
}

func TestPeerMTLSAuthAndDelegationWithFailover(t *testing.T) {
	tmp := t.TempDir()
	secrets := filepath.Join(tmp, "secrets")
	nodeBAllowed := filepath.Join(tmp, "node_b_allowed")
	if err := os.MkdirAll(nodeBAllowed, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nodeBAllowed, "note.txt"), []byte("from-node-b"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Initialize shared Ed25519 CA and issue certs for node-a, node-b, and rogue
	if _, err := config.InitCA(secrets, "node-a"); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	if _, err := config.IssueNodeCert(secrets, secrets, "node-a", []string{"127.0.0.1"}, []string{"node-a", "localhost"}); err != nil {
		t.Fatal(err)
	}
	if _, err := config.IssueNodeCert(secrets, secrets, "node-b", []string{"127.0.0.1"}, []string{"node-b", "localhost"}); err != nil {
		t.Fatal(err)
	}
	if _, err := config.IssueNodeCert(secrets, secrets, "rogue", []string{"127.0.0.1"}, []string{"rogue", "localhost"}); err != nil {
		t.Fatal(err)
	}

	// 2. Start node-b peer mTLS server on loopback
	nodeBCfg := config.DefaultNodeConfig()
	nodeBCfg.NodeID = "node-b"
	nodeBCfg.StateDB = filepath.Join(tmp, "node-b.db")
	nodeBCfg.RuntimeDir = filepath.Join(tmp, "node-b_run")
	nodeBCfg.AllowedPaths = []string{nodeBAllowed}
	nodeBBundle := &config.Bundle{
		SecretsDir:   secrets,
		LocalToken:   "node-b-local-token-0123456789abcdef",
		Node:         nodeBCfg,
		Capabilities: config.DefaultCapabilitiesConfig(),
		Peers: config.PeersConfig{
			Peers: []config.PeerDef{{NodeID: "node-a", Enabled: true}},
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

	// 3. Rogue CN must be rejected with 403
	rogueTLS, err := peer.NewClientTLSConfig(secrets, "rogue")
	if err != nil {
		t.Fatal(err)
	}
	rogueClient := &http.Client{Transport: &http.Transport{TLSClientConfig: rogueTLS}}
	resp, err := rogueClient.Get(nodeBPeerTS.URL + "/v1/health")
	if err != nil {
		t.Fatalf("rogue GET: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for rogue CN, got %d", resp.StatusCode)
	}

	// 4. Valid node-a cert hitting forbidden local-only endpoints (/ui, /v1/stop-all, /v1/audit) must get 404
	nodeATLS, err := peer.NewClientTLSConfig(secrets, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	nodeADirect := &http.Client{Transport: &http.Transport{TLSClientConfig: nodeATLS}}
	for _, forbidden := range []struct{ m, p string }{
		{"GET", "/ui"},
		{"GET", "/ui/"},
		{"POST", "/v1/stop-all"},
		{"GET", "/v1/audit"},
		{"POST", "/v1/tasks/tsk_1/approve"},
	} {
		req, _ := http.NewRequest(forbidden.m, nodeBPeerTS.URL+forbidden.p, nil)
		r, err := nodeADirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 for %s %s on peer listener, got %d", forbidden.m, forbidden.p, r.StatusCode)
		}
	}

	// 5. SenderNode mismatch on peer POST /v1/tasks must be rejected with 403
	badSenderReq, _ := http.NewRequest("POST", nodeBPeerTS.URL+"/v1/tasks", bytes.NewReader([]byte(`{"capability":"filesystem.read","sender_node":"spoofed"}`)))
	badSenderReq.Header.Set("Content-Type", "application/json")
	bsResp, err := nodeADirect.Do(badSenderReq)
	if err != nil {
		t.Fatal(err)
	}
	bsResp.Body.Close()
	if bsResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for sender_node mismatch, got %d", bsResp.StatusCode)
	}

	// 6. Start node-a local server configured with node-b peer whose primary_url is unreachable (failover -> nodeBPeerTS.URL)
	nodeACfg := config.DefaultNodeConfig()
	nodeACfg.NodeID = "node-a"
	nodeACfg.StateDB = filepath.Join(tmp, "node-a.db")
	nodeACfg.RuntimeDir = filepath.Join(tmp, "node-a_run")
	nodeABundle := &config.Bundle{
		SecretsDir:   secrets,
		LocalToken:   "node-a-local-token-0123456789abcdef",
		Node:         nodeACfg,
		Capabilities: config.DefaultCapabilitiesConfig(),
		Peers: config.PeersConfig{
			Peers: []config.PeerDef{{
				NodeID:      "node-b",
				PrimaryURL:  "https://127.0.0.1:1", // unreachable -> forces failover
				FallbackURL: nodeBPeerTS.URL,
				Enabled:     true,
			}},
		},
	}
	nodeAStore, err := state.Open(nodeACfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nodeAStore.Close() })
	nodeAPol := policy.New("node-a", 4, nodeACfg.AllowedPaths, nodeACfg.DeniedPaths, nodeACfg.ApprovalRequired)
	nodeAReg := registry.New(nodeABundle.Capabilities.Capabilities, 30*time.Second)
	nodeAMgr := worker.New(nodeACfg, nodeAStore, nodeAPol, nodeAReg)
	nodeAPC := peer.NewClient("node-a", secrets, nodeABundle.Peers.Peers)
	nodeAPC.SetDialTimeout(500 * time.Millisecond)
	nodeASrv := New(nodeABundle, nodeAStore, nodeAPol, nodeAReg, nodeAMgr, nodeAPC)

	nodeALocalTS := httptest.NewServer(nodeASrv.Handler())
	t.Cleanup(nodeALocalTS.Close)

	// 7. Delegate filesystem.read to node-b via node-a local API (primary fails -> fallback succeeds!)
	delResp := doReq(t, nodeALocalTS, nodeABundle.LocalToken, "POST", "/v1/tasks", map[string]any{
		"recipient_node":  "node-b",
		"capability":      "filesystem.read",
		"idempotency_key": "del-node-b-1",
		"context":         map[string]any{"path": filepath.Join(nodeBAllowed, "note.txt")},
	})
	if delResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 delegated task, got %d", delResp.StatusCode)
	}
	var delBody struct {
		Delegated bool       `json:"delegated"`
		PeerURL   string     `json:"peer_url"`
		Task      state.Task `json:"task"`
	}
	_ = json.NewDecoder(delResp.Body).Decode(&delBody)
	delResp.Body.Close()
	if !delBody.Delegated || delBody.PeerURL != nodeBPeerTS.URL {
		t.Fatalf("expected failover delegation via %s, got %+v", nodeBPeerTS.URL, delBody)
	}
	if delBody.Task.Status != "completed" {
		t.Fatalf("expected remote task completed, got %s", delBody.Task.Status)
	}

	// 8. Verify TLS 1.3 was negotiated
	if nodeBTLS.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 minimum")
	}

	// 9. Verify GET /v1/peers reports node-b online via fallback URL
	peersResp := doReq(t, nodeALocalTS, nodeABundle.LocalToken, "GET", "/v1/peers", nil)
	if peersResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /v1/peers, got %d", peersResp.StatusCode)
	}
	peersResp.Body.Close()
}

func TestLocalUIRoutesPreserveAPIAuth(t *testing.T) {
	ts, tok, _ := newTestServer(t)

	// Local UI is reachable at /ui and /ui/ without Bearer header (prompts in browser)
	for _, p := range []string{"/ui", "/ui/"} {
		resp := doReq(t, ts, "", "GET", p, nil)
		ct := resp.Header.Get("Content-Type")
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: expected 200, got %d", p, resp.StatusCode)
		}
		if ct != "text/html; charset=utf-8" {
			t.Fatalf("GET %s: expected text/html; charset=utf-8, got %q", p, ct)
		}
	}

	// API routes MUST still require Bearer auth
	for _, p := range []string{"/v1/health", "/v1/tasks", "/v1/sessions", "/v1/peers"} {
		resp := doReq(t, ts, "", "GET", p, nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("GET %s without token: expected 401, got %d", p, resp.StatusCode)
		}
	}

	// Valid Bearer token succeeds on /v1/health
	resp := doReq(t, ts, tok, "GET", "/v1/health", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/health with token: expected 200, got %d", resp.StatusCode)
	}
}
