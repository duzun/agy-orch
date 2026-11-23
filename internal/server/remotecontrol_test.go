package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"agy-orch/internal/config"
	"agy-orch/internal/peer"
	"agy-orch/internal/policy"
	"agy-orch/internal/registry"
	"agy-orch/internal/remotecontrol"
	"agy-orch/internal/state"
	"agy-orch/internal/worker"
)

type stubRCBackend struct {
	mu           sync.Mutex
	unit         remotecontrol.UnitInfo
	restartCalls int
}

func (s *stubRCBackend) ShowUnit(ctx context.Context, unit string) (remotecontrol.UnitInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.unit, nil
}

func (s *stubRCBackend) RestartUnit(ctx context.Context, unit string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.restartCalls++
	s.unit.ActiveState = "active"
	s.unit.SubState = "running"
	s.unit.MainPID = 900 + s.restartCalls
	return nil
}

func (s *stubRCBackend) StartRemoteControl(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.restartCalls++
	s.unit.ActiveState = "active"
	s.unit.SubState = "running"
	s.unit.ExecMainStatus = 0
	s.unit.MainPID = 900 + s.restartCalls
	return "started", nil
}

func (s *stubRCBackend) ReadLogPath(mainPID int) string {
	return ""
}

func (s *stubRCBackend) ReadJournalTail(ctx context.Context, unit string) string {
	return ""
}

type stubRCProbe struct {
	mu  sync.Mutex
	now time.Time
}

func (p *stubRCProbe) Now() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.now
}

func (p *stubRCProbe) SuspendOffset() (time.Duration, error) { return 0, nil }
func (p *stubRCProbe) NetworkFingerprint() string              { return "eth0=10.0.0.1" }
func (p *stubRCProbe) CheckInternet(ctx context.Context, addr string) bool {
	return true
}

func TestRemoteControlLocalPeerProxyAndPolicy(t *testing.T) {
	tmp := t.TempDir()
	secrets := filepath.Join(tmp, "secrets")
	if _, err := config.InitCA(secrets, "node-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := config.IssueNodeCert(secrets, secrets, "node-a", []string{"127.0.0.1"}, []string{"node-a", "localhost"}); err != nil {
		t.Fatal(err)
	}
	if _, err := config.IssueNodeCert(secrets, secrets, "node-b", []string{"127.0.0.1"}, []string{"node-b", "localhost"}); err != nil {
		t.Fatal(err)
	}

	// 1. Setup node-a server with stubbed RC watchdog
	nodeACfg := config.DefaultNodeConfig()
	nodeACfg.NodeID = "node-a"
	nodeACfg.StateDB = filepath.Join(tmp, "node-a.db")
	nodeACfg.RuntimeDir = filepath.Join(tmp, "node-a_run")
	nodeAStore, err := state.Open(nodeACfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nodeAStore.Close() })

	nodeABundle := &config.Bundle{
		SecretsDir:   secrets,
		LocalToken:   "node-a-rc-local-token-1234567890",
		Node:         nodeACfg,
		Capabilities: config.DefaultCapabilitiesConfig(),
		Peers: config.PeersConfig{
			Peers: []config.PeerDef{{NodeID: "node-b", Enabled: true}},
		},
	}
	nodeAPol := policy.New("node-a", 4, nodeACfg.AllowedPaths, nodeACfg.DeniedPaths, nodeACfg.ApprovalRequired)
	nodeAReg := registry.New(nodeABundle.Capabilities.Capabilities, 30*time.Second)
	nodeAMgr := worker.New(nodeACfg, nodeAStore, nodeAPol, nodeAReg)
	nodeABE := &stubRCBackend{unit: remotecontrol.UnitInfo{
		LoadState: "loaded", UnitFileState: "enabled", ActiveState: "inactive", SubState: "dead",
	}}
	nodeAProbe := &stubRCProbe{now: time.Date(2026, 11, 22, 11, 20, 0, 0, time.UTC)}
	nodeARC := remotecontrol.NewWithDeps(nodeACfg.RemoteControlWatchdog, nodeABE, nodeAProbe, func(actor, action, target string, details any) {
		_ = nodeAStore.AppendAudit(actor, action, target, details)
	})
	nodeARC.SetPostRestartWait(0)
	nodeAMgr.SetRemoteControl(nodeARC)

	nodeASrv := New(nodeABundle, nodeAStore, nodeAPol, nodeAReg, nodeAMgr, nil)
	nodeASrv.SetRemoteControl(nodeARC)

	nodeATLS, err := peer.NewServerTLSConfig(secrets, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	nodeAPeerTS := httptest.NewUnstartedServer(nodeASrv.PeerHandler())
	nodeAPeerTS.TLS = nodeATLS
	nodeAPeerTS.StartTLS()
	t.Cleanup(nodeAPeerTS.Close)

	// 2. Setup node-b local server pointing at node-a peer server
	nodeBCfg := config.DefaultNodeConfig()
	nodeBCfg.NodeID = "node-b"
	nodeBCfg.StateDB = filepath.Join(tmp, "node-b.db")
	nodeBCfg.RuntimeDir = filepath.Join(tmp, "node-b_run")
	nodeBStore, err := state.Open(nodeBCfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nodeBStore.Close() })

	denyPeer := false
	nodeBCfg.RemoteControlWatchdog.AllowPeerRestart = &denyPeer
	nodeBBundle := &config.Bundle{
		SecretsDir:   secrets,
		LocalToken:   "node-b-rc-local-token-1234567890",
		Node:         nodeBCfg,
		Capabilities: config.DefaultCapabilitiesConfig(),
		Peers: config.PeersConfig{
			Peers: []config.PeerDef{{NodeID: "node-a", PrimaryURL: nodeAPeerTS.URL, Enabled: true}},
		},
	}
	nodeBPol := policy.New("node-b", 4, nodeBCfg.AllowedPaths, nodeBCfg.DeniedPaths, nodeBCfg.ApprovalRequired)
	nodeBReg := registry.New(nodeBBundle.Capabilities.Capabilities, 30*time.Second)
	nodeBMgr := worker.New(nodeBCfg, nodeBStore, nodeBPol, nodeBReg)
	nodeBBE := &stubRCBackend{unit: remotecontrol.UnitInfo{
		LoadState: "loaded", UnitFileState: "enabled", ActiveState: "active", SubState: "running", MainPID: 111,
	}}
	nodeBRC := remotecontrol.NewWithDeps(nodeBCfg.RemoteControlWatchdog, nodeBBE, nodeAProbe, nil)
	nodeBRC.SetPostRestartWait(0)
	nodeBRC.ProbeNow(context.Background())
	nodeBMgr.SetRemoteControl(nodeBRC)
	nodeBPC := peer.NewClient("node-b", secrets, nodeBBundle.Peers.Peers)
	nodeBSrv := New(nodeBBundle, nodeBStore, nodeBPol, nodeBReg, nodeBMgr, nodeBPC)
	nodeBSrv.SetRemoteControl(nodeBRC)

	nodeBLocalTS := httptest.NewServer(nodeBSrv.Handler())
	t.Cleanup(nodeBLocalTS.Close)

	nodeBTLS, err := peer.NewServerTLSConfig(secrets, "node-b")
	if err != nil {
		t.Fatal(err)
	}
	nodeBPeerTS := httptest.NewUnstartedServer(nodeBSrv.PeerHandler())
	nodeBPeerTS.TLS = nodeBTLS
	nodeBPeerTS.StartTLS()
	t.Cleanup(nodeBPeerTS.Close)

	// A. GET /v1/health includes remote_control snapshot
	hResp := doReq(t, nodeBLocalTS, nodeBBundle.LocalToken, "GET", "/v1/health", nil)
	if hResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on health, got %d", hResp.StatusCode)
	}
	var healthBody map[string]any
	_ = json.NewDecoder(hResp.Body).Decode(&healthBody)
	hResp.Body.Close()
	if _, ok := healthBody["remote_control"]; !ok {
		t.Fatalf("expected remote_control object in /v1/health")
	}

	// B. node-b proxies GET /v1/peers/node-a/remote-control over mTLS -> sees down node-a unit
	stResp := doReq(t, nodeBLocalTS, nodeBBundle.LocalToken, "GET", "/v1/peers/node-a/remote-control", nil)
	if stResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on peer remote-control status, got %d", stResp.StatusCode)
	}
	var stBody struct {
		NodeID        string               `json:"node_id"`
		RemoteControl remotecontrol.Status `json:"remote_control"`
	}
	_ = json.NewDecoder(stResp.Body).Decode(&stBody)
	stResp.Body.Close()
	if stBody.NodeID != "node-a" || stBody.RemoteControl.Health != "down" {
		t.Fatalf("expected node-a down status, got %+v", stBody)
	}

	// C. node-b proxies POST /v1/peers/node-a/remote-control/restart -> revives node-a unit!
	rstResp := doReq(t, nodeBLocalTS, nodeBBundle.LocalToken, "POST", "/v1/peers/node-a/remote-control/restart", map[string]any{
		"reason": "revive from node-b",
	})
	if rstResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on peer remote-control restart, got %d", rstResp.StatusCode)
	}
	var rstBody struct {
		RemoteControl remotecontrol.Status `json:"remote_control"`
	}
	_ = json.NewDecoder(rstResp.Body).Decode(&rstBody)
	rstResp.Body.Close()
	if rstBody.RemoteControl.Health != "healthy" || rstBody.RemoteControl.ManualRestarts != 1 {
		t.Fatalf("expected healthy after restart, got %+v", rstBody.RemoteControl)
	}

	// D. Immediate second restart hits 429 cooldown
	rstResp2 := doReq(t, nodeBLocalTS, nodeBBundle.LocalToken, "POST", "/v1/peers/node-a/remote-control/restart", map[string]any{
		"reason": "duplicate",
	})
	rstResp2.Body.Close()
	if rstResp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 cooldown on repeat restart, got %d", rstResp2.StatusCode)
	}

	// E. allow_peer_restart: false blocks peer POST /v1/remote-control/restart with 403
	nodeAClientTLS, err := peer.NewClientTLSConfig(secrets, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	nodeADirect := &http.Client{Transport: &http.Transport{TLSClientConfig: nodeAClientTLS}}
	denyReq, _ := http.NewRequest("POST", nodeBPeerTS.URL+"/v1/remote-control/restart", nil)
	denyResp, err := nodeADirect.Do(denyReq)
	if err != nil {
		t.Fatal(err)
	}
	denyResp.Body.Close()
	if denyResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when allow_peer_restart=false, got %d", denyResp.StatusCode)
	}

	// F. Native task capability remote_control.status works on node-b
	taskResp := doReq(t, nodeBLocalTS, nodeBBundle.LocalToken, "POST", "/v1/tasks", map[string]any{
		"capability": "remote_control.status",
	})
	if taskResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for remote_control.status task, got %d", taskResp.StatusCode)
	}
	taskResp.Body.Close()
}
