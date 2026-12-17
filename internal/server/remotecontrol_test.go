package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/duzun/agy-orch/internal/config"
	"github.com/duzun/agy-orch/internal/peer"
	"github.com/duzun/agy-orch/internal/policy"
	"github.com/duzun/agy-orch/internal/registry"
	"github.com/duzun/agy-orch/internal/remotecontrol"
	"github.com/duzun/agy-orch/internal/state"
	"github.com/duzun/agy-orch/internal/worker"
)

type stubRCBackend struct {
	mu           sync.Mutex
	unit         remotecontrol.UnitInfo
	startCalls   int
	stopCalls    int
	restartCalls int
}

func (s *stubRCBackend) ShowUnit(ctx context.Context, unit string) (remotecontrol.UnitInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.unit, nil
}

func (s *stubRCBackend) StartUnit(ctx context.Context, unit string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.startCalls++
	s.unit.ActiveState = "active"
	s.unit.SubState = "running"
	s.unit.MainPID = 800 + s.startCalls
	return nil
}

func (s *stubRCBackend) StopUnit(ctx context.Context, unit string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopCalls++
	s.unit.ActiveState = "inactive"
	s.unit.SubState = "dead"
	s.unit.MainPID = 0
	return nil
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
func (p *stubRCProbe) NetworkFingerprint() string            { return "eth0=10.0.0.1" }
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

type stubActivityProbe struct {
	mu   sync.Mutex
	snap remotecontrol.ActivitySnapshot
}

func (p *stubActivityProbe) ProbeActivity(ctx context.Context, now time.Time) remotecontrol.ActivitySnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.snap
}

func TestRemoteControlWakeAndStandbyEndpoints(t *testing.T) {
	tmp := t.TempDir()
	nodeCfg := config.DefaultNodeConfig()
	nodeCfg.NodeID = "node-wake"
	nodeCfg.StateDB = filepath.Join(tmp, "state.db")
	nodeCfg.RuntimeDir = filepath.Join(tmp, "run")
	nodeCfg.RemoteControlWatchdog.IdleStopAfter = "60m"
	nodeCfg.RemoteControlWatchdog.StartInStandby = true
	bundle := &config.Bundle{
		Node:         nodeCfg,
		Capabilities: config.DefaultCapabilitiesConfig(),
		LocalToken:   "secret-local-token-never-leaked",
		SecretsDir:   filepath.Join(tmp, "secrets"),
	}
	st, err := state.Open(nodeCfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pol := policy.New(nodeCfg.NodeID, 4, nil, nil, nil)
	reg := registry.New(bundle.Capabilities.Capabilities, time.Minute)
	mgr := worker.New(nodeCfg, st, pol, reg)
	srv := New(bundle, st, pol, reg, mgr, nil)

	be := &stubRCBackend{
		unit: remotecontrol.UnitInfo{
			LoadState:     "loaded",
			UnitFileState: "enabled",
			ActiveState:   "inactive",
			SubState:      "dead",
		},
	}
	pr := &stubRCProbe{now: time.Date(2026, 11, 22, 12, 0, 0, 0, time.Local)}
	act := &stubActivityProbe{}
	rc := remotecontrol.NewWithDeps(nodeCfg.RemoteControlWatchdog, be, pr, nil)
	rc.SetPostRestartWait(0)
	rc.SetActivityProbe(act)
	srv.SetRemoteControl(rc)

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. GET /v1/remote-control/wake (JSON) returns standby status without starting daemon.
	getJSON := doReq(t, ts, bundle.LocalToken, "GET", "/v1/remote-control/wake", nil)
	rawJSON, _ := io.ReadAll(getJSON.Body)
	getJSON.Body.Close()
	if getJSON.StatusCode != http.StatusOK {
		t.Fatalf("GET wake JSON status=%d body=%s", getJSON.StatusCode, string(rawJSON))
	}
	if strings.Contains(string(rawJSON), bundle.LocalToken) {
		t.Fatalf("wake response must never leak local token")
	}
	var payload wakeWebhookPayload
	if err := json.Unmarshal(rawJSON, &payload); err != nil {
		t.Fatalf("unmarshal wake JSON: %v", err)
	}
	if payload.Status != "standby" || payload.Action != "status" || !payload.Standby || be.startCalls != 0 {
		t.Fatalf("unexpected GET wake JSON: %+v startCalls=%d", payload, be.startCalls)
	}

	// 2. GET /v1/remote-control/wake with Accept: text/html returns phone-friendly HTML card.
	reqHTML, _ := http.NewRequest("GET", ts.URL+"/v1/remote-control/wake", nil)
	reqHTML.Header.Set("Authorization", "Bearer "+bundle.LocalToken)
	reqHTML.Header.Set("Accept", "text/html,application/xhtml+xml")
	respHTML, err := http.DefaultClient.Do(reqHTML)
	if err != nil {
		t.Fatal(err)
	}
	bodyHTML, _ := io.ReadAll(respHTML.Body)
	respHTML.Body.Close()
	if respHTML.StatusCode != http.StatusOK || !strings.Contains(respHTML.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("expected text/html status card, status=%d ct=%q", respHTML.StatusCode, respHTML.Header.Get("Content-Type"))
	}
	if !strings.Contains(string(bodyHTML), "STANDBY") || !strings.Contains(string(bodyHTML), "Wake Remote Control") {
		t.Fatalf("unexpected HTML card body: %s", string(bodyHTML))
	}
	if strings.Contains(string(bodyHTML), bundle.LocalToken) {
		t.Fatalf("HTML card must never leak local token")
	}

	// 3. POST /v1/remote-control/wake wakes daemon (action=started), second POST is already_running.
	post1 := doReq(t, ts, bundle.LocalToken, "POST", "/v1/remote-control/wake", map[string]any{"reason": "phone_tap"})
	var p1 wakeWebhookPayload
	_ = json.NewDecoder(post1.Body).Decode(&p1)
	post1.Body.Close()
	if post1.StatusCode != http.StatusOK || p1.Status != "awake" || p1.Action != "started" || p1.Standby || be.startCalls != 1 {
		t.Fatalf("unexpected POST wake 1: code=%d payload=%+v startCalls=%d", post1.StatusCode, p1, be.startCalls)
	}

	post2 := doReq(t, ts, bundle.LocalToken, "POST", "/v1/remote-control/wake", map[string]any{"reason": "phone_tap"})
	var p2 wakeWebhookPayload
	_ = json.NewDecoder(post2.Body).Decode(&p2)
	post2.Body.Close()
	if post2.StatusCode != http.StatusOK || p2.Status != "awake" || p2.Action != "already_running" || be.startCalls != 1 {
		t.Fatalf("unexpected POST wake 2: code=%d payload=%+v startCalls=%d", post2.StatusCode, p2, be.startCalls)
	}

	// 4. POST /v1/remote-control/standby returns 409 Conflict when busy, 200 OK when idle.
	act.mu.Lock()
	act.snap = remotecontrol.ActivitySnapshot{ActiveWorkers: 1}
	act.mu.Unlock()
	busyResp := doReq(t, ts, bundle.LocalToken, "POST", "/v1/remote-control/standby", map[string]any{"reason": "manual"})
	busyResp.Body.Close()
	if busyResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when active worker present, got %d", busyResp.StatusCode)
	}

	act.mu.Lock()
	act.snap = remotecontrol.ActivitySnapshot{}
	act.mu.Unlock()
	okStandby := doReq(t, ts, bundle.LocalToken, "POST", "/v1/remote-control/standby", map[string]any{"reason": "manual"})
	okStandby.Body.Close()
	if okStandby.StatusCode != http.StatusOK || be.stopCalls != 1 {
		t.Fatalf("expected 200 on standby when idle, code=%d stopCalls=%d", okStandby.StatusCode, be.stopCalls)
	}
}

func TestRemoteControlPeerWakeAndNativeCapability(t *testing.T) {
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

	// Node A: starts in standby with allow_peer_restart=true (default)
	nodeACfg := config.DefaultNodeConfig()
	nodeACfg.NodeID = "node-a"
	nodeACfg.StateDB = filepath.Join(tmp, "node-a.db")
	nodeACfg.RuntimeDir = filepath.Join(tmp, "run-a")
	nodeACfg.RemoteControlWatchdog.IdleStopAfter = "60m"
	nodeACfg.RemoteControlWatchdog.StartInStandby = true
	nodeABundle := &config.Bundle{
		Node:         nodeACfg,
		Capabilities: config.DefaultCapabilitiesConfig(),
		Peers: config.PeersConfig{Peers: []config.PeerDef{
			{NodeID: "node-b", PrimaryURL: "https://127.0.0.1:1", Enabled: true},
		}},
		LocalToken: "tok-a-wake",
		SecretsDir: secrets,
	}
	nodeAStore, err := state.Open(nodeACfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	defer nodeAStore.Close()
	nodeAPol := policy.New("node-a", 4, nil, nil, nil)
	nodeAReg := registry.New(nodeABundle.Capabilities.Capabilities, time.Minute)
	nodeAMgr := worker.New(nodeACfg, nodeAStore, nodeAPol, nodeAReg)
	nodeABE := &stubRCBackend{unit: remotecontrol.UnitInfo{
		LoadState: "loaded", UnitFileState: "disabled", ActiveState: "inactive", SubState: "dead",
	}}
	nodeAProbe := &stubRCProbe{now: time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)}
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
	defer nodeAPeerTS.Close()

	nodeALocalTS := httptest.NewServer(nodeASrv.Handler())
	defer nodeALocalTS.Close()

	// Node B: client to node-a, and denies peer wake/restart on itself (allow_peer_restart=false)
	denyPeer := false
	nodeBCfg := config.DefaultNodeConfig()
	nodeBCfg.NodeID = "node-b"
	nodeBCfg.StateDB = filepath.Join(tmp, "node-b.db")
	nodeBCfg.RuntimeDir = filepath.Join(tmp, "run-b")
	nodeBCfg.RemoteControlWatchdog.AllowPeerRestart = &denyPeer
	nodeBCfg.RemoteControlWatchdog.IdleStopAfter = "60m"
	nodeBCfg.RemoteControlWatchdog.StartInStandby = true
	nodeBPeers := []config.PeerDef{
		{NodeID: "node-a", PrimaryURL: nodeAPeerTS.URL, TLSServerName: "node-a", Enabled: true},
	}
	nodeBBundle := &config.Bundle{
		Node:         nodeBCfg,
		Capabilities: config.DefaultCapabilitiesConfig(),
		Peers:        config.PeersConfig{Peers: nodeBPeers},
		LocalToken:   "tok-b-wake",
		SecretsDir:   secrets,
	}
	nodeBStore, err := state.Open(nodeBCfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	defer nodeBStore.Close()
	nodeBPol := policy.New("node-b", 4, nil, nil, nil)
	nodeBReg := registry.New(nodeBBundle.Capabilities.Capabilities, time.Minute)
	nodeBMgr := worker.New(nodeBCfg, nodeBStore, nodeBPol, nodeBReg)
	nodeBBE := &stubRCBackend{unit: remotecontrol.UnitInfo{
		LoadState: "loaded", UnitFileState: "disabled", ActiveState: "inactive", SubState: "dead",
	}}
	nodeBRC := remotecontrol.NewWithDeps(nodeBCfg.RemoteControlWatchdog, nodeBBE, nodeAProbe, nil)
	nodeBRC.SetPostRestartWait(0)
	nodeBMgr.SetRemoteControl(nodeBRC)
	nodeBClient := peer.NewClient("node-b", secrets, nodeBPeers)
	nodeBSrv := New(nodeBBundle, nodeBStore, nodeBPol, nodeBReg, nodeBMgr, nodeBClient)
	nodeBSrv.SetRemoteControl(nodeBRC)

	nodeBLocalTS := httptest.NewServer(nodeBSrv.Handler())
	defer nodeBLocalTS.Close()

	nodeBTLS, err := peer.NewServerTLSConfig(secrets, "node-b")
	if err != nil {
		t.Fatal(err)
	}
	nodeBPeerTS := httptest.NewUnstartedServer(nodeBSrv.PeerHandler())
	nodeBPeerTS.TLS = nodeBTLS
	nodeBPeerTS.StartTLS()
	defer nodeBPeerTS.Close()

	// 1. Peer wake from standby -> awake via node-b local proxy -> node-a peerMux
	wake1 := doReq(t, nodeBLocalTS, nodeBBundle.LocalToken, "POST", "/v1/peers/node-a/remote-control/wake", map[string]any{
		"reason": "user requested remote wake",
	})
	if wake1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on peer remote-control wake, got %d", wake1.StatusCode)
	}
	var w1Body map[string]any
	_ = json.NewDecoder(wake1.Body).Decode(&w1Body)
	wake1.Body.Close()
	if w1Body["status"] != "awake" || w1Body["action"] != "started" || w1Body["peer_url"] != nodeAPeerTS.URL || nodeABE.startCalls != 1 {
		t.Fatalf("unexpected first peer wake response: %+v startCalls=%d", w1Body, nodeABE.startCalls)
	}

	// Verify audit attribution recorded "peer:node-b" on node-a
	audits, err := nodeAStore.ListAudit(20)
	if err != nil {
		t.Fatal(err)
	}
	foundPeerAudit := false
	for _, a := range audits {
		if a.Actor == "peer:node-b" && a.Action == "remote_control.wake" {
			foundPeerAudit = true
			break
		}
	}
	if !foundPeerAudit {
		t.Fatalf("expected peer:node-b remote_control.wake audit on node-a, got %+v", audits)
	}

	// 2. Idempotent repeat peer wake while already awake returns action=already_running without restarting
	wake2 := doReq(t, nodeBLocalTS, nodeBBundle.LocalToken, "POST", "/v1/peers/node-a/remote-control/wake", map[string]any{
		"reason": "repeat wake",
	})
	if wake2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on repeat peer wake, got %d", wake2.StatusCode)
	}
	var w2Body map[string]any
	_ = json.NewDecoder(wake2.Body).Decode(&w2Body)
	wake2.Body.Close()
	if w2Body["status"] != "awake" || w2Body["action"] != "already_running" || nodeABE.startCalls != 1 || nodeABE.restartCalls != 0 {
		t.Fatalf("expected idempotent already_running without restart, got %+v start=%d restart=%d", w2Body, nodeABE.startCalls, nodeABE.restartCalls)
	}

	// 3. allow_peer_restart: false on node-b rejects peer POST /v1/remote-control/wake with 403
	nodeAClientTLS, err := peer.NewClientTLSConfig(secrets, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	nodeADirect := &http.Client{Transport: &http.Transport{TLSClientConfig: nodeAClientTLS}}
	denyReq, _ := http.NewRequest("POST", nodeBPeerTS.URL+"/v1/remote-control/wake", strings.NewReader(`{"reason":"blocked"}`))
	denyReq.Header.Set("Content-Type", "application/json")
	denyResp, err := nodeADirect.Do(denyReq)
	if err != nil {
		t.Fatal(err)
	}
	denyResp.Body.Close()
	if denyResp.StatusCode != http.StatusForbidden || nodeBBE.startCalls != 0 {
		t.Fatalf("expected 403 when allow_peer_restart=false on wake, got %d startCalls=%d", denyResp.StatusCode, nodeBBE.startCalls)
	}

	// 3b. allow_peer_restart: false on node-b also rejects peer remote_control.wake task with 403
	denyTaskReq, _ := http.NewRequest("POST", nodeBPeerTS.URL+"/v1/tasks", strings.NewReader(`{"capability":"remote_control.wake","context":{"reason":"blocked"}}`))
	denyTaskReq.Header.Set("Content-Type", "application/json")
	denyTaskResp, err := nodeADirect.Do(denyTaskReq)
	if err != nil {
		t.Fatal(err)
	}
	denyTaskResp.Body.Close()
	if denyTaskResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on peer remote_control.wake task when allow_peer_restart=false, got %d", denyTaskResp.StatusCode)
	}

	// 4. Native task capability remote_control.wake works locally on node-b (wakes standby -> started)
	taskResp := doReq(t, nodeBLocalTS, nodeBBundle.LocalToken, "POST", "/v1/tasks", map[string]any{
		"capability": "remote_control.wake",
		"context":    map[string]any{"reason": "native capability wake"},
	})
	if taskResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for remote_control.wake task, got %d", taskResp.StatusCode)
	}
	var taskBody struct {
		Task struct {
			Status string `json:"status"`
			Result struct {
				Action string               `json:"action"`
				Status remotecontrol.Status `json:"status"`
			} `json:"result"`
		} `json:"task"`
	}
	_ = json.NewDecoder(taskResp.Body).Decode(&taskBody)
	taskResp.Body.Close()
	if taskBody.Task.Status != "completed" || taskBody.Task.Result.Action != "started" || nodeBBE.startCalls != 1 {
		t.Fatalf("unexpected remote_control.wake task result: %+v startCalls=%d", taskBody.Task, nodeBBE.startCalls)
	}

	// 5. Self-targeting POST /v1/peers/node-b/remote-control/wake routes locally (already_running)
	selfWake := doReq(t, nodeBLocalTS, nodeBBundle.LocalToken, "POST", "/v1/peers/node-b/remote-control/wake", map[string]any{"reason": "self"})
	var selfBody map[string]any
	_ = json.NewDecoder(selfWake.Body).Decode(&selfBody)
	selfWake.Body.Close()
	if selfWake.StatusCode != http.StatusOK || selfBody["action"] != "already_running" {
		t.Fatalf("expected local self-wake already_running, status=%d body=%+v", selfWake.StatusCode, selfBody)
	}
}
