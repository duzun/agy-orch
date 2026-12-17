package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/duzun/agy-orch/internal/config"
	"github.com/duzun/agy-orch/internal/peer"
	"github.com/duzun/agy-orch/internal/policy"
	"github.com/duzun/agy-orch/internal/registry"
	"github.com/duzun/agy-orch/internal/state"
	"github.com/duzun/agy-orch/internal/worker"
)

func TestPeerListenerManagerDynamicBindAndUnbind(t *testing.T) {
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
	srvTLS, err := peer.NewServerTLSConfig(secrets, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	cliTLS, err := peer.NewClientTLSConfig(secrets, "node-b")
	if err != nil {
		t.Fatal(err)
	}

	// Reserve a free ephemeral loopback port so we have a deterministic explicit address
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	targetAddr := probeLn.Addr().String()
	probeLn.Close()

	var mu sync.Mutex
	ipUp := false
	var audits []string

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "node_id": "node-a"})
	})

	mgr := NewPeerListenerManager(
		[]string{targetAddr, "198.51.100.10:7421"},
		srvTLS,
		handler,
		"node-a",
		func(actor, action, target string, details any) {
			mu.Lock()
			audits = append(audits, action+":"+target)
			mu.Unlock()
		},
	)
	mgr.localIPsFn = func() (map[string]bool, error) {
		mu.Lock()
		defer mu.Unlock()
		if ipUp {
			return map[string]bool{"127.0.0.1": true}, nil
		}
		return map[string]bool{}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Startup with absent IPs: non-fatal, both listeners report pending
	mgr.Reconcile(ctx)
	snap := mgr.Snapshot()
	if len(snap) != 2 || snap[0].State != "pending" || snap[1].State != "pending" {
		t.Fatalf("expected both listeners pending when IPs absent, got %+v", snap)
	}

	// 2. Interface IP comes up -> targetAddr binds and serves mTLS while absent IP stays pending
	mu.Lock()
	ipUp = true
	mu.Unlock()
	mgr.Reconcile(ctx)

	snap = mgr.Snapshot()
	if snap[0].State != "bound" || snap[0].BoundSince == "" || snap[0].LastError != "" {
		t.Fatalf("expected %s bound, got %+v", targetAddr, snap[0])
	}
	if snap[1].State != "pending" {
		t.Fatalf("expected absent IP listener still pending, got %+v", snap[1])
	}

	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: cliTLS},
		Timeout:   2 * time.Second,
	}
	resp, err := client.Get("https://" + targetAddr + "/v1/health")
	if err != nil {
		t.Fatalf("mTLS GET bound peer listener failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from bound peer listener, got %d", resp.StatusCode)
	}

	// 3. Interface IP disappears -> stale listener shuts down and transitions back to pending
	mu.Lock()
	ipUp = false
	mu.Unlock()
	mgr.Reconcile(ctx)

	snap = mgr.Snapshot()
	if snap[0].State != "pending" || snap[0].BoundSince != "" {
		t.Fatalf("expected %s unbound -> pending when IP vanished, got %+v", targetAddr, snap[0])
	}

	// 4. Interface IP returns -> cleanly rebinds
	mu.Lock()
	ipUp = true
	mu.Unlock()
	mgr.Reconcile(ctx)
	snap = mgr.Snapshot()
	if snap[0].State != "bound" {
		t.Fatalf("expected %s rebound, got %+v", targetAddr, snap[0])
	}

	shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer shutCancel()
	if err := mgr.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	mu.Lock()
	gotAudits := append([]string(nil), audits...)
	mu.Unlock()
	if len(gotAudits) < 4 {
		t.Fatalf("expected state transition audit entries, got %v", gotAudits)
	}
}

func TestPeerListenerEADDRNOTAVAILAndHealthExposure(t *testing.T) {
	tmp := t.TempDir()
	nodeCfg := config.DefaultNodeConfig()
	nodeCfg.NodeID = "node-a"
	nodeCfg.PeerListen = "198.51.100.2:7421"
	nodeCfg.StateDB = filepath.Join(tmp, "state.db")
	nodeCfg.RuntimeDir = filepath.Join(tmp, "runtime")
	nodeCfg.AllowedPaths = []string{tmp}

	st, err := state.Open(nodeCfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	bundle := &config.Bundle{
		LocalToken:   "test-health-token-1234567890abcdef",
		Node:         nodeCfg,
		Capabilities: config.DefaultCapabilitiesConfig(),
	}
	pol := policy.New(nodeCfg.NodeID, 4, nodeCfg.AllowedPaths, nodeCfg.DeniedPaths, nodeCfg.ApprovalRequired)
	reg := registry.New(bundle.Capabilities.Capabilities, 30*time.Second)
	mgr := worker.New(nodeCfg, st, pol, reg)
	srv := New(bundle, st, pol, reg, mgr, nil)

	peerMgr := NewPeerListenerManager([]string{"198.51.100.2:7421"}, nil, srv.PeerHandler(), nodeCfg.NodeID, nil)
	peerMgr.localIPsFn = func() (map[string]bool, error) {
		// Simulate race where IP appears present but bind returns EADDRNOTAVAIL
		return map[string]bool{"198.51.100.2": true}, nil
	}
	peerMgr.listenFn = func(network, address string) (net.Listener, error) {
		return nil, fmt.Errorf("listen %s %s: %w", network, address, syscall.EADDRNOTAVAIL)
	}
	peerMgr.Reconcile(context.Background())

	snap := peerMgr.Snapshot()
	if len(snap) != 1 || snap[0].State != "pending" || !errors.Is(syscall.EADDRNOTAVAIL, syscall.EADDRNOTAVAIL) {
		t.Fatalf("expected EADDRNOTAVAIL classified as pending, got %+v", snap)
	}

	srv.SetPeerListenerManager(peerMgr)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	resp := doReq(t, ts, bundle.LocalToken, "GET", "/v1/health", nil)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /v1/health, got %d", resp.StatusCode)
	}
	var body struct {
		Status             string               `json:"status"`
		PeerListenersBound int                  `json:"peer_listeners_bound"`
		PeerListenersTotal int                  `json:"peer_listeners_total"`
		PeerListeners      []PeerListenerStatus `json:"peer_listeners"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Status != "ok" || body.PeerListenersBound != 0 || body.PeerListenersTotal != 1 || len(body.PeerListeners) != 1 {
		t.Fatalf("unexpected /v1/health peer listener payload: %+v", body)
	}
	if body.PeerListeners[0].Addr != "198.51.100.2:7421" || body.PeerListeners[0].State != "pending" {
		t.Fatalf("unexpected peer listener entry: %+v", body.PeerListeners[0])
	}
}
