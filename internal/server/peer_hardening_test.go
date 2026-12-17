package server

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"path/filepath"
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

func TestHardenedListenerConcurrencyLimitAndCIDRFilter(t *testing.T) {
	// 1. Concurrency cap (max_concurrent_conns = 2)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()

	var auditMu sync.Mutex
	var auditActions []string
	hl := newHardenedListener(rawLn, config.PeerSecurityConfig{
		MaxConcurrentConns:  2,
		MaxAuthFailsPerMin:  20,
		HandshakeTimeoutSec: 2,
	}, "node-a", func(actor, action, target string, details any) {
		auditMu.Lock()
		auditActions = append(auditActions, action)
		auditMu.Unlock()
	})

	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := hl.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	c1, err := net.DialTimeout("tcp", rawLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	s1 := <-accepted

	c2, err := net.DialTimeout("tcp", rawLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	s2 := <-accepted

	// 3rd simultaneous TCP connection must be dropped immediately before reaching Accept caller
	c3, err := net.DialTimeout("tcp", rawLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	_ = c3.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 1)
	if _, err := c3.Read(buf); err == nil {
		t.Fatalf("expected 3rd connection over max_concurrent_conns=2 to be closed")
	}

	active, rejected := hl.stats()
	if active != 2 || rejected < 1 {
		t.Fatalf("expected active=2 rejected>=1, got active=%d rejected=%d", active, rejected)
	}
	_ = s1.Close()
	_ = s2.Close()

	// Wait briefly for Close to decrement active
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if a, _ := hl.stats(); a == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if a, _ := hl.stats(); a != 0 {
		t.Fatalf("expected active=0 after closing conns, got %d", a)
	}

	// 2. AllowedCIDRs rejects loopback when only 203.0.113.0/24 is permitted
	rawLn2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn2.Close()

	var cidrAudits []string
	hlCIDR := newHardenedListener(rawLn2, config.PeerSecurityConfig{
		MaxConcurrentConns: 4,
		AllowedCIDRs:       []string{"203.0.113.0/24"},
	}, "node-a", func(actor, action, target string, details any) {
		auditMu.Lock()
		cidrAudits = append(cidrAudits, action)
		auditMu.Unlock()
	})
	go func() {
		for {
			c, err := hlCIDR.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	cc, err := net.DialTimeout("tcp", rawLn2.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = cc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	_, readErr := cc.Read(buf)
	_ = cc.Close()
	if readErr == nil {
		t.Fatalf("expected connection outside allowed_cidrs to be closed")
	}
	_, rejCIDR := hlCIDR.stats()
	if rejCIDR < 1 {
		t.Fatalf("expected rejected_conns>=1 for disallowed CIDR, got %d", rejCIDR)
	}
}

func TestHardenedPeerTLSRejectRateLimitAndUIBoundary(t *testing.T) {
	tmp := t.TempDir()
	secrets := filepath.Join(tmp, "secrets")
	if _, err := config.InitCA(secrets, "node-b"); err != nil {
		t.Fatal(err)
	}
	if _, err := config.IssueNodeCert(secrets, secrets, "node-b", []string{"127.0.0.1"}, []string{"node-b", "localhost"}); err != nil {
		t.Fatal(err)
	}
	if _, err := config.IssueNodeCert(secrets, secrets, "node-a", []string{"127.0.0.1"}, []string{"node-a", "localhost"}); err != nil {
		t.Fatal(err)
	}

	nodeCfg := config.DefaultNodeConfig()
	nodeCfg.NodeID = "node-b"
	nodeCfg.StateDB = filepath.Join(tmp, "node-b.db")
	nodeCfg.RuntimeDir = filepath.Join(tmp, "node-b_run")
	nodeCfg.AllowedPaths = []string{tmp}
	nodeCfg.PeerSecurity = config.PeerSecurityConfig{
		MaxConcurrentConns:  16,
		MaxAuthFailsPerMin:  3,
		HandshakeTimeoutSec: 3,
	}

	st, err := state.Open(nodeCfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	bundle := &config.Bundle{
		SecretsDir:   secrets,
		LocalToken:   "node-b-token-1234567890abcdef",
		Node:         nodeCfg,
		Capabilities: config.DefaultCapabilitiesConfig(),
		Peers: config.PeersConfig{
			Peers: []config.PeerDef{{NodeID: "node-a", Enabled: true}},
		},
	}
	pol := policy.New(nodeCfg.NodeID, 4, nodeCfg.AllowedPaths, nodeCfg.DeniedPaths, nodeCfg.ApprovalRequired)
	reg := registry.New(bundle.Capabilities.Capabilities, 30*time.Second)
	mgr := worker.New(nodeCfg, st, pol, reg)
	srv := New(bundle, st, pol, reg, mgr, nil)

	srvTLS, err := peer.NewServerTLSConfig(secrets, "node-b")
	if err != nil {
		t.Fatal(err)
	}

	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	peerAddr := probeLn.Addr().String()
	_ = probeLn.Close()

	var auditMu sync.Mutex
	var tlsRejAudits int
	peerMgr := NewPeerListenerManager([]string{peerAddr}, srvTLS, srv.PeerHandler(), nodeCfg.NodeID, func(actor, action, target string, details any) {
		if action == "peer.tls_rejected" {
			auditMu.Lock()
			tlsRejAudits++
			auditMu.Unlock()
		}
	})
	peerMgr.SetSecurityConfig(nodeCfg.PeerSecurity)
	peerMgr.localIPsFn = func() (map[string]bool, error) {
		return map[string]bool{"127.0.0.1": true}, nil
	}
	peerMgr.Reconcile(context.Background())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = peerMgr.Shutdown(ctx)
	})

	// 1. Strictly loopback-only /ui boundary:
	//    ValidateLoopbackListen refuses any non-loopback address.
	for _, bad := range []string{"0.0.0.0:7420", "192.168.10.20:7420", "203.0.113.10:7420", "[::]:7420"} {
		if err := ValidateLoopbackListen(bad); err == nil {
			t.Fatalf("ValidateLoopbackListen unexpectedly accepted non-loopback %q", bad)
		}
	}
	//    Valid mTLS peer cert hitting /ui or /ui/ on peerMux MUST get 404 (never exposed outside localhost!)
	validClientTLS, err := peer.NewPeerClientTLSConfig(secrets, "node-a", "node-b", "node-b")
	if err != nil {
		t.Fatal(err)
	}
	validClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: validClientTLS},
		Timeout:   3 * time.Second,
	}
	for _, uiPath := range []string{"/ui", "/ui/", "/ui/index.html"} {
		resp, err := validClient.Get("https://" + peerAddr + uiPath)
		if err != nil {
			t.Fatalf("mTLS GET %s failed: %v", uiPath, err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 for %s on peer listener, got %d", uiPath, resp.StatusCode)
		}
	}

	// 2. Unauthenticated scanner (no client cert) fails TLS 1.3 handshake and trips per-IP rate limiter
	noCertClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true, // simulates untrusted internet scanner without client cert
			},
			DisableKeepAlives: true,
		},
		Timeout: 2 * time.Second,
	}
	for i := 0; i < 5; i++ {
		resp, err := noCertClient.Get("https://" + peerAddr + "/v1/health")
		if err == nil {
			resp.Body.Close()
			t.Fatalf("scanner attempt %d unexpectedly succeeded without client cert", i)
		}
	}

	// Wait briefly for server ErrorLog goroutines to record TLS rejections
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		snap := peerMgr.Snapshot()
		if len(snap) == 1 && snap[0].RejectedConns >= 3 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	snap := peerMgr.Snapshot()
	if len(snap) != 1 || snap[0].RejectedConns < 3 {
		t.Fatalf("expected rejected_conns>=3 after unauthenticated TLS attempts, got %+v", snap)
	}
	auditMu.Lock()
	gotAudits := tlsRejAudits
	auditMu.Unlock()
	if gotAudits < 1 || gotAudits > 3 {
		t.Fatalf("expected sampled peer.tls_rejected audits in [1..3], got %d", gotAudits)
	}
}
