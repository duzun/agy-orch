package peer

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/duzun/agy-orch/internal/config"
)

func setupPeerTestCerts(t *testing.T) string {
	t.Helper()
	secrets := filepath.Join(t.TempDir(), "secrets")
	if _, err := config.InitCA(secrets, "node-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := config.IssueNodeCert(secrets, secrets, "node-a", []string{"127.0.0.1"}, []string{"node-a", "localhost"}); err != nil {
		t.Fatal(err)
	}
	if _, err := config.IssueNodeCert(secrets, secrets, "node-b", []string{"127.0.0.1"}, []string{"node-b", "localhost"}); err != nil {
		t.Fatal(err)
	}
	if _, err := config.IssueNodeCert(secrets, secrets, "node-c", []string{"127.0.0.1"}, []string{"node-c", "node-b", "localhost"}); err != nil {
		t.Fatal(err)
	}
	return secrets
}

func startMTLSStub(t *testing.T, secrets, nodeID string, handler http.Handler) *httptest.Server {
	t.Helper()
	srvTLS, err := NewServerTLSConfig(secrets, nodeID)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(handler)
	ts.TLS = srvTLS
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts
}

func TestClientMultiURLFailoverStickyAndPriorityFailback(t *testing.T) {
	secrets := setupPeerTestCerts(t)

	var primaryHits, fallbackHits atomic.Int32
	primaryUp := atomic.Bool{}

	primaryTS := startMTLSStub(t, secrets, "node-b", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","route":"primary"}`))
	}))
	fallbackTS := startMTLSStub(t, secrets, "node-b", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","route":"internet"}`))
	}))

	// 1. 3-URL ordered failover: dead1 -> dead2 -> live3 (internet fallback on custom non-443 port)
	cli := NewClient("node-a", secrets, []config.PeerDef{{
		NodeID:  "node-b",
		Enabled: true,
		URLs: []string{
			"https://127.0.0.1:1",
			"https://127.0.0.1:2",
			fallbackTS.URL,
		},
		DialTimeoutMS: 250,
	}})

	health, usedURL, err := cli.Health(context.Background(), "node-b")
	if err != nil {
		t.Fatalf("expected 3-URL failover to succeed on route 3, got err=%v", err)
	}
	if usedURL != fallbackTS.URL || health["route"] != "internet" {
		t.Fatalf("expected usedURL=%s route=internet, got usedURL=%s health=%v", fallbackTS.URL, usedURL, health)
	}

	// 2. Sticky cache: subsequent non-Health RPC uses fallbackTS directly without retrying dead routes
	var nowMu sync.Mutex
	fakeNow := time.Date(2026, 11, 23, 22, 0, 0, 0, time.UTC)
	cli.nowFn = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return fakeNow
	}
	cli.peers["node-b"] = config.PeerDef{
		NodeID:        "node-b",
		Enabled:       true,
		URLs:          []string{primaryTS.URL, fallbackTS.URL},
		DialTimeoutMS: 250,
	}
	cli.setStickyURL("node-b", fallbackTS.URL)

	// Non-health RPC hits sticky fallbackTS without hitting primaryTS
	primaryHits.Store(0)
	fallbackHits.Store(0)
	if _, used, err := cli.Capabilities(context.Background(), "node-b"); err != nil || used != fallbackTS.URL {
		t.Fatalf("expected sticky route %s on Capabilities, got used=%s err=%v", fallbackTS.URL, used, err)
	}
	if primaryHits.Load() != 0 || fallbackHits.Load() != 1 {
		t.Fatalf("expected sticky cache to bypass primary (primary=%d fallback=%d)", primaryHits.Load(), fallbackHits.Load())
	}

	// 3. Health() always probes in priority order and fails back to primary when reachable!
	primaryUp.Store(true)
	if _, used, err := cli.Health(context.Background(), "node-b"); err != nil || used != primaryTS.URL {
		t.Fatalf("expected Health() to fail back to priority route %s, got used=%s err=%v", primaryTS.URL, used, err)
	}
	if primaryHits.Load() != 1 {
		t.Fatalf("expected primary route probed on Health(), got %d", primaryHits.Load())
	}

	// 4. Subsequent Capabilities() now uses refreshed sticky primaryTS!
	if _, used, err := cli.Capabilities(context.Background(), "node-b"); err != nil || used != primaryTS.URL {
		t.Fatalf("expected sticky updated to %s after Health(), got used=%s err=%v", primaryTS.URL, used, err)
	}

	// 5. After stickyTTL expires (61s), non-Health RPC re-prefers priority order
	cli.setStickyURL("node-b", fallbackTS.URL)
	nowMu.Lock()
	fakeNow = fakeNow.Add(61 * time.Second)
	nowMu.Unlock()
	if _, used, err := cli.Capabilities(context.Background(), "node-b"); err != nil || used != primaryTS.URL {
		t.Fatalf("expected expired sticky cache to retry priority route %s, got used=%s err=%v", primaryTS.URL, used, err)
	}
}

func TestClientTLSServerNameWithoutIPSANAndCNPinning(t *testing.T) {
	secrets := filepath.Join(t.TempDir(), "secrets")
	if _, err := config.InitCA(secrets, "node-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := config.IssueNodeCert(secrets, secrets, "node-a", []string{"127.0.0.1"}, []string{"node-a"}); err != nil {
		t.Fatal(err)
	}
	// Deliberately issue node-b cert with NO 127.0.0.1 IP SAN (simulating a rotating public IP / NAT port-forward!)
	if _, err := config.IssueNodeCert(secrets, secrets, "node-b", []string{"10.0.0.1"}, []string{"node-b"}); err != nil {
		t.Fatal(err)
	}
	// Issue node-c cert with DNS SAN "node-b" (attempting to impersonate node-b despite CN=node-c)
	if _, err := config.IssueNodeCert(secrets, secrets, "node-c", []string{"127.0.0.1"}, []string{"node-c", "node-b"}); err != nil {
		t.Fatal(err)
	}

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","node_id":"node-b"}`))
	})

	nodeBTS := startMTLSStub(t, secrets, "node-b", okHandler)
	nodeCTS := startMTLSStub(t, secrets, "node-c", okHandler)

	// 1. Without tls_server_name, dialing raw IP 127.0.0.1 fails strict SAN verification
	cliNoSNI := NewClient("node-a", secrets, []config.PeerDef{{
		NodeID:        "node-b",
		Enabled:       true,
		URLs:          []string{nodeBTS.URL},
		DialTimeoutMS: 500,
	}})
	if _, _, err := cliNoSNI.Health(context.Background(), "node-b"); err == nil {
		t.Fatalf("expected dialing raw IP without matching IP SAN or tls_server_name to fail")
	}

	// 2. With tls_server_name: "node-b", strict TLS 1.3 verification succeeds over raw IP without InsecureSkipVerify!
	cliWithSNI := NewClient("node-a", secrets, []config.PeerDef{{
		NodeID:        "node-b",
		Enabled:       true,
		URLs:          []string{nodeBTS.URL},
		TLSServerName: "node-b",
		DialTimeoutMS: 500,
	}})
	if _, used, err := cliWithSNI.Health(context.Background(), "node-b"); err != nil || used != nodeBTS.URL {
		t.Fatalf("expected tls_server_name verification to succeed over raw IP, got used=%s err=%v", used, err)
	}

	// 3. Impersonation defense: sibling node-c presenting DNS SAN "node-b" but CN "node-c" MUST be rejected!
	cliImpersonated := NewClient("node-a", secrets, []config.PeerDef{{
		NodeID:        "node-b",
		Enabled:       true,
		URLs:          []string{nodeCTS.URL},
		TLSServerName: "node-b",
		DialTimeoutMS: 500,
	}})
	if _, _, err := cliImpersonated.Health(context.Background(), "node-b"); err == nil || !strings.Contains(err.Error(), "does not match expected node") {
		t.Fatalf("expected CN pinning to reject node-c impersonating node-b, got err=%v", err)
	}

	// 4. Plaintext http:// peer URL is strictly rejected by peer.Client
	cliHTTP := NewClient("node-a", secrets, []config.PeerDef{{
		NodeID:  "node-b",
		Enabled: true,
		URLs:    []string{"http://127.0.0.1:7421"},
	}})
	if _, _, err := cliHTTP.Health(context.Background(), "node-b"); err == nil || !strings.Contains(err.Error(), "must use https://") {
		t.Fatalf("expected plaintext http:// peer URL to be rejected, got err=%v", err)
	}
}

func TestCertHotReloadWithoutRestart(t *testing.T) {
	secrets := setupPeerTestCerts(t)

	// Record initial cert serials
	origServerInfo, err := config.InspectCert(filepath.Join(secrets, "node-b.crt"), filepath.Join(secrets, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	origClientInfo, err := config.InspectCert(filepath.Join(secrets, "node-a.crt"), filepath.Join(secrets, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}

	var seenClientSerialMu sync.Mutex
	var seenClientSerial string
	var seenServerSerial string

	srvTLS, err := NewServerTLSConfig(secrets, "node-b")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(ln, srvTLS)
	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
				seenClientSerialMu.Lock()
				seenClientSerial = r.TLS.PeerCertificates[0].SerialNumber.Text(16)
				seenClientSerialMu.Unlock()
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
		}),
	}
	go func() { _ = httpSrv.Serve(tlsLn) }()
	t.Cleanup(func() { _ = httpSrv.Close() })

	baseURL := "https://" + ln.Addr().String()
	cli := NewClient("node-a", secrets, []config.PeerDef{{
		NodeID:        "node-b",
		Enabled:       true,
		URLs:          []string{baseURL},
		TLSServerName: "node-b",
		DialTimeoutMS: 500,
	}})

	// 1. Initial connection uses original certs
	if _, _, err := cli.Health(context.Background(), "node-b"); err != nil {
		t.Fatalf("initial Health: %v", err)
	}
	seenClientSerialMu.Lock()
	firstClientSerial := seenClientSerial
	seenClientSerialMu.Unlock()
	if firstClientSerial != origClientInfo.Serial {
		t.Fatalf("expected initial client serial %s, got %s", origClientInfo.Serial, firstClientSerial)
	}

	// 2. Rotate BOTH server (node-b) and client (node-a) certs on disk with distinct mtime (sleep briefly so FS mtime advances)
	time.Sleep(20 * time.Millisecond)
	if _, err := config.IssueNodeCert(secrets, secrets, "node-b", []string{"127.0.0.1"}, []string{"node-b", "node-b.example.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := config.IssueNodeCert(secrets, secrets, "node-a", []string{"127.0.0.1"}, []string{"node-a"}); err != nil {
		t.Fatal(err)
	}
	newServerInfo, err := config.InspectCert(filepath.Join(secrets, "node-b.crt"), filepath.Join(secrets, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	newClientInfo, err := config.InspectCert(filepath.Join(secrets, "node-a.crt"), filepath.Join(secrets, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if newServerInfo.Serial == origServerInfo.Serial || newClientInfo.Serial == origClientInfo.Serial {
		t.Fatalf("expected rotated certs to have new serials")
	}

	// 3. Next call on the SAME cli and SAME running httpSrv picks up BOTH rotated certs automatically!
	if _, _, err := cli.Health(context.Background(), "node-b"); err != nil {
		t.Fatalf("post-rotation Health failed: %v", err)
	}
	seenClientSerialMu.Lock()
	rotatedClientSerial := seenClientSerial
	seenClientSerialMu.Unlock()
	if rotatedClientSerial != newClientInfo.Serial {
		t.Fatalf("expected hot-reloaded client serial %s, got %s", newClientInfo.Serial, rotatedClientSerial)
	}

	// Verify server presented its rotated cert on a fresh TLS handshake
	verifyTLS, err := NewPeerClientTLSConfig(secrets, "node-a", "node-b", "node-b")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", ln.Addr().String(), verifyTLS)
	if err != nil {
		t.Fatalf("direct TLS dial after rotation: %v", err)
	}
	seenServerSerial = conn.ConnectionState().PeerCertificates[0].SerialNumber.Text(16)
	_ = conn.Close()
	if seenServerSerial != newServerInfo.Serial {
		t.Fatalf("expected hot-reloaded server serial %s, got %s", newServerInfo.Serial, seenServerSerial)
	}
}
