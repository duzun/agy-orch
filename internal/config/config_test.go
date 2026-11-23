package config

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestInitCAAndIssueNodeCertSANs(t *testing.T) {
	secretsDir := t.TempDir()
	outDir := filepath.Join(secretsDir, "issued")

	caFiles, err := InitCA(secretsDir, "node-a")
	if err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	if _, err := os.Stat(caFiles["ca_cert"]); err != nil {
		t.Fatalf("ca_cert missing: %v", err)
	}

	nodeBFiles, err := IssueNodeCert(secretsDir, outDir, "node-b",
		[]string{"10.0.0.1", "192.168.10.20", "127.0.0.1"},
		[]string{"node-b", "node-b.local", "node-b.example.test", "localhost"},
	)
	if err != nil {
		t.Fatalf("IssueNodeCert: %v", err)
	}

	// Verify 0600 permissions
	for _, k := range []string{"node_cert", "node_key"} {
		info, err := os.Stat(nodeBFiles[k])
		if err != nil {
			t.Fatalf("stat %s: %v", k, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 for %s, got %o", k, info.Mode().Perm())
		}
	}

	// Parse cert and verify CN, SANs, ExtKeyUsage, and CA signature
	caPEM, err := os.ReadFile(caFiles["ca_cert"])
	if err != nil {
		t.Fatal(err)
	}
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)

	certPEM, err := os.ReadFile(nodeBFiles["node_cert"])
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "node-b" {
		t.Fatalf("expected CN=node-b, got %q", cert.Subject.CommonName)
	}
	if len(cert.IPAddresses) != 3 {
		t.Fatalf("expected 3 IP SANs, got %v", cert.IPAddresses)
	}
	if len(cert.DNSNames) != 4 {
		t.Fatalf("expected 4 DNS SANs, got %v", cert.DNSNames)
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     caPool,
		DNSName:   "node-b.example.test",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("cert verify failed: %v", err)
	}
}

func TestDefaultDeniedPathsIncludeSensitiveDirs(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Fatalf("UserHomeDir: %v", err)
	}
	cfg := DefaultNodeConfig()
	have := map[string]bool{}
	for _, p := range cfg.DeniedPaths {
		have[p] = true
	}
	for _, want := range []string{
		filepath.Join(home, ".gemini"),
		filepath.Join(home, ".ssh"),
		filepath.Join(home, ".gnupg"),
		filepath.Join(home, ".config", "orch", "secrets"),
		"/etc",
	} {
		if !have[want] {
			t.Fatalf("expected %q in default denied_paths, got %v", want, cfg.DeniedPaths)
		}
	}
	if cfg.NodeID == "" {
		t.Fatalf("expected non-empty default NodeID")
	}
}

func TestWorkerBackendDefaultsAndValidation(t *testing.T) {
	cfg := DefaultNodeConfig()
	if cfg.WorkerBackend != "acp" {
		t.Fatalf("expected default worker_backend=acp, got %q", cfg.WorkerBackend)
	}
	if cfg.ACPIdleTTLSec != 25 {
		t.Fatalf("expected default acp_idle_ttl_sec=25, got %d", cfg.ACPIdleTTLSec)
	}
	if cfg.ACPMaxWarmSessions != 8 {
		t.Fatalf("expected default acp_max_warm_sessions=8, got %d", cfg.ACPMaxWarmSessions)
	}

	if b, err := ValidateWorkerBackend(""); err != nil || b != "acp" {
		t.Fatalf("expected empty -> acp, got %q err=%v", b, err)
	}
	if b, err := ValidateWorkerBackend("  PRINT "); err != nil || b != "print" {
		t.Fatalf("expected PRINT -> print, got %q err=%v", b, err)
	}
	if _, err := ValidateWorkerBackend("daemon"); err == nil {
		t.Fatalf("expected unsupported backend to fail validation")
	}

	// Verify Load() picks up custom values from node.yaml and rejects invalid backend
	tmp := t.TempDir()
	yamlOK := "node_id: node-a\nworker_backend: print\nacp_idle_ttl_sec: 40\nacp_max_warm_sessions: 4\n"
	if err := os.WriteFile(filepath.Join(tmp, "node.yaml"), []byte(yamlOK), 0o600); err != nil {
		t.Fatal(err)
	}
	bundle, err := Load(tmp)
	if err != nil {
		t.Fatalf("Load valid node.yaml: %v", err)
	}
	if bundle.Node.WorkerBackend != "print" || bundle.Node.ACPIdleTTLSec != 40 || bundle.Node.ACPMaxWarmSessions != 4 {
		t.Fatalf("unexpected loaded ACP config: %+v", bundle.Node)
	}

	yamlBad := "node_id: node-a\nworker_backend: bogus\n"
	if err := os.WriteFile(filepath.Join(tmp, "node.yaml"), []byte(yamlBad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(tmp); err == nil {
		t.Fatalf("expected Load to reject invalid worker_backend")
	}
}

func TestSecurityDefaultsAndWorkerIsolationGuard(t *testing.T) {
	cfg := DefaultNodeConfig()
	if cfg.AllowPeerRelay {
		t.Fatalf("expected AllowPeerRelay default=false")
	}
	caps := DefaultCapabilitiesConfig().Capabilities
	foundSessList := false
	for _, c := range caps {
		if c.Name == "antigravity.session.list" {
			foundSessList = true
			if !c.LocalOnly {
				t.Fatalf("expected antigravity.session.list LocalOnly=true by default")
			}
		}
	}
	if !foundSessList {
		t.Fatalf("missing antigravity.session.list in default capabilities")
	}

	if IsIsolatedWorker() {
		t.Fatalf("expected IsIsolatedWorker=false when unset")
	}
	t.Setenv(EnvWorkerIsolated, "1")
	if !IsIsolatedWorker() {
		t.Fatalf("expected IsIsolatedWorker=true when %s=1", EnvWorkerIsolated)
	}
	if err := CheckNotIsolatedWorker("mcp"); err == nil {
		t.Fatalf("expected CheckNotIsolatedWorker to fail when %s=1", EnvWorkerIsolated)
	}
}

func TestRemoteControlWatchdogConfigNormalizationAndValidation(t *testing.T) {
	def := DefaultNodeConfig()
	rc := def.RemoteControlWatchdog
	if !rc.IsEnabled() || !rc.PeerRestartAllowed() {
		t.Fatalf("expected watchdog enabled and allow_peer_restart=true by default")
	}
	if rc.UnitName != "antigravity-cli-daemon.service" || rc.CheckIntervalSec != 15 || rc.StaleDisconnectSec != 60 || rc.PostWakeGraceSec != 20 || rc.RestartCooldownSec != 30 {
		t.Fatalf("unexpected default watchdog config: %+v", rc)
	}

	tmp := t.TempDir()
	yamlCustom := `node_id: node-a
remote_control_watchdog:
  enabled: false
  allow_peer_restart: false
  check_interval_sec: 2
  unit_name: custom-rc.service
`
	if err := os.WriteFile(filepath.Join(tmp, "node.yaml"), []byte(yamlCustom), 0o600); err != nil {
		t.Fatal(err)
	}
	bundle, err := Load(tmp)
	if err != nil {
		t.Fatalf("Load custom watchdog config: %v", err)
	}
	loaded := bundle.Node.RemoteControlWatchdog
	if loaded.IsEnabled() || loaded.PeerRestartAllowed() {
		t.Fatalf("expected enabled=false and allow_peer_restart=false, got %+v", loaded)
	}
	if loaded.CheckIntervalSec != 5 {
		t.Fatalf("expected min check_interval_sec clamped to 5, got %d", loaded.CheckIntervalSec)
	}
	if loaded.UnitName != "custom-rc.service" {
		t.Fatalf("expected custom unit_name, got %q", loaded.UnitName)
	}

	for _, badUnit := range []string{"-bad.service", "bad/unit.service", "bad unit.service"} {
		yamlBad := "node_id: node-a\nremote_control_watchdog:\n  unit_name: \"" + badUnit + "\"\n"
		if err := os.WriteFile(filepath.Join(tmp, "node.yaml"), []byte(yamlBad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(tmp); err == nil {
			t.Fatalf("expected Load to reject invalid unit_name %q", badUnit)
		}
	}
}
