package config

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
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

	// Default idle-stop must be disabled so existing nodes stay unchanged.
	if rc.IdleStopEnabled() || rc.IdleStopDuration() != 0 || rc.StartInStandby {
		t.Fatalf("expected idle-stop disabled by default, got %+v", rc)
	}
	if rc.ScheduleLeadDuration() != 5*time.Minute {
		t.Fatalf("expected default schedule_lead=5m, got %v", rc.ScheduleLeadDuration())
	}

	yamlIdle := `node_id: node-a
remote_control_watchdog:
  idle_stop_after: 60m
  start_in_standby: true
  schedule_lead: 10m
  activity_watch_paths:
    - /tmp/watch-a
    - /tmp/watch-a
  idle_guard_command: "exit 0"
`
	if err := os.WriteFile(filepath.Join(tmp, "node.yaml"), []byte(yamlIdle), 0o600); err != nil {
		t.Fatal(err)
	}
	bundleIdle, err := Load(tmp)
	if err != nil {
		t.Fatalf("Load idle-stop config: %v", err)
	}
	idleRC := bundleIdle.Node.RemoteControlWatchdog
	if !idleRC.IdleStopEnabled() || idleRC.IdleStopDuration() != 60*time.Minute || !idleRC.StartInStandby {
		t.Fatalf("unexpected idle-stop config: %+v", idleRC)
	}
	if idleRC.ScheduleLeadDuration() != 10*time.Minute || len(idleRC.ActivityWatchPaths) != 1 || idleRC.IdleGuardCommand != "exit 0" {
		t.Fatalf("unexpected schedule/watch/guard config: %+v", idleRC)
	}

	for _, badYAML := range []string{
		"node_id: node-a\nremote_control_watchdog:\n  idle_stop_after: not-a-duration\n",
		"node_id: node-a\nremote_control_watchdog:\n  idle_stop_after: -5m\n",
		"node_id: node-a\nremote_control_watchdog:\n  schedule_lead: -1m\n",
	} {
		if err := os.WriteFile(filepath.Join(tmp, "node.yaml"), []byte(badYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(tmp); err == nil {
			t.Fatalf("expected Load to reject invalid watchdog duration YAML:\n%s", badYAML)
		}
	}
}

func TestMemoryConfigDefaultsAndValidation(t *testing.T) {
	// Zero-config node.yaml should enable memory with sensible defaults under state_db dir.
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	yamlMinimal := "node_id: node-a\nstate_db: " + filepath.Join(dataDir, "state.db") + "\n"
	if err := os.WriteFile(filepath.Join(tmp, "node.yaml"), []byte(yamlMinimal), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := Load(tmp)
	if err != nil {
		t.Fatalf("Load minimal memory defaults: %v", err)
	}
	m := b.Node.Memory
	if !m.IsEnabled() {
		t.Fatalf("expected memory enabled by default")
	}
	if m.DBPath != filepath.Join(dataDir, "memory.db") ||
		m.ExportDir != filepath.Join(dataDir, "memory-view") ||
		m.BackupDir != filepath.Join(dataDir, "backups", "memory") {
		t.Fatalf("unexpected default memory paths: %+v", m)
	}
	if m.ExportDebounceDuration() != 2*time.Second ||
		m.SyncIntervalDuration() != 5*time.Minute ||
		m.BackupIntervalDuration() != 24*time.Hour ||
		m.BackupKeep != 14 ||
		m.GitBackup.Enabled ||
		m.GitBackup.Branch != "main" ||
		m.GitBackup.IntervalDuration() != time.Hour {
		t.Fatalf("unexpected default memory intervals/git config: %+v", m)
	}

	// Explicit enabled: false disables memory cleanly.
	yamlDisabled := "node_id: node-a\nmemory:\n  enabled: false\n"
	if err := os.WriteFile(filepath.Join(tmp, "node.yaml"), []byte(yamlDisabled), 0o600); err != nil {
		t.Fatal(err)
	}
	b2, err := Load(tmp)
	if err != nil {
		t.Fatalf("Load disabled memory: %v", err)
	}
	if b2.Node.Memory.IsEnabled() {
		t.Fatalf("expected memory.enabled=false to disable memory")
	}

	// Invalid durations must fail Load.
	for _, bad := range []string{
		"node_id: node-a\nmemory:\n  export_debounce: bogus\n",
		"node_id: node-a\nmemory:\n  sync_interval: -1m\n",
		"node_id: node-a\nmemory:\n  backup_interval: 0s\n",
		"node_id: node-a\nmemory:\n  git_backup:\n    interval: -5s\n",
	} {
		if err := os.WriteFile(filepath.Join(tmp, "node.yaml"), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(tmp); err == nil {
			t.Fatalf("expected Load to reject invalid memory config:\n%s", bad)
		}
	}
}

func TestPeerURLsValidationAndPeerSecurityConfig(t *testing.T) {
	// EffectiveURLs merges legacy primary/fallback + urls[] in priority order and deduplicates
	p := PeerDef{
		NodeID:      "node-b",
		PrimaryURL:  "https://10.0.0.1:7421/",
		FallbackURL: "https://192.168.10.20:7421",
		URLs: []string{
			"https://192.168.10.20:7421/",
			"https://203.0.113.10:17421",
			"https://[2001:db8::10]:17421/",
		},
	}
	eff := p.EffectiveURLs()
	want := []string{
		"https://10.0.0.1:7421",
		"https://192.168.10.20:7421",
		"https://203.0.113.10:17421",
		"https://[2001:db8::10]:17421",
	}
	if len(eff) != len(want) {
		t.Fatalf("EffectiveURLs len=%d want=%d (%v)", len(eff), len(want), eff)
	}
	for i := range want {
		if eff[i] != want[i] {
			t.Fatalf("EffectiveURLs[%d]=%q want=%q", i, eff[i], want[i])
		}
		if _, err := ValidatePeerURL(eff[i]); err != nil {
			t.Fatalf("ValidatePeerURL(%q) unexpected err: %v", eff[i], err)
		}
	}

	for _, bad := range []string{
		"",
		"http://10.0.0.1:7421",
		"http://127.0.0.1:7421",
		"https://user:pass@203.0.113.10:17421",
		"https://203.0.113.10:99999",
		"https://203.0.113.10:17421?foo=bar",
		"https://",
	} {
		if _, err := ValidatePeerURL(bad); err == nil {
			t.Fatalf("expected ValidatePeerURL(%q) to fail", bad)
		}
	}

	// Load rejects http:// peer URL in peers.yaml
	tmp := t.TempDir()
	badPeers := "peers:\n  - node_id: node-b\n    enabled: true\n    urls:\n      - http://203.0.113.10:17421\n"
	if err := os.WriteFile(filepath.Join(tmp, "peers.yaml"), []byte(badPeers), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(tmp); err == nil {
		t.Fatalf("expected Load to reject http:// URL in peers.yaml")
	}

	// Load trims & deduplicates allowed_conversations and rejects traversal characters
	okPeers := "peers:\n  - node_id: node-b\n    enabled: true\n    urls:\n      - https://203.0.113.10:17421\n    allowed_conversations:\n      - \" conv-shared-1 \"\n      - conv-shared-1\n      - conv-shared-2\n"
	if err := os.WriteFile(filepath.Join(tmp, "peers.yaml"), []byte(okPeers), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedBundle, err := Load(tmp)
	if err != nil {
		t.Fatalf("Load valid allowed_conversations: %v", err)
	}
	gotConvs := loadedBundle.Peers.Peers[0].AllowedConversations
	if len(gotConvs) != 2 || gotConvs[0] != "conv-shared-1" || gotConvs[1] != "conv-shared-2" {
		t.Fatalf("unexpected normalized allowed_conversations: %v", gotConvs)
	}

	badConvPeers := "peers:\n  - node_id: node-b\n    enabled: true\n    allowed_conversations:\n      - \"../escape\"\n"
	if err := os.WriteFile(filepath.Join(tmp, "peers.yaml"), []byte(badConvPeers), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(tmp); err == nil {
		t.Fatalf("expected Load to reject invalid allowed_conversations entry")
	}

	// PeerSecurityConfig normalizes bare IP and CIDR and rejects malformed CIDRs
	norm, err := (PeerSecurityConfig{AllowedCIDRs: []string{"203.0.113.10", "10.0.0.0/24"}}).Normalized()
	if err != nil {
		t.Fatalf("PeerSecurityConfig.Normalized: %v", err)
	}
	if norm.MaxConcurrentConns != 64 || norm.MaxAuthFailsPerMin != 20 || norm.HandshakeTimeoutSec != 5 {
		t.Fatalf("unexpected default peer security values: %+v", norm)
	}
	if len(norm.AllowedCIDRs) != 2 || norm.AllowedCIDRs[0] != "203.0.113.10/32" || norm.AllowedCIDRs[1] != "10.0.0.0/24" {
		t.Fatalf("unexpected normalized CIDRs: %v", norm.AllowedCIDRs)
	}
	if _, err := (PeerSecurityConfig{AllowedCIDRs: []string{"not-a-cidr"}}).Normalized(); err == nil {
		t.Fatalf("expected malformed CIDR to fail validation")
	}
}

func TestInspectCertAndMergeNodeCertSANs(t *testing.T) {
	secretsDir := t.TempDir()
	if _, err := InitCA(secretsDir, "node-a"); err != nil {
		t.Fatal(err)
	}
	issued, err := IssueNodeCertWithDays(secretsDir, secretsDir, "node-b",
		[]string{"10.0.0.1", "192.168.10.20"},
		[]string{"node-b", "node-b.local"},
		365,
	)
	if err != nil {
		t.Fatal(err)
	}

	info, err := InspectCert(issued["node_cert"], issued["ca_cert"])
	if err != nil {
		t.Fatalf("InspectCert: %v", err)
	}
	if info.SubjectCN != "node-b" || !info.VerifiedByCA || info.SHA256Fingerprint == "" || info.DaysRemaining < 360 {
		t.Fatalf("unexpected CertInfo: %+v", info)
	}

	// Merge preserves existing WG/LAN SANs while appending new public IP / DDNS SAN
	ips, dns, err := MergeNodeCertSANs(issued["node_cert"], []string{"203.0.113.10", "10.0.0.1"}, []string{"node-b.example.net", "node-b"})
	if err != nil {
		t.Fatalf("MergeNodeCertSANs: %v", err)
	}
	if len(ips) != 3 || len(dns) != 3 {
		t.Fatalf("expected 3 IPs and 3 DNS SANs after merge, got ips=%v dns=%v", ips, dns)
	}

	bak, err := BackupFileIfExists(issued["node_cert"])
	if err != nil || bak == "" {
		t.Fatalf("BackupFileIfExists: bak=%q err=%v", bak, err)
	}
	if st, err := os.Stat(bak); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 backup file, got err=%v mode=%v", err, st)
	}
}

func TestCoordinatorConversationsConfigParsing(t *testing.T) {
	tmp := t.TempDir()
	yamlOK := `node_id: node-a
coordinator_conversations:
  - " conv-coord-1 "
  - conv-coord-1
  - conv-coord-2
`
	if err := os.WriteFile(filepath.Join(tmp, "node.yaml"), []byte(yamlOK), 0o600); err != nil {
		t.Fatal(err)
	}
	bundle, err := Load(tmp)
	if err != nil {
		t.Fatalf("Load valid coordinator_conversations: %v", err)
	}
	got := bundle.Node.CoordinatorConversations
	if len(got) != 2 || got[0] != "conv-coord-1" || got[1] != "conv-coord-2" {
		t.Fatalf("unexpected coordinator_conversations: %v", got)
	}
	if !bundle.Node.IsCoordinatorConversation("conv-coord-1") || !bundle.Node.IsCoordinatorConversation(" conv-coord-2 ") {
		t.Fatalf("expected IsCoordinatorConversation=true for allowlisted IDs")
	}
	if bundle.Node.IsCoordinatorConversation("conv-regular-worker") || bundle.Node.IsCoordinatorConversation("") {
		t.Fatalf("expected IsCoordinatorConversation=false for non-allowlisted/empty IDs")
	}

	for _, bad := range []string{"../escape", "bad/id", "a,b"} {
		yamlBad := "node_id: node-a\ncoordinator_conversations:\n  - \"" + bad + "\"\n"
		if err := os.WriteFile(filepath.Join(tmp, "node.yaml"), []byte(yamlBad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(tmp); err == nil {
			t.Fatalf("expected Load to reject invalid coordinator_conversations entry %q", bad)
		}
	}
}
