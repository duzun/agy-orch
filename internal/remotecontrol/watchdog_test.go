package remotecontrol

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/duzun/agy-orch/internal/config"
)

type fakeSystemd struct {
	mu             sync.Mutex
	unit           UnitInfo
	showErr        error
	startErr       error
	stopErr        error
	restartErr     error
	rcStartOut     string
	rcStartErr     error
	journalTail    string
	logPath        string
	startCalls     int
	stopCalls      int
	restartCalls   int
	rcStartCalls   int
	onStart        func(*fakeSystemd)
	onStop         func(*fakeSystemd)
	onRestart      func(*fakeSystemd)
	onStartRemoteC func(*fakeSystemd)
}

func (f *fakeSystemd) ShowUnit(ctx context.Context, unit string) (UnitInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.showErr != nil {
		return UnitInfo{}, f.showErr
	}
	return f.unit, nil
}

func (f *fakeSystemd) StartUnit(ctx context.Context, unit string) error {
	f.mu.Lock()
	f.startCalls++
	err := f.startErr
	cb := f.onStart
	if err == nil && cb == nil {
		f.unit.ActiveState = "active"
		f.unit.SubState = "running"
		f.unit.MainPID = 400 + f.startCalls
	}
	f.mu.Unlock()
	if cb != nil {
		cb(f)
	}
	return err
}

func (f *fakeSystemd) StopUnit(ctx context.Context, unit string) error {
	f.mu.Lock()
	f.stopCalls++
	err := f.stopErr
	cb := f.onStop
	if err == nil && cb == nil {
		f.unit.ActiveState = "inactive"
		f.unit.SubState = "dead"
		f.unit.MainPID = 0
	}
	f.mu.Unlock()
	if cb != nil {
		cb(f)
	}
	return err
}

func (f *fakeSystemd) RestartUnit(ctx context.Context, unit string) error {
	f.mu.Lock()
	f.restartCalls++
	err := f.restartErr
	cb := f.onRestart
	f.mu.Unlock()
	if cb != nil {
		cb(f)
	}
	return err
}

func (f *fakeSystemd) StartRemoteControl(ctx context.Context) (string, error) {
	f.mu.Lock()
	f.rcStartCalls++
	out := f.rcStartOut
	err := f.rcStartErr
	cb := f.onStartRemoteC
	f.mu.Unlock()
	if cb != nil {
		cb(f)
	}
	return out, err
}

func (f *fakeSystemd) ReadLogPath(mainPID int) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.logPath
}

func (f *fakeSystemd) ReadJournalTail(ctx context.Context, unit string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.journalTail
}

type fakeProbe struct {
	mu        sync.Mutex
	now       time.Time
	offset    time.Duration
	offsetErr error
	fp        string
	internet  bool
	desktopFP string
}

func (p *fakeProbe) DesktopSessionFingerprint(ctx context.Context) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.desktopFP
}

func (p *fakeProbe) Now() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.now
}

func (p *fakeProbe) Advance(d time.Duration) {
	p.mu.Lock()
	p.now = p.now.Add(d)
	p.mu.Unlock()
}

func (p *fakeProbe) SuspendOffset() (time.Duration, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.offset, p.offsetErr
}

func (p *fakeProbe) NetworkFingerprint() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.fp
}

func (p *fakeProbe) CheckInternet(ctx context.Context, addr string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.internet
}

func writeFakeLog(t *testing.T, dir, content string) string {
	t.Helper()
	p := filepath.Join(dir, "cli-test.log")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseLogHealthConnectedAndDisconnectedStates(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 22, 11, 20, 0, 0, time.FixedZone("EET", 2*3600))

	logContent := `I1122 11:15:34.228118      30 remote_control_v2.go:2250] [remote-control-x-v2] Connection loop exited: WebChannel connection closed
W1122 11:15:37.000000   63041 remote_control_v2.go:2418] WebChannel: XMLHTTP Unknown SID (91016)
E1122 11:15:37.000010   63041 remote_control_v2.go:1603] [remote-control-x-v2] WebChannel error callback triggered: 1
I1122 11:15:37.953818      30 remote_control_v2.go:2363] [remote-control-x-v2] Reconnection attempt 0 failed. Retrying in 2s...
I1122 11:15:43.923439      30 remote_control_v2.go:2363] [remote-control-x-v2] Reconnection attempt 1 failed. Retrying in 3.38s...
I1122 11:15:47.478429      30 remote_control_v2.go:2235] [remote-control-x-v2] Connection status: Connected
I1122 11:16:12.301546  125221 remote_control_v2.go:1871] [remote-control-x-v2] TransportMultiplexer upgraded to authenticated WebRTC DataChannel
`
	lp := writeFakeLog(t, dir, logContent)
	lh := ParseLogHealth(lp, now)
	if lh.State != "connected" {
		t.Fatalf("expected connected after recovery, got %+v", lh)
	}
	if lh.ReconnectFailures != 0 || lh.LastError != "" {
		t.Fatalf("expected ReconnectFailures=0 and LastError empty, got %+v", lh)
	}

	f, err := os.OpenFile(lp, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("I1122 11:18:00.100000      30 remote_control_v2.go:2373] [remote-control-x-v2] Connection ended with error: WebChannel connection closed\n")
	_, _ = f.WriteString("I1122 11:18:05.100000      30 remote_control_v2.go:2363] [remote-control-x-v2] Reconnection attempt 0 failed. Retrying in 2s...\n")
	_, _ = f.WriteString("I1122 11:18:10.100000      30 remote_control_v2.go:2363] [remote-control-x-v2] Reconnection attempt 1 failed. Retrying in 4s...\n")
	_ = f.Close()

	lh2 := ParseLogHealth(lp, now)
	if lh2.State != "disconnected" || lh2.ReconnectFailures != 2 || lh2.LastError == "" {
		t.Fatalf("expected disconnected with 2 failures and LastError, got %+v", lh2)
	}

	idlePath := writeFakeLog(t, t.TempDir(), "I1122 11:19:07.100000   84024 http_helpers.go:760] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels\n")
	lhIdle := ParseLogHealth(idlePath, now)
	if lhIdle.State != "unknown" || lhIdle.LastActivityAt.IsZero() {
		t.Fatalf("expected unknown state with recent LastActivityAt, got %+v", lhIdle)
	}
}

func TestWatchdogAutoRestartsDownUnitAndRespectsInternetAndCooldown(t *testing.T) {
	now := time.Date(2026, 11, 22, 11, 20, 0, 0, time.UTC)
	pr := &fakeProbe{now: now, fp: "wlan0=192.168.1.10", internet: false}
	be := &fakeSystemd{
		unit: UnitInfo{
			LoadState:      "loaded",
			UnitFileState:  "enabled",
			ActiveState:    "inactive",
			SubState:       "dead",
			ExecMainStatus: 0,
		},
	}

	var audits []string
	w := NewWithDeps(config.DefaultRemoteControlWatchdogConfig(), be, pr, func(actor, action, target string, details any) {
		audits = append(audits, actor+":"+action)
	})
	w.SetPostRestartWait(0)

	// 1. Internet unreachable -> must NOT restart
	st := w.EvaluateOnce(context.Background())
	if be.restartCalls != 0 || st.Health != "down" {
		t.Fatalf("expected no restart while offline, calls=%d health=%s", be.restartCalls, st.Health)
	}

	// 2. Internet reachable -> restarts immediately
	pr.mu.Lock()
	pr.internet = true
	pr.mu.Unlock()
	be.onRestart = func(s *fakeSystemd) {
		s.mu.Lock()
		s.unit.ActiveState = "active"
		s.unit.SubState = "running"
		s.unit.MainPID = 100
		s.mu.Unlock()
	}
	st = w.EvaluateOnce(context.Background())
	if be.restartCalls != 1 || st.AutoRestarts != 1 || st.LastRestartReason != "unit_inactive" || st.Health != "healthy" {
		t.Fatalf("expected 1 auto restart and healthy unit, calls=%d st=%+v", be.restartCalls, st)
	}
	if len(audits) != 1 || audits[0] != "watchdog:remote_control.auto_restart" {
		t.Fatalf("expected watchdog audit entry, got %v", audits)
	}

	// 3. Unit drops again immediately -> cooldown (30s * 2^1 = 60s) suppresses storm
	be.mu.Lock()
	be.unit.ActiveState = "failed"
	be.unit.ExecMainStatus = 1
	be.unit.MainPID = 0
	be.mu.Unlock()
	pr.Advance(20 * time.Second)
	st = w.EvaluateOnce(context.Background())
	if be.restartCalls != 1 {
		t.Fatalf("expected exponential cooldown to suppress immediate second restart, got calls=%d", be.restartCalls)
	}

	// 4. After 60s cooldown elapses -> second auto restart triggers
	pr.Advance(45 * time.Second)
	st = w.EvaluateOnce(context.Background())
	if be.restartCalls != 2 || st.AutoRestarts != 2 {
		t.Fatalf("expected second auto restart after cooldown, got calls=%d st=%+v", be.restartCalls, st)
	}
}

func TestWatchdogEscalatesExit3ToRemoteControlStartAndAuthRequired(t *testing.T) {
	now := time.Date(2026, 11, 22, 15, 0, 0, 0, time.UTC)
	pr := &fakeProbe{now: now, fp: "wlan0=192.168.1.5", internet: true}
	be := &fakeSystemd{
		unit: UnitInfo{
			LoadState:      "loaded",
			UnitFileState:  "enabled",
			ActiveState:    "failed",
			SubState:       "failed",
			ExecMainStatus: 3,
		},
		journalTail: "not signed in: run `agy`, sign in, then run `agy remote-control start`",
	}
	be.onStartRemoteC = func(s *fakeSystemd) {
		s.mu.Lock()
		s.unit.ActiveState = "active"
		s.unit.SubState = "running"
		s.unit.ExecMainStatus = 0
		s.unit.MainPID = 444
		s.journalTail = ""
		s.mu.Unlock()
	}

	w := NewWithDeps(config.DefaultRemoteControlWatchdogConfig(), be, pr, nil)
	w.SetPostRestartWait(0)

	// 1. Unit already failed with ExecMainStatus == 3 -> skips systemctl restart and calls StartRemoteControl directly!
	st := w.EvaluateOnce(context.Background())
	if be.restartCalls != 0 || be.rcStartCalls != 1 || st.Health != "healthy" {
		t.Fatalf("expected direct StartRemoteControl recovery, restartCalls=%d rcStartCalls=%d st=%+v", be.restartCalls, be.rcStartCalls, st)
	}

	// 2. Disconnected active unit where systemctl restart fails with ExecMainStatus==3 escalates automatically
	dir := t.TempDir()
	lp := writeFakeLog(t, dir, "I1122 15:02:00.000000      30 remote_control_v2.go:2373] [rc] Connection ended with error: WebChannel connection closed\n")
	lpRecovered := filepath.Join(dir, "cli-recovered.log")
	if err := os.WriteFile(lpRecovered, []byte("I1122 15:03:00.000000      30 remote_control_v2.go:2235] [rc] Connection status: Connected\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	be.mu.Lock()
	be.logPath = lp
	be.onRestart = func(s *fakeSystemd) {
		s.mu.Lock()
		s.unit.ActiveState = "failed"
		s.unit.MainPID = 0
		s.unit.ExecMainStatus = 3
		s.mu.Unlock()
	}
	be.onStartRemoteC = func(s *fakeSystemd) {
		s.mu.Lock()
		s.unit.ActiveState = "active"
		s.unit.SubState = "running"
		s.unit.ExecMainStatus = 0
		s.unit.MainPID = 445
		s.logPath = lpRecovered
		s.journalTail = ""
		s.mu.Unlock()
	}
	be.mu.Unlock()

	pr.Advance(3 * time.Minute)
	st = w.EvaluateOnce(context.Background())
	if be.restartCalls != 1 || be.rcStartCalls != 2 || st.Health != "healthy" {
		t.Fatalf("expected escalation from systemctl_restart to StartRemoteControl, restartCalls=%d rcStartCalls=%d st=%+v", be.restartCalls, be.rcStartCalls, st)
	}

	// 3. When StartRemoteControl ALSO ends in ExecMainStatus == 3 -> auth_required + stops auto-restarting
	be.mu.Lock()
	be.unit = UnitInfo{LoadState: "loaded", UnitFileState: "enabled", ActiveState: "failed", SubState: "failed", ExecMainStatus: 3}
	be.journalTail = "not signed in: run `agy`, sign in, then run `agy remote-control start`"
	be.onStartRemoteC = nil
	be.rcStartErr = errors.New("exit status 3")
	be.mu.Unlock()

	var audits []string
	w2 := NewWithDeps(config.DefaultRemoteControlWatchdogConfig(), be, pr, func(actor, action, target string, details any) {
		audits = append(audits, action)
	})
	w2.SetPostRestartWait(0)

	st = w2.EvaluateOnce(context.Background())
	if st.Health != "auth_required" || !strings.Contains(st.LastError, "not signed in") || be.rcStartCalls != 3 {
		t.Fatalf("expected auth_required with journal last_error, got rcStartCalls=%d st=%+v", be.rcStartCalls, st)
	}
	if len(audits) == 0 || audits[len(audits)-1] != "remote_control.auth_required" {
		t.Fatalf("expected remote_control.auth_required audit, got %v", audits)
	}

	// Next ticks must NOT loop StartRemoteControl while authBlocked
	pr.Advance(5 * time.Minute)
	st = w2.EvaluateOnce(context.Background())
	if be.rcStartCalls != 3 || st.Health != "auth_required" {
		t.Fatalf("expected auth_required to suppress retry loop, got rcStartCalls=%d st=%+v", be.rcStartCalls, st)
	}

	// 4. Manual RestartNow overrides authBlocked and recovers when fixed
	be.mu.Lock()
	be.rcStartErr = nil
	be.onStartRemoteC = func(s *fakeSystemd) {
		s.mu.Lock()
		s.unit.ActiveState = "active"
		s.unit.SubState = "running"
		s.unit.ExecMainStatus = 0
		s.unit.MainPID = 555
		s.journalTail = ""
		s.mu.Unlock()
	}
	be.mu.Unlock()
	pr.Advance(30 * time.Second)
	st, err := w2.RestartNow(context.Background(), "peer:node-b", "revive after sign-in")
	if err != nil || st.Health != "healthy" || be.rcStartCalls != 4 {
		t.Fatalf("expected manual RestartNow to escalate and revive, err=%v rcStartCalls=%d st=%+v", err, be.rcStartCalls, st)
	}
}

func TestWatchdogSkipsNotInstalledAndDisabledUnits(t *testing.T) {
	now := time.Date(2026, 11, 22, 11, 20, 0, 0, time.UTC)
	pr := &fakeProbe{now: now, internet: true}
	be := &fakeSystemd{unit: UnitInfo{LoadState: "not-found", ActiveState: "inactive"}}
	w := NewWithDeps(config.DefaultRemoteControlWatchdogConfig(), be, pr, nil)
	w.SetPostRestartWait(0)

	st := w.EvaluateOnce(context.Background())
	if st.Managed || st.Health != "not_installed" || be.restartCalls != 0 {
		t.Fatalf("expected not_installed unmanaged unit without restart, got %+v calls=%d", st, be.restartCalls)
	}

	be.unit = UnitInfo{LoadState: "loaded", UnitFileState: "disabled", ActiveState: "inactive"}
	st = w.EvaluateOnce(context.Background())
	if st.Managed || st.Health != "disabled" || be.restartCalls != 0 {
		t.Fatalf("expected disabled unmanaged unit without restart, got %+v calls=%d", st, be.restartCalls)
	}
}

func TestWatchdogStaleDisconnectAndSuspendWakeRecovery(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 22, 11, 20, 0, 0, time.Local)
	lp := writeFakeLog(t, dir, "I1122 11:19:00.000000      30 remote_control_v2.go:2235] [rc] Connection status: Connected\n")

	pr := &fakeProbe{now: now, offset: 10 * time.Second, fp: "wlan0=192.168.1.5", internet: true}
	be := &fakeSystemd{
		unit:    UnitInfo{LoadState: "loaded", UnitFileState: "enabled", ActiveState: "active", SubState: "running", MainPID: 42},
		logPath: lp,
	}
	w := NewWithDeps(config.DefaultRemoteControlWatchdogConfig(), be, pr, nil)
	w.SetPostRestartWait(0)

	st := w.EvaluateOnce(context.Background())
	if st.Health != "healthy" || st.ConnectionState != "connected" || be.restartCalls != 0 {
		t.Fatalf("expected healthy baseline, got %+v calls=%d", st, be.restartCalls)
	}

	// Simulate laptop sleep/wake: SuspendOffset jumps by +120s
	pr.Advance(2 * time.Minute)
	pr.mu.Lock()
	pr.offset += 120 * time.Second
	pr.mu.Unlock()

	st = w.EvaluateOnce(context.Background())
	if st.WakeEvents != 1 || st.Health != "degraded" || be.restartCalls != 0 {
		t.Fatalf("expected wake detected and degraded within 20s grace without restart yet, got %+v calls=%d", st, be.restartCalls)
	}

	pr.Advance(25 * time.Second)
	st = w.EvaluateOnce(context.Background())
	if be.restartCalls != 1 || st.LastRestartReason != "post_wake" {
		t.Fatalf("expected post_wake restart after grace period, calls=%d st=%+v", be.restartCalls, st)
	}

	// Second wake where agy DOES reconnect cleanly within grace period
	pr.Advance(3 * time.Minute)
	pr.mu.Lock()
	pr.offset += 60 * time.Second
	pr.mu.Unlock()
	st = w.EvaluateOnce(context.Background())
	if st.WakeEvents != 2 || st.Health != "degraded" {
		t.Fatalf("expected wake event 2, got %+v", st)
	}

	f, err := os.OpenFile(lp, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("I1122 11:25:30.000000      30 remote_control_v2.go:2235] [rc] Connection status: Connected\n")
	_ = f.Close()

	pr.Advance(25 * time.Second)
	st = w.EvaluateOnce(context.Background())
	if be.restartCalls != 1 || st.Health != "healthy" {
		t.Fatalf("expected self-recovered post-wake connection without extra restart, calls=%d st=%+v", be.restartCalls, st)
	}

	// Stuck disconnect for >= StaleDisconnectSec (60s)
	f, err = os.OpenFile(lp, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("I1122 11:26:00.000000      30 remote_control_v2.go:2373] [rc] Connection ended with error: WebChannel connection closed\n")
	_ = f.Close()
	pr.Advance(70 * time.Second)
	st = w.EvaluateOnce(context.Background())
	if be.restartCalls != 2 || st.LastRestartReason != "webchannel_disconnected" {
		t.Fatalf("expected webchannel_disconnected restart, calls=%d st=%+v", be.restartCalls, st)
	}
}

func TestWatchdogManualRestartAndCooldown(t *testing.T) {
	now := time.Date(2026, 11, 22, 11, 20, 0, 0, time.UTC)
	pr := &fakeProbe{now: now, internet: true}
	be := &fakeSystemd{
		unit: UnitInfo{LoadState: "loaded", UnitFileState: "enabled", ActiveState: "active", SubState: "running", MainPID: 77},
	}
	var audits []string
	w := NewWithDeps(config.DefaultRemoteControlWatchdogConfig(), be, pr, func(actor, action, target string, details any) {
		audits = append(audits, actor+":"+action)
	})
	w.SetPostRestartWait(0)

	st, err := w.RestartNow(context.Background(), "peer:node-b", "user requested revive")
	if err != nil {
		t.Fatalf("RestartNow: %v", err)
	}
	if st.ManualRestarts != 1 || st.LastRestartReason != "user requested revive" || be.restartCalls != 1 {
		t.Fatalf("unexpected restart status: %+v calls=%d", st, be.restartCalls)
	}
	if len(audits) != 1 || audits[0] != "peer:node-b:remote_control.restart" {
		t.Fatalf("unexpected audits: %v", audits)
	}

	if _, err := w.RestartNow(context.Background(), "local", "too soon"); !errors.Is(err, ErrCooldownActive) {
		t.Fatalf("expected ErrCooldownActive, got %v", err)
	}
}

func TestParseLogHealthDetectsAndClearsAuthLoss(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 22, 11, 20, 0, 0, time.FixedZone("EET", 2*3600))

	// Auth loss even while WebChannel had previously connected, including timestamp-less prompt line.
	lp := writeFakeLog(t, dir, `I1122 03:05:47.100000      30 remote_control_v2.go:2235] [remote-control-x-v2] Connection status: Connected
I1122 04:42:49.100000      30 auth_provider.go:110] error getting token source: You are not logged into Antigravity
I1122 04:43:49.100000      30 server.go:1200] rpc=has_auth_token has_token=false
Please visit the following URL... Enter the authorization code:
`)
	lh := ParseLogHealth(lp, now)
	if !lh.AuthLost || lh.LastAuthLostAt.IsZero() || !strings.Contains(lh.LastError, "Enter the authorization code") {
		t.Fatalf("expected AuthLost=true with timestamp & LastError, got %+v", lh)
	}

	// Subsequent re-auth and connection clears AuthLost.
	f, err := os.OpenFile(lp, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("Authenticated as user@example.com\n")
	_, _ = f.WriteString("I1122 11:19:00.000000      30 remote_control_v2.go:2235] [remote-control-x-v2] Connection status: Connected\n")
	_ = f.Close()

	lh2 := ParseLogHealth(lp, now)
	if lh2.AuthLost || lh2.State != "connected" || lh2.LastError != "" {
		t.Fatalf("expected AuthLost cleared after Authenticated as + Connected, got %+v", lh2)
	}

	// Remote control disabled & failed to read authorization code also trigger AuthLost.
	lp2 := filepath.Join(dir, "cli-disabled.log")
	content2 := "I1122 10:56:45.000000      30 server.go:5981] Remote control disabled, stopping connection\n" +
		"I1122 10:56:45.100000      30 server.go:5982] failed to read authorization code from stdin: EOF\n"
	if err := os.WriteFile(lp2, []byte(content2), 0o600); err != nil {
		t.Fatal(err)
	}
	lh3 := ParseLogHealth(lp2, now)
	if !lh3.AuthLost || !strings.Contains(lh3.LastError, "failed to read authorization code") {
		t.Fatalf("expected AuthLost for disabled/eof log, got %+v", lh3)
	}
}

func TestWatchdogRecoversLiveAuthLossZombieDaemon(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 22, 10, 57, 0, 0, time.FixedZone("EET", 2*3600))
	lpBad := writeFakeLog(t, dir, `I1122 03:05:47.100000      30 remote_control_v2.go:2235] [remote-control-x-v2] Connection status: Connected
I1122 04:42:49.100000      30 auth_provider.go:110] error getting token source: You are not logged into Antigravity
I1122 04:43:49.100000      30 server.go:1200] rpc=has_auth_token has_token=false
`)
	lpGood := filepath.Join(dir, "cli-good.log")
	if err := os.WriteFile(lpGood, []byte("Authenticated as user@example.com\nI1122 10:57:05.000000      30 remote_control_v2.go:2235] [rc] Connection status: Connected\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	pr := &fakeProbe{now: now, fp: "wlan0=192.168.1.5", internet: true}
	be := &fakeSystemd{
		unit:    UnitInfo{LoadState: "loaded", UnitFileState: "enabled", ActiveState: "active", SubState: "running", MainPID: 300},
		logPath: lpBad,
	}

	// Case 1: StartRemoteControl writes token while keeping same active zombie PID -> Watchdog bounces unit!
	be.onRestart = func(s *fakeSystemd) {
		s.mu.Lock()
		s.unit.MainPID = 301
		s.logPath = lpGood
		s.mu.Unlock()
	}

	w := NewWithDeps(config.DefaultRemoteControlWatchdogConfig(), be, pr, nil)
	w.SetPostRestartWait(0)

	st := w.EvaluateOnce(context.Background())
	if be.rcStartCalls != 1 || be.restartCalls != 1 || st.Health != "healthy" || st.LastRestartReason != "auth_lost" {
		t.Fatalf("expected auth_lost to run StartRemoteControl then RestartUnit when PID stayed same, rc=%d rst=%d st=%+v", be.rcStartCalls, be.restartCalls, st)
	}

	// Case 2: Active zombie where StartRemoteControl fails auth -> enters auth_required and suppresses retry loop.
	be2 := &fakeSystemd{
		unit:       UnitInfo{LoadState: "loaded", UnitFileState: "enabled", ActiveState: "active", SubState: "running", MainPID: 400},
		logPath:    lpBad,
		rcStartOut: "Please visit URL... Enter the authorization code:",
		rcStartErr: errors.New("exit status 3"),
	}
	w2 := NewWithDeps(config.DefaultRemoteControlWatchdogConfig(), be2, pr, nil)
	w2.SetPostRestartWait(0)

	st2 := w2.EvaluateOnce(context.Background())
	if st2.Health != "auth_required" || be2.rcStartCalls != 1 || be2.restartCalls != 0 {
		t.Fatalf("expected auth_required without RestartUnit when StartRemoteControl fails auth, rc=%d rst=%d st=%+v", be2.rcStartCalls, be2.restartCalls, st2)
	}
	pr.Advance(5 * time.Minute)
	st2 = w2.EvaluateOnce(context.Background())
	if be2.rcStartCalls != 1 || st2.Health != "auth_required" {
		t.Fatalf("expected auth_required to suppress retry loop on next tick, rc=%d st=%+v", be2.rcStartCalls, st2)
	}
}

func TestParseLogHealthWebRTCUpgradeDoesNotClearAuthLoss(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 23, 10, 40, 0, 0, time.FixedZone("EET", 2*3600))

	lp := writeFakeLog(t, dir, `I1123 10:35:58.178157      83 server.go:1596] Headless auth: authenticated as "user@example.com"
I1123 10:35:58.760200     214 auth_status_telemetry.go:58] [auth-status] rpc=has_auth_token has_token=true
I1123 10:35:59.277328     285 remote_control_v2.go:2235] [remote-control-x-v2] Connection status: Connected
I1123 10:38:00.933282     434 auth_status_telemetry.go:58] [auth-status] rpc=has_auth_token has_token=false
E1123 10:38:00.971270     752 errorreport.go:282] error getting token source: You are not logged into Antigravity.
I1123 10:38:11.169873    1213 remote_control_v2.go:1871] [remote-control-x-v2] TransportMultiplexer upgraded to authenticated WebRTC DataChannel
I1123 10:38:19.003933     296 mesh_routing.go:1116] [remote-control-x-v2] Applying refreshed authorized key bundle from the signaling poll (keys: 2)
`)
	lh := ParseLogHealth(lp, now)
	if !lh.AuthLost {
		t.Fatalf("expected AuthLost=true to persist across WebRTC DataChannel upgrade and key bundle refresh, got %+v", lh)
	}
	if lh.LastError == "" {
		t.Fatalf("expected LastError preserved while AuthLost=true, got %+v", lh)
	}

	// Explicit auth recovery clears AuthLost
	f, err := os.OpenFile(lp, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("I1123 10:39:00.100000     214 auth_status_telemetry.go:58] [auth-status] rpc=has_auth_token has_token=true\n")
	_ = f.Close()

	lh2 := ParseLogHealth(lp, now)
	if lh2.AuthLost || lh2.LastError != "" {
		t.Fatalf("expected explicit has_token=true to clear AuthLost, got %+v", lh2)
	}
}

func TestMergeSystemdUserEnvAndDesktopSessionFingerprint(t *testing.T) {
	raw := strings.Join([]string{
		"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
		"XDG_RUNTIME_DIR=/run/user/1000",
		"KDE_FULL_SESSION=true",
		"KDE_SESSION_VERSION=6",
		"XDG_CURRENT_DESKTOP=KDE",
		"DISPLAY=:1",
		"WAYLAND_DISPLAY=wayland-0",
		"ORCH_LOCAL_TOKEN=should-never-be-merged",
		"UNRELATED_VAR=ignored",
	}, "\n")
	parsed := parseSystemdUserEnv(raw)
	if parsed["KDE_FULL_SESSION"] != "true" || parsed["DISPLAY"] != ":1" {
		t.Fatalf("unexpected parsed systemd env: %+v", parsed)
	}

	// Pre-login env without desktop indicators returns empty fingerprint
	bootFP := desktopSessionFingerprint(map[string]string{
		"DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
		"XDG_RUNTIME_DIR":          "/run/user/1000",
	})
	if bootFP != "" {
		t.Fatalf("expected empty desktop fingerprint at pre-login boot, got %q", bootFP)
	}
	desktopFP := desktopSessionFingerprint(parsed)
	if desktopFP == "" || !strings.Contains(desktopFP, "KDE_FULL_SESSION=true") || !strings.Contains(desktopFP, "DISPLAY=:1") {
		t.Fatalf("expected non-empty desktop fingerprint, got %q", desktopFP)
	}

	base := []string{
		"HOME=/home/user",
		"PATH=/usr/bin",
		"DISPLAY=:0",
	}
	merged := mergeSystemdUserEnv(base, parsed)
	mergedMap := make(map[string]string, len(merged))
	for _, entry := range merged {
		k, v, _ := strings.Cut(entry, "=")
		mergedMap[k] = v
	}
	if mergedMap["HOME"] != "/home/user" || mergedMap["DISPLAY"] != ":1" || mergedMap["KDE_FULL_SESSION"] != "true" || mergedMap["WAYLAND_DISPLAY"] != "wayland-0" {
		t.Fatalf("unexpected merged env: %+v", mergedMap)
	}
	if _, leaked := mergedMap["ORCH_LOCAL_TOKEN"]; leaked {
		t.Fatalf("mergeSystemdUserEnv must not merge ORCH_LOCAL_TOKEN")
	}
	if _, leaked := mergedMap["UNRELATED_VAR"]; leaked {
		t.Fatalf("mergeSystemdUserEnv must not merge non-allowlisted vars")
	}
}

func TestWatchdogAuthBlockedRecoversOnDesktopSessionAndPeriodicRetry(t *testing.T) {
	now := time.Date(2026, 11, 23, 10, 35, 0, 0, time.UTC)
	pr := &fakeProbe{now: now, fp: "wlan0=192.168.1.5", internet: true, desktopFP: ""}
	be := &fakeSystemd{
		unit: UnitInfo{
			LoadState:      "loaded",
			UnitFileState:  "enabled",
			ActiveState:    "failed",
			SubState:       "failed",
			ExecMainStatus: 3,
		},
		journalTail: "not signed in: run `agy`, sign in, then run `agy remote-control start`",
		rcStartErr:  errors.New("exit status 3"),
	}

	var audits []string
	w := NewWithDeps(config.DefaultRemoteControlWatchdogConfig(), be, pr, func(actor, action, target string, details any) {
		audits = append(audits, action)
	})
	w.SetPostRestartWait(0)

	// 1. Boot before desktop login -> fails auth and enters auth_required
	st := w.EvaluateOnce(context.Background())
	if st.Health != "auth_required" || be.rcStartCalls != 1 {
		t.Fatalf("expected auth_required after initial boot failure, calls=%d st=%+v", be.rcStartCalls, st)
	}

	// 2. 5 minutes later, still pre-login -> suppressed
	pr.Advance(5 * time.Minute)
	st = w.EvaluateOnce(context.Background())
	if st.Health != "auth_required" || be.rcStartCalls != 1 {
		t.Fatalf("expected suppression before desktop session or 10m retry, calls=%d st=%+v", be.rcStartCalls, st)
	}

	// 3. User logs into desktop (KDE/KWallet becomes available) -> immediate headless retry succeeds
	pr.mu.Lock()
	pr.desktopFP = "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus;DISPLAY=:1;KDE_FULL_SESSION=true"
	pr.mu.Unlock()
	be.mu.Lock()
	be.rcStartErr = nil
	be.onStartRemoteC = func(s *fakeSystemd) {
		s.mu.Lock()
		s.unit.ActiveState = "active"
		s.unit.SubState = "running"
		s.unit.ExecMainStatus = 0
		s.unit.MainPID = 777
		s.journalTail = ""
		s.mu.Unlock()
	}
	be.mu.Unlock()

	pr.Advance(15 * time.Second)
	st = w.EvaluateOnce(context.Background())
	if st.Health != "healthy" || be.rcStartCalls != 2 {
		t.Fatalf("expected desktop_session_ready to trigger headless recovery, calls=%d st=%+v", be.rcStartCalls, st)
	}
	foundRetryAudit := false
	for _, a := range audits {
		if a == "remote_control.auth_retry_triggered" {
			foundRetryAudit = true
			break
		}
	}
	if !foundRetryAudit {
		t.Fatalf("expected remote_control.auth_retry_triggered audit, got %v", audits)
	}

	// 4. Periodic slow-cadence retry after 10m when desktopFP does not change
	be2 := &fakeSystemd{
		unit: UnitInfo{
			LoadState:      "loaded",
			UnitFileState:  "enabled",
			ActiveState:    "failed",
			SubState:       "failed",
			ExecMainStatus: 3,
		},
		journalTail: "not signed in",
		rcStartErr:  errors.New("exit status 3"),
	}
	pr2 := &fakeProbe{now: now, fp: "wlan0=192.168.1.5", internet: true, desktopFP: "DISPLAY=:1"}
	w2 := NewWithDeps(config.DefaultRemoteControlWatchdogConfig(), be2, pr2, nil)
	w2.SetPostRestartWait(0)

	st2 := w2.EvaluateOnce(context.Background())
	if st2.Health != "auth_required" || be2.rcStartCalls != 1 {
		t.Fatalf("expected initial auth_required, calls=%d st=%+v", be2.rcStartCalls, st2)
	}
	pr2.Advance(9 * time.Minute)
	_ = w2.EvaluateOnce(context.Background())
	if be2.rcStartCalls != 1 {
		t.Fatalf("expected suppression before 10m cadence, calls=%d", be2.rcStartCalls)
	}
	pr2.Advance(2 * time.Minute)
	_ = w2.EvaluateOnce(context.Background())
	if be2.rcStartCalls != 2 {
		t.Fatalf("expected periodic slow-cadence retry after 10m, calls=%d", be2.rcStartCalls)
	}
}

type fakeActivityProbe struct {
	mu   sync.Mutex
	snap ActivitySnapshot
}

func (p *fakeActivityProbe) Set(snap ActivitySnapshot) {
	p.mu.Lock()
	p.snap = snap
	p.mu.Unlock()
}

func (p *fakeActivityProbe) ProbeActivity(ctx context.Context, now time.Time) ActivitySnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.snap
}

func TestWatchdogIdleStopStateMachineAndFourSignalVeto(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.Local)
	dir := t.TempDir()
	// Signaling keepalive log line should NOT prevent idle-stop.
	lp := writeFakeLog(t, dir, "I1122 12:00:00.000000      30 remote_control_v2.go:2235] [rc] Connection status: Connected\n")

	cfg := config.DefaultRemoteControlWatchdogConfig()
	cfg.IdleStopAfter = "60m"

	be := &fakeSystemd{
		unit: UnitInfo{
			LoadState:     "loaded",
			UnitFileState: "enabled",
			ActiveState:   "active",
			SubState:      "running",
			MainPID:       101,
		},
		logPath: lp,
	}
	pr := &fakeProbe{now: now, fp: "eth0=198.51.100.1", internet: true}
	act := &fakeActivityProbe{}
	appendKeepalive := func(ts time.Time) {
		f, err := os.OpenFile(lp, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString("I" + ts.Format("0102 15:04:05.000000") + "      30 remote_control_v2.go:900] Applying refreshed authorized key bundle from the signaling poll\n")
		_ = f.Close()
	}
	var audits []string
	w := NewWithDeps(cfg, be, pr, func(actor, action, target string, details any) {
		audits = append(audits, action)
	})
	w.SetPostRestartWait(0)
	w.SetActivityProbe(act)

	// Baseline tick seeds activity at t=0.
	st := w.EvaluateOnce(context.Background())
	if st.Standby || st.Health != "healthy" || !st.IdleStopEnabled || st.IdleStopAfterSec != 3600 {
		t.Fatalf("unexpected initial idle-stop status: %+v", st)
	}

	// Signal 1 veto: active worker prevents stop even past 60m.
	pr.Advance(65 * time.Minute)
	appendKeepalive(pr.Now())
	act.Set(ActivitySnapshot{ActiveWorkers: 1})
	st = w.EvaluateOnce(context.Background())
	if st.Standby || be.stopCalls != 0 || st.IdleVetoReason != "active_workers" {
		t.Fatalf("expected active_workers veto, stopCalls=%d st=%+v", be.stopCalls, st)
	}

	// Signal 2 veto: pending/awaiting_approval task prevents stop.
	pr.Advance(65 * time.Minute)
	appendKeepalive(pr.Now())
	act.Set(ActivitySnapshot{ActiveTasks: 2})
	st = w.EvaluateOnce(context.Background())
	if st.Standby || be.stopCalls != 0 || st.IdleVetoReason != "active_tasks" {
		t.Fatalf("expected active_tasks veto, stopCalls=%d st=%+v", be.stopCalls, st)
	}

	// Signal 3 veto: recent transcript/DB user activity within 60m prevents stop.
	pr.Advance(65 * time.Minute)
	appendKeepalive(pr.Now())
	act.Set(ActivitySnapshot{LastUserActivity: pr.Now().Add(-20 * time.Minute)})
	st = w.EvaluateOnce(context.Background())
	if st.Standby || be.stopCalls != 0 {
		t.Fatalf("expected recent LastUserActivity to keep active, stopCalls=%d st=%+v", be.stopCalls, st)
	}

	// Signal 4 veto: scheduled job due soon prevents stop even when idle > 60m.
	pr.Advance(45 * time.Minute) // now 65m since LastUserActivity
	appendKeepalive(pr.Now())
	act.Set(ActivitySnapshot{ScheduledDueSoon: true, ScheduledReason: "cron_due_in_3m"})
	st = w.EvaluateOnce(context.Background())
	if st.Standby || be.stopCalls != 0 || st.IdleVetoReason != "cron_due_in_3m" {
		t.Fatalf("expected scheduled_due_soon veto, stopCalls=%d st=%+v", be.stopCalls, st)
	}

	// Clear all vetoes & emit a periodic signaling key-bundle refresh: must still idle-stop!
	appendKeepalive(pr.Now())

	act.Set(ActivitySnapshot{})
	st = w.EvaluateOnce(context.Background())
	if !st.Standby || st.Health != "standby" || be.stopCalls != 1 || st.IdleStops != 1 {
		t.Fatalf("expected transition to standby, stopCalls=%d st=%+v", be.stopCalls, st)
	}

	// Subsequent watchdog ticks while in standby MUST NOT auto-restart the stopped unit.
	pr.Advance(30 * time.Minute)
	st = w.EvaluateOnce(context.Background())
	if !st.Standby || st.Health != "standby" || be.restartCalls != 0 || be.rcStartCalls != 0 || be.startCalls != 0 {
		t.Fatalf("expected standby to suppress auto-restart, start=%d restart=%d rcStart=%d st=%+v",
			be.startCalls, be.restartCalls, be.rcStartCalls, st)
	}

	// Idempotent WakeNow starts unit once, then second WakeNow is a no-op ("already_running").
	wake1, err := w.WakeNow(context.Background(), "local", "phone_webhook")
	if err != nil || wake1.Action != "started" || wake1.Status.Standby || wake1.Status.Unit.ActiveState != "active" || be.startCalls != 1 {
		t.Fatalf("unexpected first wake: res=%+v err=%v startCalls=%d", wake1, err, be.startCalls)
	}
	wake2, err := w.WakeNow(context.Background(), "local", "phone_webhook")
	if err != nil || wake2.Action != "already_running" || be.startCalls != 1 {
		t.Fatalf("expected second wake to be idempotent already_running, res=%+v err=%v startCalls=%d", wake2, err, be.startCalls)
	}

	// StandbyNow refuses when busy (never stops mid-turn).
	act.Set(ActivitySnapshot{ActiveWorkers: 1})
	if _, err := w.StandbyNow(context.Background(), "local", "manual"); !errors.Is(err, ErrBusy) {
		t.Fatalf("expected ErrBusy on StandbyNow with active worker, got %v", err)
	}

	// StandbyNow succeeds when idle.
	act.Set(ActivitySnapshot{})
	stStandby, err := w.StandbyNow(context.Background(), "local", "manual")
	if err != nil || !stStandby.Standby || stStandby.Health != "standby" || be.stopCalls != 2 {
		t.Fatalf("expected StandbyNow success, err=%v stopCalls=%d st=%+v", err, be.stopCalls, stStandby)
	}

	// Check audit recorded idle_stop, wake, standby.
	seen := map[string]bool{}
	for _, a := range audits {
		seen[a] = true
	}
	for _, want := range []string{"remote_control.idle_stop", "remote_control.wake", "remote_control.standby"} {
		if !seen[want] {
			t.Fatalf("expected audit action %q, got %v", want, audits)
		}
	}
}

func TestWatchdogConcurrentWakeCoalesces(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.Local)
	cfg := config.DefaultRemoteControlWatchdogConfig()
	cfg.IdleStopAfter = "60m"
	cfg.StartInStandby = true

	startedCh := make(chan struct{})
	releaseCh := make(chan struct{})
	be := &fakeSystemd{
		unit: UnitInfo{
			LoadState:     "loaded",
			UnitFileState: "enabled",
			ActiveState:   "inactive",
			SubState:      "dead",
		},
		onStart: func(f *fakeSystemd) {
			close(startedCh)
			<-releaseCh
			f.mu.Lock()
			f.unit.ActiveState = "active"
			f.unit.SubState = "running"
			f.unit.MainPID = 555
			f.mu.Unlock()
		},
	}
	pr := &fakeProbe{now: now, fp: "eth0=198.51.100.1", internet: true}
	w := NewWithDeps(cfg, be, pr, nil)
	w.SetPostRestartWait(0)

	// StartInStandby must NOT auto-start on EvaluateOnce.
	st0 := w.EvaluateOnce(context.Background())
	if !st0.Standby || st0.Health != "standby" || be.startCalls != 0 || be.restartCalls != 0 {
		t.Fatalf("expected StartInStandby to keep daemon stopped, st=%+v", st0)
	}

	var wg sync.WaitGroup
	res1Ch := make(chan WakeResult, 1)
	res2Ch := make(chan WakeResult, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		r, err := w.WakeNow(context.Background(), "local", "req1")
		if err != nil {
			t.Errorf("wake 1 err: %v", err)
		}
		res1Ch <- r
	}()
	<-startedCh

	wg.Add(1)
	go func() {
		defer wg.Done()
		r, err := w.WakeNow(context.Background(), "local", "req2")
		if err != nil {
			t.Errorf("wake 2 err: %v", err)
		}
		res2Ch <- r
	}()
	time.Sleep(25 * time.Millisecond)
	close(releaseCh)
	wg.Wait()

	r1 := <-res1Ch
	r2 := <-res2Ch
	if be.startCalls != 1 {
		t.Fatalf("expected coalesced concurrent wakes to call StartUnit once, got %d", be.startCalls)
	}
	if r1.Action != "started" || r2.Action != "coalesced" {
		t.Fatalf("expected started + coalesced, got r1=%q r2=%q", r1.Action, r2.Action)
	}
	if r2.Status.Unit.ActiveState != "active" || r2.Status.Standby {
		t.Fatalf("expected coalesced caller to observe awake status, got %+v", r2.Status)
	}
}

func TestCompositeActivityProbeWatchPathsAndGuardCommand(t *testing.T) {
	dir := t.TempDir()
	txDir := filepath.Join(dir, "conv-1", ".system_generated", "logs")
	if err := os.MkdirAll(txDir, 0o755); err != nil {
		t.Fatal(err)
	}
	txFile := filepath.Join(txDir, "transcript.jsonl")
	if err := os.WriteFile(txFile, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantTS := time.Now().Truncate(time.Second)
	if err := os.Chtimes(txFile, wantTS, wantTS); err != nil {
		t.Fatal(err)
	}

	p := &CompositeActivityProbe{
		ActiveWorkersFunc: func() int { return 0 },
		TasksProbeFunc:    func() (int, time.Time) { return 0, time.Time{} },
		WatchPaths:        []string{dir},
		IdleGuardCommand:  "echo job_in_2m; exit 1",
		ScheduleLead:      5 * time.Minute,
	}
	snap := p.ProbeActivity(context.Background(), time.Now())
	if !snap.LastUserActivity.Equal(wantTS) {
		t.Fatalf("expected transcript mtime %v, got %v", wantTS, snap.LastUserActivity)
	}
	if !snap.ScheduledDueSoon || snap.ScheduledReason != "job_in_2m" {
		t.Fatalf("expected guard command veto, got %+v", snap)
	}

	p.IdleGuardCommand = "exit 0"
	snap2 := p.ProbeActivity(context.Background(), time.Now())
	if snap2.ScheduledDueSoon {
		t.Fatalf("expected exit 0 guard command not to veto, got %+v", snap2)
	}
}
