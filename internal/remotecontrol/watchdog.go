package remotecontrol

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/duzun/agy-orch/internal/config"
)

var (
	ErrCooldownActive    = errors.New("remote-control restart cooldown active")
	ErrNotInstalled      = errors.New("remote-control systemd unit not found")
	ErrPeerRestartDenied = errors.New("peer restart of remote-control daemon is disabled by policy")
	ErrBusy              = errors.New("remote-control standby refused: active work in progress")
)

type AuditFunc func(actor, action, target string, details any)

type UnitInfo struct {
	LoadState      string `json:"load_state"`
	UnitFileState  string `json:"unit_file_state"`
	ActiveState    string `json:"active_state"`
	SubState       string `json:"sub_state"`
	MainPID        int    `json:"main_pid"`
	ExecMainStatus int    `json:"exec_main_status"`
	NRestarts      int    `json:"n_restarts"`
	ActiveSince    string `json:"active_since,omitempty"`
}

type LogHealth struct {
	State                string    `json:"state"`
	LastConnectedAt      time.Time `json:"last_connected_at,omitempty"`
	LastDisconnectAt     time.Time `json:"last_disconnect_at,omitempty"`
	LastAuthLostAt       time.Time `json:"last_auth_lost_at,omitempty"`
	LastActivityAt       time.Time `json:"last_activity_at,omitempty"`
	LastClientActivityAt time.Time `json:"last_client_activity_at,omitempty"`
	LastError            string    `json:"last_error,omitempty"`
	ReconnectFailures    int       `json:"reconnect_failures"`
	AuthLost             bool      `json:"auth_lost,omitempty"`
}

type Status struct {
	Enabled            bool     `json:"enabled"`
	Managed            bool     `json:"managed"`
	UnitName           string   `json:"unit_name"`
	Health             string   `json:"health"`
	Standby            bool     `json:"standby,omitempty"`
	Unit               UnitInfo `json:"unit"`
	ConnectionState    string   `json:"connection_state"`
	LastConnectedAt    string   `json:"last_connected_at,omitempty"`
	LastDisconnectAt   string   `json:"last_disconnect_at,omitempty"`
	LastActivityAt     string   `json:"last_activity_at,omitempty"`
	LastUserActivityAt string   `json:"last_user_activity_at,omitempty"`
	LastWakeAt         string   `json:"last_wake_at,omitempty"`
	LastIdleStopAt     string   `json:"last_idle_stop_at,omitempty"`
	LastError          string   `json:"last_error,omitempty"`
	ReconnectFailures  int      `json:"reconnect_failures"`
	InternetReachable  *bool    `json:"internet_reachable,omitempty"`
	LastCheckAt        string   `json:"last_check_at,omitempty"`
	LastRestartAt      string   `json:"last_restart_at,omitempty"`
	LastRestartReason  string   `json:"last_restart_reason,omitempty"`
	AutoRestarts       int      `json:"auto_restarts"`
	ManualRestarts     int      `json:"manual_restarts"`
	WakeEvents         int      `json:"wake_events"`
	NetworkChanges     int      `json:"network_changes"`
	IdleStopEnabled    bool     `json:"idle_stop_enabled,omitempty"`
	IdleStopAfterSec   int      `json:"idle_stop_after_sec,omitempty"`
	IdleForSec         int      `json:"idle_for_sec,omitempty"`
	IdleStopETA        string   `json:"idle_stop_eta,omitempty"`
	IdleVetoReason     string   `json:"idle_veto_reason,omitempty"`
	IdleStops          int      `json:"idle_stops,omitempty"`
}

type SystemdBackend interface {
	ShowUnit(ctx context.Context, unit string) (UnitInfo, error)
	StartUnit(ctx context.Context, unit string) error
	StopUnit(ctx context.Context, unit string) error
	RestartUnit(ctx context.Context, unit string) error
	StartRemoteControl(ctx context.Context) (string, error)
	ReadLogPath(mainPID int) string
	ReadJournalTail(ctx context.Context, unit string) string
}

type EnvProbe interface {
	Now() time.Time
	SuspendOffset() (time.Duration, error)
	NetworkFingerprint() string
	CheckInternet(ctx context.Context, addr string) bool
}

// DesktopSessionProber is optionally implemented by EnvProbe to detect when a desktop/keyring
// session (e.g. KDE Plasma / KWallet / GNOME Keyring) becomes available after boot.
type DesktopSessionProber interface {
	DesktopSessionFingerprint(ctx context.Context) string
}

var desktopSessionEnvKeys = []string{
	"DBUS_SESSION_BUS_ADDRESS",
	"XDG_RUNTIME_DIR",
	"KDE_FULL_SESSION",
	"KDE_SESSION_VERSION",
	"KDE_SESSION_UID",
	"XDG_CURRENT_DESKTOP",
	"DESKTOP_SESSION",
	"DISPLAY",
	"WAYLAND_DISPLAY",
	"XDG_CONFIG_DIRS",
	"XDG_DATA_DIRS",
	"XDG_SESSION_TYPE",
	"XDG_SESSION_CLASS",
	"XDG_SESSION_DESKTOP",
	"GNOME_KEYRING_CONTROL",
	"SSH_AUTH_SOCK",
}

var desktopPresenceKeys = []string{
	"KDE_FULL_SESSION",
	"XDG_CURRENT_DESKTOP",
	"DESKTOP_SESSION",
	"DISPLAY",
	"WAYLAND_DISPLAY",
	"GNOME_KEYRING_CONTROL",
}

func parseSystemdUserEnv(raw string) map[string]string {
	out := make(map[string]string)
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) == "" {
			continue
		}
		out[strings.TrimSpace(k)] = v
	}
	return out
}

func querySystemdUserEnv(ctx context.Context) map[string]string {
	ctx2, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx2, "systemctl", "--user", "show-environment")
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		return nil
	}
	return parseSystemdUserEnv(string(out))
}

// mergeSystemdUserEnv merges allowlisted desktop/DBus/keyring session variables from systemd --user
// into baseEnv without importing unrelated variables or ORCH_* secrets.
func mergeSystemdUserEnv(baseEnv []string, systemdEnv map[string]string) []string {
	if len(systemdEnv) == 0 {
		return append([]string(nil), baseEnv...)
	}
	allowed := make(map[string]string, len(desktopSessionEnvKeys))
	for _, k := range desktopSessionEnvKeys {
		if v := strings.TrimSpace(systemdEnv[k]); v != "" {
			allowed[k] = systemdEnv[k]
		}
	}
	if len(allowed) == 0 {
		return append([]string(nil), baseEnv...)
	}

	seen := make(map[string]bool, len(allowed))
	merged := make([]string, 0, len(baseEnv)+len(allowed))
	for _, entry := range baseEnv {
		k, _, ok := strings.Cut(entry, "=")
		if ok {
			if override, match := allowed[k]; match {
				merged = append(merged, k+"="+override)
				seen[k] = true
				continue
			}
		}
		merged = append(merged, entry)
	}
	for _, k := range desktopSessionEnvKeys {
		if seen[k] {
			continue
		}
		if v, ok := allowed[k]; ok {
			merged = append(merged, k+"="+v)
		}
	}
	return merged
}

// desktopSessionFingerprint returns a stable fingerprint when graphical/keyring desktop session
// indicators are present, or "" when only pre-login/boot environment exists.
func desktopSessionFingerprint(env map[string]string) string {
	if len(env) == 0 {
		return ""
	}
	hasDesktop := false
	for _, k := range desktopPresenceKeys {
		if strings.TrimSpace(env[k]) != "" {
			hasDesktop = true
			break
		}
	}
	if !hasDesktop {
		return ""
	}
	keys := append([]string{"DBUS_SESSION_BUS_ADDRESS"}, desktopPresenceKeys...)
	var parts []string
	for _, k := range keys {
		if v := strings.TrimSpace(env[k]); v != "" {
			parts = append(parts, k+"="+v)
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, ";")
}

type osSystemdBackend struct {
	mu     sync.Mutex
	agyBin string
}

func (b *osSystemdBackend) SetAgyBin(bin string) {
	b.mu.Lock()
	b.agyBin = strings.TrimSpace(bin)
	b.mu.Unlock()
}

func (b *osSystemdBackend) resolveAgyBin() string {
	b.mu.Lock()
	bin := b.agyBin
	b.mu.Unlock()
	if bin != "" {
		return bin
	}
	if p, err := exec.LookPath("agy"); err == nil && p != "" {
		return p
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "bin", "agy")
}

func (b *osSystemdBackend) ShowUnit(ctx context.Context, unit string) (UnitInfo, error) {
	ctx2, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(
		ctx2,
		"systemctl", "--user", "show", unit,
		"--property=LoadState,UnitFileState,ActiveState,SubState,MainPID,ExecMainStatus,NRestarts,ActiveEnterTimestamp",
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return UnitInfo{}, fmt.Errorf("systemctl show %s: %v (%s)", unit, err, strings.TrimSpace(stderr.String()))
	}
	return parseSystemdShow(stdout.String()), nil
}

func parseSystemdShow(raw string) UnitInfo {
	var info UnitInfo
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "LoadState":
			info.LoadState = v
		case "UnitFileState":
			info.UnitFileState = v
		case "ActiveState":
			info.ActiveState = v
		case "SubState":
			info.SubState = v
		case "MainPID":
			info.MainPID, _ = strconv.Atoi(v)
		case "ExecMainStatus":
			info.ExecMainStatus, _ = strconv.Atoi(v)
		case "NRestarts":
			info.NRestarts, _ = strconv.Atoi(v)
		case "ActiveEnterTimestamp":
			info.ActiveSince = v
		}
	}
	return info
}

func (b *osSystemdBackend) StartUnit(ctx context.Context, unit string) error {
	ctx2, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx2, "systemctl", "--user", "start", unit)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return fmt.Errorf("systemctl start %s: %v (%s)", unit, err, msg)
		}
		return fmt.Errorf("systemctl start %s: %w", unit, err)
	}
	return nil
}

func (b *osSystemdBackend) StopUnit(ctx context.Context, unit string) error {
	ctx2, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx2, "systemctl", "--user", "stop", unit)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return fmt.Errorf("systemctl stop %s: %v (%s)", unit, err, msg)
		}
		return fmt.Errorf("systemctl stop %s: %w", unit, err)
	}
	return nil
}

func (b *osSystemdBackend) RestartUnit(ctx context.Context, unit string) error {
	ctx2, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx2, "systemctl", "--user", "restart", unit)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return fmt.Errorf("systemctl restart %s: %v (%s)", unit, err, msg)
		}
		return fmt.Errorf("systemctl restart %s: %w", unit, err)
	}
	return nil
}

func (b *osSystemdBackend) StartRemoteControl(ctx context.Context) (string, error) {
	ctx2, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	bin := b.resolveAgyBin()
	// Always invoke `agy remote-control start` without --session or --name overrides so
	// recovery manages the single registered systemd daemon unit and never spawns duplicate instances.
	cmd := exec.CommandContext(ctx2, bin, "remote-control", "start")
	cmd.Stdin = nil
	if userEnv := querySystemdUserEnv(ctx2); len(userEnv) > 0 {
		cmd.Env = mergeSystemdUserEnv(os.Environ(), userEnv)
	}
	out, err := cmd.CombinedOutput()
	msg := capStr(strings.TrimSpace(string(out)), 300)
	if err != nil && msg != "" {
		return msg, fmt.Errorf("%s remote-control start: %v (%s)", bin, err, msg)
	}
	if err != nil {
		return msg, fmt.Errorf("%s remote-control start: %w", bin, err)
	}
	return msg, nil
}

func isRegularLogFile(target string) bool {
	if !strings.HasSuffix(target, ".log") {
		return false
	}
	info, err := os.Stat(target)
	return err == nil && info.Mode().IsRegular()
}

func (b *osSystemdBackend) ReadLogPath(mainPID int) string {
	if mainPID <= 0 {
		return ""
	}
	fdDir := fmt.Sprintf("/proc/%d/fd", mainPID)
	if target, err := os.Readlink(filepath.Join(fdDir, "1")); err == nil && isRegularLogFile(target) {
		return target
	}
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join(fdDir, entry.Name()))
		if err != nil {
			continue
		}
		if strings.Contains(target, "/antigravity-cli/log/cli-") && isRegularLogFile(target) {
			return target
		}
	}
	return ""
}

func (b *osSystemdBackend) ReadJournalTail(ctx context.Context, unit string) string {
	ctx2, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx2, "journalctl", "--user", "-u", unit, "-n", "5", "--no-pager", "-o", "cat")
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		return ""
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	var lines []string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			lines = append(lines, line)
		}
	}
	return capStr(strings.Join(lines, " | "), 300)
}

func capStr(s string, maxLen int) string {
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

type osEnvProbe struct{}

func (osEnvProbe) Now() time.Time {
	return time.Now()
}

func (osEnvProbe) SuspendOffset() (time.Duration, error) {
	var boot, mono unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot); err != nil {
		return 0, err
	}
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono); err != nil {
		return 0, err
	}
	return time.Duration(boot.Sec-mono.Sec)*time.Second + time.Duration(boot.Nsec-mono.Nsec)*time.Nanosecond, nil
}

func (osEnvProbe) NetworkFingerprint() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var addrs []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		name := iface.Name
		if strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "br-") ||
			strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "wg") ||
			strings.HasPrefix(name, "anbox") || strings.HasPrefix(name, "virbr") ||
			strings.HasPrefix(name, "tun") || strings.HasPrefix(name, "tap") {
			continue
		}
		ifAddrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range ifAddrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip := ipNet.IP
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
				continue
			}
			addrs = append(addrs, name+"="+ip.String())
		}
	}
	sort.Strings(addrs)
	return strings.Join(addrs, ",")
}

func (osEnvProbe) CheckInternet(ctx context.Context, addr string) bool {
	if strings.TrimSpace(addr) == "" {
		addr = "jetski-webchannel.googleapis.com:443"
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (osEnvProbe) DesktopSessionFingerprint(ctx context.Context) string {
	return desktopSessionFingerprint(querySystemdUserEnv(ctx))
}

// ParseLogHealth reads up to the last 128 KiB of an agy glog file and summarizes Remote Control stream state.
func ParseLogHealth(path string, now time.Time) LogHealth {
	out := LogHealth{State: "unknown"}
	if strings.TrimSpace(path) == "" {
		return out
	}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return out
	}
	const maxTail int64 = 131072
	offset := int64(0)
	if info.Size() > maxTail {
		offset = info.Size() - maxTail
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return out
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxTail))
	if err != nil {
		return out
	}
	if offset > 0 {
		if nl := bytes.IndexByte(data, '\n'); nl >= 0 {
			data = data[nl+1:]
		} else {
			return out
		}
	}

	loc := now.Location()
	if loc == nil {
		loc = time.Local
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 32*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		ts, hasTS := parseGlogTimestamp(line, now, loc)
		if hasTS && ts.After(out.LastActivityAt) {
			out.LastActivityAt = ts
		}
		if isAuthLostLine(line) {
			out.AuthLost = true
			authTS := ts
			if !hasTS {
				if !out.LastActivityAt.IsZero() {
					authTS = out.LastActivityAt
				} else {
					authTS = now
				}
			}
			if authTS.After(out.LastAuthLostAt) {
				out.LastAuthLostAt = authTS
			}
			if msg := extractGlogMessage(line); msg != "" {
				out.LastError = msg
			}
			continue
		}
		if isAuthOKLine(line) {
			out.AuthLost = false
			out.LastError = ""
			if !hasTS {
				continue
			}
		}
		if !hasTS {
			continue
		}

		if isClientActivityLine(line) && ts.After(out.LastClientActivityAt) {
			out.LastClientActivityAt = ts
		}

		if isConnectedLine(line) {
			if ts.After(out.LastConnectedAt) {
				out.LastConnectedAt = ts
			}
			out.ReconnectFailures = 0
			// Do NOT clear AuthLost on transport/signaling lines (such as WebRTC DataChannel
			// upgrades or authorized key bundle refreshes), which can log while has_token=false.
			// Only explicit auth confirmation lines (isAuthOKLine) clear AuthLost.
			if !out.AuthLost {
				out.LastError = ""
			}
			continue
		}

		isFailLine := strings.Contains(line, "Reconnection attempt ") && strings.Contains(line, "failed")
		if isDisconnectLine(line) || isFailLine {
			if ts.After(out.LastDisconnectAt) {
				out.LastDisconnectAt = ts
			}
			if isFailLine {
				out.ReconnectFailures++
			}
			if msg := extractGlogMessage(line); msg != "" {
				out.LastError = msg
			}
		}
	}

	if !out.LastConnectedAt.IsZero() && out.LastConnectedAt.After(out.LastDisconnectAt) {
		out.State = "connected"
	} else if !out.LastDisconnectAt.IsZero() && !out.LastDisconnectAt.Before(out.LastConnectedAt) {
		out.State = "disconnected"
	}
	return out
}

func parseGlogTimestamp(line string, now time.Time, loc *time.Location) (time.Time, bool) {
	// Glog header format: [IWEF]MMDD HH:MM:SS.ffffff
	if len(line) < 21 {
		return time.Time{}, false
	}
	switch line[0] {
	case 'I', 'W', 'E', 'F':
	default:
		return time.Time{}, false
	}
	if line[5] != ' ' || line[8] != ':' || line[11] != ':' || line[14] != '.' {
		return time.Time{}, false
	}
	month, err1 := strconv.Atoi(line[1:3])
	day, err2 := strconv.Atoi(line[3:5])
	hour, err3 := strconv.Atoi(line[6:8])
	min, err4 := strconv.Atoi(line[9:11])
	sec, err5 := strconv.Atoi(line[12:14])
	usec, err6 := strconv.Atoi(line[15:21])
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil || err6 != nil {
		return time.Time{}, false
	}
	ts := time.Date(now.Year(), time.Month(month), day, hour, min, sec, usec*1000, loc)
	if ts.After(now.Add(24 * time.Hour)) {
		ts = ts.AddDate(-1, 0, 0)
	}
	return ts, true
}

func isConnectedLine(line string) bool {
	return strings.Contains(line, "Connection status: Connected") ||
		strings.Contains(line, "Applying refreshed authorized key bundle from the signaling poll") ||
		strings.Contains(line, "TransportMultiplexer upgraded to authenticated WebRTC DataChannel")
}

// isClientActivityLine matches interactive remote-control transport lines
// (explicitly excluding periodic signaling key-bundle polls).
func isClientActivityLine(line string) bool {
	return strings.Contains(line, "TransportMultiplexer upgraded to authenticated WebRTC DataChannel")
}

func isDisconnectLine(line string) bool {
	return strings.Contains(line, "WebChannel OnClose callback triggered") ||
		strings.Contains(line, "WebChannel error callback triggered") ||
		strings.Contains(line, "Connection loop exited:") ||
		strings.Contains(line, "Connection ended with error:")
}

func isAuthLostLine(line string) bool {
	return strings.Contains(line, "Remote control disabled") ||
		strings.Contains(line, "has_token=false") ||
		strings.Contains(line, "You are not logged into Antigravity") ||
		strings.Contains(line, "failed to read authorization code") ||
		strings.Contains(line, "Enter the authorization code")
}

func isAuthOKLine(line string) bool {
	return strings.Contains(line, "Authenticated as ") ||
		strings.Contains(line, "Headless auth: authenticated as ") ||
		strings.Contains(line, "has_token=true")
}

func extractGlogMessage(line string) string {
	idx := strings.Index(line, "] ")
	var msg string
	if idx >= 0 {
		msg = strings.TrimSpace(line[idx+2:])
	} else {
		msg = strings.TrimSpace(line)
	}
	return capStr(msg, 200)
}

func waitWithContext(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	timer := time.NewTimer(d)
	select {
	case <-ctx.Done():
		timer.Stop()
	case <-timer.C:
	}
}

func isAuthFailure(unit UnitInfo, text string) bool {
	if unit.ExecMainStatus == 3 {
		return true
	}
	lower := strings.ToLower(text)
	return strings.Contains(lower, "not signed in") ||
		strings.Contains(lower, "enter the authorization code") ||
		strings.Contains(lower, "you are not logged into antigravity")
}

type Watchdog struct {
	cfg      config.RemoteControlWatchdogConfig
	backend  SystemdBackend
	probe    EnvProbe
	activity ActivityProbe
	audit    AuditFunc

	postRestartWait time.Duration

	wakeMu      sync.Mutex
	wakeDone    chan struct{}
	lastWakeErr error

	opMu sync.Mutex // serializes EvaluateOnce, ProbeNow, RestartNow, WakeNow, StandbyNow

	// Protected by opMu:
	hasOffset            bool
	prevOffset           time.Duration
	hasFP                bool
	prevFP               string
	pendingRecovery      bool
	recoveryTriggeredAt  time.Time
	recoveryReason       string
	lastRestartAt        time.Time
	lastRestartReason    string
	consecRestarts       int
	autoRestarts         int
	manualRestarts       int
	wakeEvents           int
	netChanges           int
	internetReachable    *bool
	authBlocked          bool
	authBlockedError     string
	authBlockedAt        time.Time
	authBlockedDesktopFP string
	authRetryCount       int

	standby            bool
	lastWakeAt         time.Time
	lastUserActivityAt time.Time
	lastIdleStopAt     time.Time
	idleVetoReason     string
	idleStops          int

	mu     sync.RWMutex
	status Status
}

const (
	authBlockedBaseRetryInterval = 10 * time.Minute
	authBlockedMaxRetryInterval  = 30 * time.Minute
)

func (w *Watchdog) probeDesktopFP(ctx context.Context) string {
	if dp, ok := w.probe.(DesktopSessionProber); ok {
		return dp.DesktopSessionFingerprint(ctx)
	}
	return ""
}

func New(cfg config.RemoteControlWatchdogConfig, audit AuditFunc) *Watchdog {
	norm, err := cfg.Normalized()
	if err != nil {
		norm = config.DefaultRemoteControlWatchdogConfig()
	}
	return NewWithDeps(norm, &osSystemdBackend{}, osEnvProbe{}, audit)
}

func NewWithDeps(cfg config.RemoteControlWatchdogConfig, backend SystemdBackend, probe EnvProbe, audit AuditFunc) *Watchdog {
	norm, err := cfg.Normalized()
	if err != nil {
		norm = config.DefaultRemoteControlWatchdogConfig()
	}
	if backend == nil {
		backend = &osSystemdBackend{}
	}
	if probe == nil {
		probe = osEnvProbe{}
	}
	return &Watchdog{
		cfg:             norm,
		backend:         backend,
		probe:           probe,
		audit:           audit,
		postRestartWait: 1500 * time.Millisecond,
		standby:         norm.StartInStandby,
		status: Status{
			Enabled:          norm.IsEnabled(),
			UnitName:         norm.UnitName,
			Health:           "unknown",
			Standby:          norm.StartInStandby,
			ConnectionState:  "unknown",
			IdleStopEnabled:  norm.IdleStopEnabled(),
			IdleStopAfterSec: int(norm.IdleStopDuration().Seconds()),
		},
	}
}

func (w *Watchdog) SetActivityProbe(p ActivityProbe) {
	w.opMu.Lock()
	w.activity = p
	w.opMu.Unlock()
}

// RecordActivity records an explicit user/task activity timestamp to reset the idle-stop timer.
func (w *Watchdog) RecordActivity(ts time.Time) {
	w.opMu.Lock()
	if ts.IsZero() {
		ts = w.probe.Now()
	}
	if ts.After(w.lastUserActivityAt) {
		w.lastUserActivityAt = ts
	}
	w.opMu.Unlock()
}

func (w *Watchdog) SetAgyBin(bin string) {
	w.opMu.Lock()
	if b, ok := w.backend.(*osSystemdBackend); ok {
		b.SetAgyBin(bin)
	}
	w.opMu.Unlock()
}

func (w *Watchdog) SetPostRestartWait(d time.Duration) {
	w.opMu.Lock()
	w.postRestartWait = d
	w.opMu.Unlock()
}

func (w *Watchdog) AllowPeerRestart() bool {
	return w.cfg.PeerRestartAllowed()
}

func (w *Watchdog) Start(ctx context.Context) {
	w.EvaluateOnce(ctx)
	interval := time.Duration(w.cfg.CheckIntervalSec) * time.Second
	if interval < 5*time.Second {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.EvaluateOnce(ctx)
		}
	}
}

func (w *Watchdog) Snapshot() Status {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return copyStatus(w.status)
}

func copyStatus(s Status) Status {
	if s.InternetReachable != nil {
		v := *s.InternetReachable
		s.InternetReachable = &v
	}
	return s
}

func (w *Watchdog) storeStatus(s Status) Status {
	cp := copyStatus(s)
	w.mu.Lock()
	w.status = cp
	w.mu.Unlock()
	return copyStatus(cp)
}

func (w *Watchdog) readUnitLogOrJournalLocked(ctx context.Context, unit UnitInfo, now time.Time) LogHealth {
	logHealth := LogHealth{State: "unknown"}
	if unit.ActiveState == "active" && unit.MainPID > 0 {
		if logPath := w.backend.ReadLogPath(unit.MainPID); logPath != "" {
			logHealth = ParseLogHealth(logPath, now)
		}
	}
	if (unit.ActiveState == "failed" || unit.MainPID == 0) && logHealth.LastError == "" {
		if j := w.backend.ReadJournalTail(ctx, w.cfg.UnitName); j != "" {
			logHealth.LastError = j
		}
	}
	return logHealth
}

func (w *Watchdog) recoverUnitLocked(ctx context.Context, unit UnitInfo, preferRCStart bool) (UnitInfo, string, string, error) {
	if preferRCStart || (unit.ActiveState != "active" && unit.ExecMainStatus == 3) {
		oldPID := unit.MainPID
		cmdOut, err := w.backend.StartRemoteControl(ctx)
		waitWithContext(ctx, w.postRestartWait)
		if ref, sErr := w.backend.ShowUnit(ctx, w.cfg.UnitName); sErr == nil {
			unit = ref
		}
		if err == nil && oldPID > 0 && unit.ActiveState == "active" && unit.MainPID == oldPID {
			if rErr := w.backend.RestartUnit(ctx, w.cfg.UnitName); rErr != nil {
				return unit, "agy_rc_start_then_restart", cmdOut, rErr
			}
			waitWithContext(ctx, w.postRestartWait)
			if ref, sErr := w.backend.ShowUnit(ctx, w.cfg.UnitName); sErr == nil {
				unit = ref
			}
			return unit, "agy_rc_start_then_restart", cmdOut, nil
		}
		return unit, "agy_remote_control_start", cmdOut, err
	}

	method := "systemctl_restart"
	restartErr := w.backend.RestartUnit(ctx, w.cfg.UnitName)
	waitWithContext(ctx, w.postRestartWait)
	refreshed := unit
	if ref, sErr := w.backend.ShowUnit(ctx, w.cfg.UnitName); sErr == nil {
		refreshed = ref
	}

	if restartErr != nil || refreshed.ActiveState != "active" || refreshed.ExecMainStatus == 3 {
		method = "systemctl_then_agy_rc_start"
		cmdOut, rcErr := w.backend.StartRemoteControl(ctx)
		waitWithContext(ctx, w.postRestartWait)
		if ref, sErr := w.backend.ShowUnit(ctx, w.cfg.UnitName); sErr == nil {
			refreshed = ref
		}
		if rcErr != nil {
			if restartErr != nil {
				return refreshed, method, cmdOut, fmt.Errorf("%v; fallback %w", restartErr, rcErr)
			}
			return refreshed, method, cmdOut, rcErr
		}
		return refreshed, method, cmdOut, nil
	}
	return refreshed, method, "", nil
}

func (w *Watchdog) startUnitLocked(ctx context.Context, unit UnitInfo, preferRCStart bool) (UnitInfo, string, string, error) {
	if preferRCStart || unit.ExecMainStatus == 3 {
		cmdOut, err := w.backend.StartRemoteControl(ctx)
		waitWithContext(ctx, w.postRestartWait)
		if ref, sErr := w.backend.ShowUnit(ctx, w.cfg.UnitName); sErr == nil {
			unit = ref
		}
		return unit, "agy_remote_control_start", cmdOut, err
	}

	method := "systemctl_start"
	startErr := w.backend.StartUnit(ctx, w.cfg.UnitName)
	waitWithContext(ctx, w.postRestartWait)
	refreshed := unit
	if ref, sErr := w.backend.ShowUnit(ctx, w.cfg.UnitName); sErr == nil {
		refreshed = ref
	}
	if startErr != nil || refreshed.ActiveState != "active" || refreshed.ExecMainStatus == 3 {
		method = "systemctl_start_then_agy_rc_start"
		cmdOut, rcErr := w.backend.StartRemoteControl(ctx)
		waitWithContext(ctx, w.postRestartWait)
		if ref, sErr := w.backend.ShowUnit(ctx, w.cfg.UnitName); sErr == nil {
			refreshed = ref
		}
		if rcErr != nil {
			if startErr != nil {
				return refreshed, method, cmdOut, fmt.Errorf("%v; fallback %w", startErr, rcErr)
			}
			return refreshed, method, cmdOut, rcErr
		}
		return refreshed, method, cmdOut, nil
	}
	return refreshed, method, "", nil
}

// evaluateIdleVetoLocked evaluates all 4 non-idle veto signals and updates
// w.lastUserActivityAt and w.idleVetoReason. Returns ("", true) only when all
// 4 signals are idle and idle_stop_after has elapsed.
func (w *Watchdog) evaluateIdleVetoLocked(ctx context.Context, now time.Time, logHealth LogHealth) (veto string, shouldStop bool) {
	idleThreshold := w.cfg.IdleStopDuration()
	if idleThreshold <= 0 {
		w.idleVetoReason = ""
		return "", false
	}

	// Seed baseline when first observing an active unit so startup never kills immediately.
	if w.lastUserActivityAt.IsZero() {
		w.lastUserActivityAt = now
	}
	if w.lastWakeAt.After(w.lastUserActivityAt) {
		w.lastUserActivityAt = w.lastWakeAt
	}
	if logHealth.LastClientActivityAt.After(w.lastUserActivityAt) {
		w.lastUserActivityAt = logHealth.LastClientActivityAt
	}

	var snap ActivitySnapshot
	if w.activity != nil {
		snap = w.activity.ProbeActivity(ctx, now)
	}
	if snap.LastUserActivity.After(w.lastUserActivityAt) {
		w.lastUserActivityAt = snap.LastUserActivity
	}

	// Signal 1: active ACP/--print workers (never stop mid-turn)
	if snap.ActiveWorkers > 0 {
		w.lastUserActivityAt = now
		w.idleVetoReason = "active_workers"
		return w.idleVetoReason, false
	}
	// Signal 2: queued / running / awaiting_approval tasks
	if snap.ActiveTasks > 0 {
		w.lastUserActivityAt = now
		w.idleVetoReason = "active_tasks"
		return w.idleVetoReason, false
	}
	// Signal 4: scheduled/cron jobs due within lead window
	if snap.ScheduledDueSoon {
		reason := strings.TrimSpace(snap.ScheduledReason)
		if reason == "" {
			reason = "scheduled_due_soon"
		}
		w.idleVetoReason = reason
		return w.idleVetoReason, false
	}

	// Signal 3: recent user/task/transcript/DB/wake/client activity
	idleFor := now.Sub(w.lastUserActivityAt)
	if idleFor < idleThreshold {
		w.idleVetoReason = ""
		return "", false
	}

	w.idleVetoReason = ""
	return "", true
}

func (w *Watchdog) ProbeNow(ctx context.Context) Status {
	w.opMu.Lock()
	defer w.opMu.Unlock()
	now := w.probe.Now()
	unit, err := w.backend.ShowUnit(ctx, w.cfg.UnitName)
	if err != nil {
		st := w.buildStatus(now, unit, LogHealth{State: "unknown", LastError: err.Error()}, false, "unknown")
		return w.storeStatus(st)
	}
	if unit.LoadState == "not-found" || unit.LoadState == "" {
		st := w.buildStatus(now, unit, LogHealth{State: "unknown"}, false, "not_installed")
		return w.storeStatus(st)
	}
	if unit.UnitFileState == "disabled" && unit.ActiveState == "inactive" && !w.standby && !w.cfg.IdleStopEnabled() {
		st := w.buildStatus(now, unit, LogHealth{State: "unknown"}, false, "disabled")
		return w.storeStatus(st)
	}
	if w.standby && unit.ActiveState == "active" {
		w.standby = false
		w.lastWakeAt = now
		if now.After(w.lastUserActivityAt) {
			w.lastUserActivityAt = now
		}
	}
	logHealth := w.readUnitLogOrJournalLocked(ctx, unit, now)
	if unit.ActiveState == "active" && !logHealth.AuthLost {
		w.authBlocked = false
		w.authBlockedError = ""
	}
	if unit.ActiveState == "active" && !w.standby && w.cfg.IdleStopEnabled() {
		_, _ = w.evaluateIdleVetoLocked(ctx, now, logHealth)
	}
	if w.authBlocked && logHealth.LastError == "" {
		logHealth.LastError = w.authBlockedError
	}
	health := w.computeHealth(now, unit, logHealth)
	st := w.buildStatus(now, unit, logHealth, true, health)
	return w.storeStatus(st)
}

func (w *Watchdog) EvaluateOnce(ctx context.Context) Status {
	w.opMu.Lock()
	defer w.opMu.Unlock()

	now := w.probe.Now()
	unit, err := w.backend.ShowUnit(ctx, w.cfg.UnitName)
	if err != nil {
		st := w.buildStatus(now, unit, LogHealth{State: "unknown", LastError: err.Error()}, false, "unknown")
		return w.storeStatus(st)
	}
	if unit.LoadState == "not-found" || unit.LoadState == "" {
		st := w.buildStatus(now, unit, LogHealth{State: "unknown"}, false, "not_installed")
		return w.storeStatus(st)
	}
	if unit.UnitFileState == "disabled" && unit.ActiveState == "inactive" && !w.standby && !w.cfg.IdleStopEnabled() {
		st := w.buildStatus(now, unit, LogHealth{State: "unknown"}, false, "disabled")
		return w.storeStatus(st)
	}

	// If externally started while in standby, exit standby cleanly and reset idle clock.
	if w.standby && unit.ActiveState == "active" {
		w.standby = false
		w.lastWakeAt = now
		w.lastUserActivityAt = now
		w.idleVetoReason = ""
	}

	// While deliberately in standby and stopped, suppress all auto-restart logic.
	if w.standby && unit.ActiveState != "active" && unit.ActiveState != "activating" {
		w.pendingRecovery = false
		w.recoveryReason = ""
		w.idleVetoReason = ""
		st := w.buildStatus(now, unit, LogHealth{State: "standby"}, true, "standby")
		return w.storeStatus(st)
	}

	if offset, err := w.probe.SuspendOffset(); err == nil {
		if w.hasOffset && offset-w.prevOffset >= 5*time.Second {
			w.wakeEvents++
			w.pendingRecovery = true
			w.recoveryTriggeredAt = now
			w.recoveryReason = "post_wake"
		}
		w.prevOffset = offset
		w.hasOffset = true
	}

	if fp := w.probe.NetworkFingerprint(); fp != "" {
		if w.hasFP && w.prevFP != "" && fp != w.prevFP {
			w.netChanges++
			w.pendingRecovery = true
			w.recoveryTriggeredAt = now
			w.recoveryReason = "network_changed"
		}
		w.prevFP = fp
		w.hasFP = true
	}

	logHealth := w.readUnitLogOrJournalLocked(ctx, unit, now)
	if unit.ActiveState == "active" && !logHealth.AuthLost {
		w.authBlocked = false
		w.authBlockedError = ""
		w.authBlockedAt = time.Time{}
		w.authRetryCount = 0
	}

	if w.pendingRecovery && logHealth.State == "connected" && logHealth.LastConnectedAt.After(w.recoveryTriggeredAt) {
		w.pendingRecovery = false
		w.recoveryReason = ""
	}

	if unit.ActiveState == "active" && !logHealth.AuthLost && logHealth.State == "connected" &&
		(w.lastRestartAt.IsZero() || now.Sub(w.lastRestartAt) >= 2*time.Minute) {
		w.consecRestarts = 0
	}

	// Idle-stop check (only when idle_stop_after is configured and unit is active).
	if w.cfg.IdleStopEnabled() && unit.ActiveState == "active" {
		if _, shouldStop := w.evaluateIdleVetoLocked(ctx, now, logHealth); shouldStop {
			if stopErr := w.backend.StopUnit(ctx, w.cfg.UnitName); stopErr != nil {
				if w.audit != nil {
					w.audit("watchdog", "remote_control.idle_stop_failed", w.cfg.UnitName, map[string]any{
						"error": stopErr.Error(),
					})
				}
			} else {
				w.standby = true
				w.lastIdleStopAt = now
				w.idleStops++
				w.pendingRecovery = false
				w.recoveryReason = ""
				w.authBlocked = false
				w.authBlockedError = ""
				if ref, sErr := w.backend.ShowUnit(ctx, w.cfg.UnitName); sErr == nil {
					unit = ref
				} else {
					unit.ActiveState = "inactive"
					unit.SubState = "dead"
					unit.MainPID = 0
				}
				if w.audit != nil {
					w.audit("watchdog", "remote_control.idle_stop", w.cfg.UnitName, map[string]any{
						"idle_for_sec":        int(now.Sub(w.lastUserActivityAt).Seconds()),
						"idle_stop_after_sec": int(w.cfg.IdleStopDuration().Seconds()),
						"idle_stops":          w.idleStops,
					})
				}
				st := w.buildStatus(now, unit, LogHealth{State: "standby"}, true, "standby")
				return w.storeStatus(st)
			}
		}
	}

	if w.authBlocked {
		curDesktopFP := w.probeDesktopFP(ctx)
		retryReason := ""
		if curDesktopFP != "" && curDesktopFP != w.authBlockedDesktopFP {
			retryReason = "desktop_session_ready"
		} else if !w.authBlockedAt.IsZero() {
			retryShift := w.authRetryCount
			if retryShift > 2 {
				retryShift = 2
			}
			if retryShift < 0 {
				retryShift = 0
			}
			retryDelay := authBlockedBaseRetryInterval * time.Duration(1<<retryShift)
			if retryDelay > authBlockedMaxRetryInterval {
				retryDelay = authBlockedMaxRetryInterval
			}
			if now.Sub(w.authBlockedAt) >= retryDelay {
				retryReason = "periodic_retry"
			}
		}
		if retryReason == "" {
			if logHealth.LastError == "" {
				logHealth.LastError = w.authBlockedError
			}
			health := w.computeHealth(now, unit, logHealth)
			st := w.buildStatus(now, unit, logHealth, true, health)
			return w.storeStatus(st)
		}
		w.authBlocked = false
		w.authRetryCount++
		w.authBlockedDesktopFP = curDesktopFP
		if retryReason == "desktop_session_ready" {
			// Desktop/keyring session just appeared (e.g. user logged in after boot); bypass restart cooldown once.
			w.lastRestartAt = time.Time{}
		}
		if w.audit != nil {
			w.audit("watchdog", "remote_control.auth_retry_triggered", w.cfg.UnitName, map[string]any{
				"reason":          retryReason,
				"auth_retry_num":  w.authRetryCount,
				"desktop_present": curDesktopFP != "",
			})
		}
	}

	if w.cfg.IsEnabled() {
		restartReason := ""
		switch {
		case unit.ActiveState != "active" && unit.ActiveState != "activating":
			restartReason = "unit_" + unit.ActiveState
		case logHealth.AuthLost && (logHealth.LastAuthLostAt.IsZero() || now.Sub(logHealth.LastAuthLostAt) >= 15*time.Second):
			restartReason = "auth_lost"
		case logHealth.State == "disconnected" && ((!logHealth.LastDisconnectAt.IsZero() && now.Sub(logHealth.LastDisconnectAt) >= time.Duration(w.cfg.StaleDisconnectSec)*time.Second) || logHealth.ReconnectFailures >= 4):
			restartReason = "webchannel_disconnected"
		case w.pendingRecovery && now.Sub(w.recoveryTriggeredAt) >= time.Duration(w.cfg.PostWakeGraceSec)*time.Second && (logHealth.State != "connected" || !logHealth.LastConnectedAt.After(w.recoveryTriggeredAt)):
			restartReason = w.recoveryReason
			if restartReason == "" {
				restartReason = "post_wake"
			}
		case unit.ActiveState == "active" && !logHealth.LastActivityAt.IsZero() && now.Sub(logHealth.LastActivityAt) >= 15*time.Minute && (w.lastRestartAt.IsZero() || now.Sub(w.lastRestartAt) >= 15*time.Minute):
			restartReason = "daemon_log_stalled"
		}

		if restartReason != "" {
			shift := w.consecRestarts
			if shift > 4 {
				shift = 4
			}
			if shift < 0 {
				shift = 0
			}
			cooldown := time.Duration(w.cfg.RestartCooldownSec) * time.Second * time.Duration(1<<shift)
			if cooldown > 300*time.Second {
				cooldown = 300 * time.Second
			}
			if w.lastRestartAt.IsZero() || now.Sub(w.lastRestartAt) >= cooldown {
				reachable := w.probe.CheckInternet(ctx, w.cfg.ProbeAddr)
				w.internetReachable = &reachable
				if reachable {
					recoveredUnit, method, cmdOut, rErr := w.recoverUnitLocked(ctx, unit, restartReason == "auth_lost")
					unit = recoveredUnit
					w.autoRestarts++
					w.consecRestarts++
					w.lastRestartAt = now
					w.lastRestartReason = restartReason

					checkNow := w.probe.Now()
					logHealth = w.readUnitLogOrJournalLocked(ctx, unit, checkNow)

					if unit.ActiveState == "active" && !logHealth.AuthLost && rErr == nil {
						w.pendingRecovery = false
						w.recoveryReason = ""
						w.authBlocked = false
						w.authBlockedError = ""
						w.authBlockedAt = time.Time{}
						w.authRetryCount = 0
						if w.audit != nil {
							w.audit("watchdog", "remote_control.auto_restart", w.cfg.UnitName, map[string]any{
								"reason":          restartReason,
								"method":          method,
								"consec_restarts": w.consecRestarts,
								"auto_restarts":   w.autoRestarts,
							})
						}
					} else {
						errMsg := logHealth.LastError
						if errMsg == "" {
							errMsg = cmdOut
						}
						if errMsg == "" && rErr != nil {
							errMsg = rErr.Error()
						}
						logHealth.LastError = errMsg
						if isAuthFailure(unit, cmdOut+" "+errMsg) {
							w.authBlocked = true
							w.authBlockedError = errMsg
							w.authBlockedAt = checkNow
							w.authBlockedDesktopFP = w.probeDesktopFP(ctx)
							if w.audit != nil {
								w.audit("watchdog", "remote_control.auth_required", w.cfg.UnitName, map[string]any{
									"reason":           restartReason,
									"method":           method,
									"exec_main_status": unit.ExecMainStatus,
									"desktop_present":  w.authBlockedDesktopFP != "",
									"error":            errMsg,
								})
							}
						} else if w.audit != nil {
							w.audit("watchdog", "remote_control.auto_restart_failed", w.cfg.UnitName, map[string]any{
								"reason": restartReason,
								"method": method,
								"error":  errMsg,
							})
						}
					}
					now = checkNow
				}
			}
		}
	}

	health := w.computeHealth(now, unit, logHealth)
	st := w.buildStatus(now, unit, logHealth, true, health)
	return w.storeStatus(st)
}

func (w *Watchdog) RestartNow(ctx context.Context, actor, reason string) (Status, error) {
	w.opMu.Lock()
	defer w.opMu.Unlock()

	unit, err := w.backend.ShowUnit(ctx, w.cfg.UnitName)
	if err != nil {
		return w.Snapshot(), err
	}
	if unit.LoadState == "not-found" || unit.LoadState == "" {
		st := w.buildStatus(w.probe.Now(), unit, LogHealth{State: "unknown"}, false, "not_installed")
		return w.storeStatus(st), ErrNotInstalled
	}

	now := w.probe.Now()
	if !w.lastRestartAt.IsZero() && now.Sub(w.lastRestartAt) < 15*time.Second {
		return w.Snapshot(), ErrCooldownActive
	}

	cleanReason := strings.TrimSpace(reason)
	if cleanReason == "" {
		cleanReason = "manual_restart"
	}
	if strings.TrimSpace(actor) == "" {
		actor = "local"
	}

	logHealthBefore := w.readUnitLogOrJournalLocked(ctx, unit, now)
	w.standby = false
	w.lastWakeAt = now
	if now.After(w.lastUserActivityAt) {
		w.lastUserActivityAt = now
	}
	w.authBlocked = false
	w.authBlockedError = ""

	recoveredUnit, method, cmdOut, recErr := w.recoverUnitLocked(ctx, unit, logHealthBefore.AuthLost || unit.ExecMainStatus == 3)
	unit = recoveredUnit
	w.manualRestarts++
	w.lastRestartAt = now
	w.lastRestartReason = cleanReason

	checkNow := w.probe.Now()
	logHealth := w.readUnitLogOrJournalLocked(ctx, unit, checkNow)

	if recErr != nil || unit.ActiveState != "active" || logHealth.AuthLost {
		errMsg := logHealth.LastError
		if errMsg == "" {
			errMsg = cmdOut
		}
		if errMsg == "" && recErr != nil {
			errMsg = recErr.Error()
		}
		logHealth.LastError = errMsg
		if isAuthFailure(unit, cmdOut+" "+errMsg) {
			w.authBlocked = true
			w.authBlockedError = errMsg
			w.authBlockedAt = checkNow
			w.authBlockedDesktopFP = w.probeDesktopFP(ctx)
		}
		if w.audit != nil {
			w.audit(actor, "remote_control.restart_failed", w.cfg.UnitName, map[string]any{
				"reason":           cleanReason,
				"method":           method,
				"active_state":     unit.ActiveState,
				"exec_main_status": unit.ExecMainStatus,
				"error":            errMsg,
			})
		}
		health := w.computeHealth(checkNow, unit, logHealth)
		st := w.storeStatus(w.buildStatus(checkNow, unit, logHealth, true, health))
		if recErr != nil {
			return st, recErr
		}
		if unit.ActiveState != "active" {
			return st, fmt.Errorf("remote-control daemon %s after %s (exit=%d): %s", unit.ActiveState, method, unit.ExecMainStatus, errMsg)
		}
		return st, fmt.Errorf("remote-control auth still missing after %s: %s", method, errMsg)
	}

	w.pendingRecovery = false
	w.recoveryReason = ""
	w.authBlocked = false
	w.authBlockedError = ""
	w.authBlockedAt = time.Time{}
	w.authRetryCount = 0
	if w.audit != nil {
		w.audit(actor, "remote_control.restart", w.cfg.UnitName, map[string]any{
			"reason":          cleanReason,
			"method":          method,
			"manual_restarts": w.manualRestarts,
		})
	}

	health := w.computeHealth(checkNow, unit, logHealth)
	st := w.buildStatus(checkNow, unit, logHealth, true, health)
	return w.storeStatus(st), nil
}

// WakeNow idempotently wakes the remote-control daemon out of standby (or
// refreshes the idle timer if already active). Concurrent calls coalesce onto
// the in-flight wake so only one systemd start runs at a time.
func (w *Watchdog) WakeNow(ctx context.Context, actor, reason string) (WakeResult, error) {
	w.wakeMu.Lock()
	if w.wakeDone != nil {
		ch := w.wakeDone
		w.wakeMu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return WakeResult{}, ctx.Err()
		}
		w.wakeMu.Lock()
		wakeErr := w.lastWakeErr
		w.wakeMu.Unlock()
		return WakeResult{
			Action: "coalesced",
			Status: w.Snapshot(),
		}, wakeErr
	}
	ch := make(chan struct{})
	w.wakeDone = ch
	w.lastWakeErr = nil
	w.wakeMu.Unlock()

	var result WakeResult
	var retErr error
	defer func() {
		w.wakeMu.Lock()
		w.lastWakeErr = retErr
		w.wakeDone = nil
		close(ch)
		w.wakeMu.Unlock()
	}()

	w.opMu.Lock()
	defer w.opMu.Unlock()

	now := w.probe.Now()
	unit, err := w.backend.ShowUnit(ctx, w.cfg.UnitName)
	if err != nil {
		retErr = err
		return WakeResult{Action: "error", Status: w.Snapshot()}, retErr
	}
	if unit.LoadState == "not-found" || unit.LoadState == "" {
		st := w.storeStatus(w.buildStatus(now, unit, LogHealth{State: "unknown"}, false, "not_installed"))
		retErr = ErrNotInstalled
		return WakeResult{Action: "error", Status: st}, retErr
	}

	cleanReason := strings.TrimSpace(reason)
	if cleanReason == "" {
		cleanReason = "wake"
	}
	if strings.TrimSpace(actor) == "" {
		actor = "local"
	}

	logHealthBefore := w.readUnitLogOrJournalLocked(ctx, unit, now)
	w.standby = false
	w.lastWakeAt = now
	if now.After(w.lastUserActivityAt) {
		w.lastUserActivityAt = now
	}
	w.idleVetoReason = ""

	// Already active and authenticated: idempotent no-op with refreshed idle timer.
	if unit.ActiveState == "active" && !logHealthBefore.AuthLost {
		w.authBlocked = false
		w.authBlockedError = ""
		health := w.computeHealth(now, unit, logHealthBefore)
		st := w.storeStatus(w.buildStatus(now, unit, logHealthBefore, true, health))
		result = WakeResult{Action: "already_running", Status: st}
		return result, nil
	}

	w.authBlocked = false
	w.authBlockedError = ""
	startedUnit, method, cmdOut, startErr := w.startUnitLocked(ctx, unit, logHealthBefore.AuthLost || unit.ExecMainStatus == 3)
	unit = startedUnit
	w.wakeEvents++

	checkNow := w.probe.Now()
	if checkNow.After(w.lastUserActivityAt) {
		w.lastUserActivityAt = checkNow
	}
	logHealth := w.readUnitLogOrJournalLocked(ctx, unit, checkNow)

	if startErr != nil || unit.ActiveState != "active" || logHealth.AuthLost {
		errMsg := logHealth.LastError
		if errMsg == "" {
			errMsg = cmdOut
		}
		if errMsg == "" && startErr != nil {
			errMsg = startErr.Error()
		}
		logHealth.LastError = errMsg
		if isAuthFailure(unit, cmdOut+" "+errMsg) {
			w.authBlocked = true
			w.authBlockedError = errMsg
			w.authBlockedAt = checkNow
			w.authBlockedDesktopFP = w.probeDesktopFP(ctx)
		}
		if w.audit != nil {
			w.audit(actor, "remote_control.wake_failed", w.cfg.UnitName, map[string]any{
				"reason":       cleanReason,
				"method":       method,
				"active_state": unit.ActiveState,
				"error":        errMsg,
			})
		}
		health := w.computeHealth(checkNow, unit, logHealth)
		st := w.storeStatus(w.buildStatus(checkNow, unit, logHealth, true, health))
		if startErr != nil {
			retErr = startErr
		} else if unit.ActiveState != "active" {
			retErr = fmt.Errorf("remote-control daemon %s after %s (exit=%d)", unit.ActiveState, method, unit.ExecMainStatus)
		} else {
			retErr = fmt.Errorf("remote-control auth required after %s", method)
		}
		return WakeResult{Action: "started", Status: st}, retErr
	}

	w.pendingRecovery = false
	w.recoveryReason = ""
	w.authBlocked = false
	w.authBlockedError = ""
	w.authBlockedAt = time.Time{}
	w.authRetryCount = 0
	if w.audit != nil {
		w.audit(actor, "remote_control.wake", w.cfg.UnitName, map[string]any{
			"reason": cleanReason,
			"method": method,
		})
	}
	health := w.computeHealth(checkNow, unit, logHealth)
	st := w.storeStatus(w.buildStatus(checkNow, unit, logHealth, true, health))
	result = WakeResult{Action: "started", Status: st}
	return result, nil
}

// StandbyNow transitions the remote-control daemon into standby, refusing if
// active workers or tasks are currently running so a turn is never interrupted.
func (w *Watchdog) StandbyNow(ctx context.Context, actor, reason string) (Status, error) {
	w.opMu.Lock()
	defer w.opMu.Unlock()

	now := w.probe.Now()
	unit, err := w.backend.ShowUnit(ctx, w.cfg.UnitName)
	if err != nil {
		return w.Snapshot(), err
	}
	if unit.LoadState == "not-found" || unit.LoadState == "" {
		st := w.storeStatus(w.buildStatus(now, unit, LogHealth{State: "unknown"}, false, "not_installed"))
		return st, ErrNotInstalled
	}

	if w.activity != nil {
		snap := w.activity.ProbeActivity(ctx, now)
		if snap.ActiveWorkers > 0 {
			w.idleVetoReason = "active_workers"
			return w.Snapshot(), fmt.Errorf("%w: %d active worker(s)", ErrBusy, snap.ActiveWorkers)
		}
		if snap.ActiveTasks > 0 {
			w.idleVetoReason = "active_tasks"
			return w.Snapshot(), fmt.Errorf("%w: %d active task(s)", ErrBusy, snap.ActiveTasks)
		}
	}

	cleanReason := strings.TrimSpace(reason)
	if cleanReason == "" {
		cleanReason = "manual_standby"
	}
	if strings.TrimSpace(actor) == "" {
		actor = "local"
	}

	if unit.ActiveState == "active" || unit.ActiveState == "activating" {
		if err := w.backend.StopUnit(ctx, w.cfg.UnitName); err != nil {
			return w.Snapshot(), err
		}
		if ref, sErr := w.backend.ShowUnit(ctx, w.cfg.UnitName); sErr == nil {
			unit = ref
		} else {
			unit.ActiveState = "inactive"
			unit.SubState = "dead"
			unit.MainPID = 0
		}
	}

	w.standby = true
	w.lastIdleStopAt = now
	w.pendingRecovery = false
	w.recoveryReason = ""
	w.idleVetoReason = ""
	if w.audit != nil {
		w.audit(actor, "remote_control.standby", w.cfg.UnitName, map[string]any{
			"reason": cleanReason,
		})
	}
	st := w.buildStatus(now, unit, LogHealth{State: "standby"}, true, "standby")
	return w.storeStatus(st), nil
}

func (w *Watchdog) computeHealth(now time.Time, unit UnitInfo, logHealth LogHealth) string {
	if w.standby && unit.ActiveState != "active" && unit.ActiveState != "activating" {
		return "standby"
	}
	if w.authBlocked {
		return "auth_required"
	}
	if unit.ActiveState != "active" && unit.ActiveState != "activating" {
		return "down"
	}
	if unit.ActiveState == "activating" {
		return "degraded"
	}
	if logHealth.AuthLost || logHealth.State == "disconnected" || w.pendingRecovery {
		return "degraded"
	}
	if logHealth.State == "connected" {
		return "healthy"
	}
	// logHealth.State == "unknown"
	if !logHealth.LastActivityAt.IsZero() && now.Sub(logHealth.LastActivityAt) >= 15*time.Minute {
		return "degraded"
	}
	return "healthy"
}

func (w *Watchdog) buildStatus(now time.Time, unit UnitInfo, logHealth LogHealth, managed bool, health string) Status {
	connState := logHealth.State
	if connState == "" {
		connState = "unknown"
	}
	idleDur := w.cfg.IdleStopDuration()
	st := Status{
		Enabled:           w.cfg.IsEnabled(),
		Managed:           managed,
		UnitName:          w.cfg.UnitName,
		Health:            health,
		Standby:           w.standby,
		Unit:              unit,
		ConnectionState:   connState,
		LastError:         logHealth.LastError,
		ReconnectFailures: logHealth.ReconnectFailures,
		LastCheckAt:       now.UTC().Format(time.RFC3339),
		LastRestartReason: w.lastRestartReason,
		AutoRestarts:      w.autoRestarts,
		ManualRestarts:    w.manualRestarts,
		WakeEvents:        w.wakeEvents,
		NetworkChanges:    w.netChanges,
		IdleStopEnabled:   idleDur > 0,
		IdleStopAfterSec:  int(idleDur.Seconds()),
		IdleVetoReason:    w.idleVetoReason,
		IdleStops:         w.idleStops,
	}
	if w.internetReachable != nil {
		v := *w.internetReachable
		st.InternetReachable = &v
	}
	if !logHealth.LastConnectedAt.IsZero() {
		st.LastConnectedAt = logHealth.LastConnectedAt.UTC().Format(time.RFC3339)
	}
	if !logHealth.LastDisconnectAt.IsZero() {
		st.LastDisconnectAt = logHealth.LastDisconnectAt.UTC().Format(time.RFC3339)
	}
	if !logHealth.LastActivityAt.IsZero() {
		st.LastActivityAt = logHealth.LastActivityAt.UTC().Format(time.RFC3339)
	}
	if !w.lastUserActivityAt.IsZero() {
		st.LastUserActivityAt = w.lastUserActivityAt.UTC().Format(time.RFC3339)
		if idleDur > 0 && unit.ActiveState == "active" && !w.standby {
			idleFor := now.Sub(w.lastUserActivityAt)
			if idleFor < 0 {
				idleFor = 0
			}
			st.IdleForSec = int(idleFor.Seconds())
			if w.idleVetoReason == "" {
				eta := w.lastUserActivityAt.Add(idleDur)
				st.IdleStopETA = eta.UTC().Format(time.RFC3339)
			}
		}
	}
	if !w.lastWakeAt.IsZero() {
		st.LastWakeAt = w.lastWakeAt.UTC().Format(time.RFC3339)
	}
	if !w.lastIdleStopAt.IsZero() {
		st.LastIdleStopAt = w.lastIdleStopAt.UTC().Format(time.RFC3339)
	}
	if !w.lastRestartAt.IsZero() {
		st.LastRestartAt = w.lastRestartAt.UTC().Format(time.RFC3339)
	}
	return st
}
