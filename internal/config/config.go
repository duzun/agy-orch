package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type RemoteControlWatchdogConfig struct {
	Enabled            *bool    `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	UnitName           string   `yaml:"unit_name,omitempty" json:"unit_name,omitempty"`
	CheckIntervalSec   int      `yaml:"check_interval_sec,omitempty" json:"check_interval_sec,omitempty"`
	StaleDisconnectSec int      `yaml:"stale_disconnect_sec,omitempty" json:"stale_disconnect_sec,omitempty"`
	PostWakeGraceSec   int      `yaml:"post_wake_grace_sec,omitempty" json:"post_wake_grace_sec,omitempty"`
	RestartCooldownSec int      `yaml:"restart_cooldown_sec,omitempty" json:"restart_cooldown_sec,omitempty"`
	ProbeAddr          string   `yaml:"probe_addr,omitempty" json:"probe_addr,omitempty"`
	AllowPeerRestart   *bool    `yaml:"allow_peer_restart,omitempty" json:"allow_peer_restart,omitempty"`
	IdleStopAfter      string   `yaml:"idle_stop_after,omitempty" json:"idle_stop_after,omitempty"`
	StartInStandby     bool     `yaml:"start_in_standby,omitempty" json:"start_in_standby,omitempty"`
	ScheduleLead       string   `yaml:"schedule_lead,omitempty" json:"schedule_lead,omitempty"`
	ActivityWatchPaths []string `yaml:"activity_watch_paths,omitempty" json:"activity_watch_paths,omitempty"`
	IdleGuardCommand   string   `yaml:"idle_guard_command,omitempty" json:"idle_guard_command,omitempty"`
}

func boolPtr(v bool) *bool {
	return &v
}

func intPtr(v int) *int {
	return &v
}

func DefaultRemoteControlWatchdogConfig() RemoteControlWatchdogConfig {
	return RemoteControlWatchdogConfig{
		Enabled:            boolPtr(true),
		UnitName:           "antigravity-cli-daemon.service",
		CheckIntervalSec:   15,
		StaleDisconnectSec: 60,
		PostWakeGraceSec:   20,
		RestartCooldownSec: 30,
		ProbeAddr:          "jetski-webchannel.googleapis.com:443",
		AllowPeerRestart:   boolPtr(true),
	}
}

func (c RemoteControlWatchdogConfig) IsEnabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

func (c RemoteControlWatchdogConfig) PeerRestartAllowed() bool {
	if c.AllowPeerRestart == nil {
		return true
	}
	return *c.AllowPeerRestart
}

// IdleStopDuration returns the configured idle-stop threshold, or 0 when disabled.
func (c RemoteControlWatchdogConfig) IdleStopDuration() time.Duration {
	raw := strings.TrimSpace(c.IdleStopAfter)
	if raw == "" || raw == "0" {
		return 0
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0
	}
	return d
}

// IdleStopEnabled reports whether automatic idle-stop into standby is configured.
func (c RemoteControlWatchdogConfig) IdleStopEnabled() bool {
	return c.IdleStopDuration() > 0
}

// ScheduleLeadDuration returns the lead window before scheduled jobs during which idle-stop is vetoed.
func (c RemoteControlWatchdogConfig) ScheduleLeadDuration() time.Duration {
	raw := strings.TrimSpace(c.ScheduleLead)
	if raw == "" {
		return 5 * time.Minute
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return 5 * time.Minute
	}
	return d
}

func (c RemoteControlWatchdogConfig) Normalized() (RemoteControlWatchdogConfig, error) {
	out := c
	if out.Enabled == nil {
		out.Enabled = boolPtr(true)
	}
	if out.AllowPeerRestart == nil {
		out.AllowPeerRestart = boolPtr(true)
	}
	out.UnitName = strings.TrimSpace(out.UnitName)
	if out.UnitName == "" {
		out.UnitName = "antigravity-cli-daemon.service"
	}
	if strings.HasPrefix(out.UnitName, "-") || len(out.UnitName) > 128 {
		return out, fmt.Errorf("invalid remote_control_watchdog.unit_name %q", out.UnitName)
	}
	for i := 0; i < len(out.UnitName); i++ {
		ch := out.UnitName[i]
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '@' || ch == '-'
		if !ok {
			return out, fmt.Errorf("invalid remote_control_watchdog.unit_name %q: disallowed character %q", out.UnitName, ch)
		}
	}
	if out.CheckIntervalSec <= 0 {
		out.CheckIntervalSec = 15
	} else if out.CheckIntervalSec < 5 {
		out.CheckIntervalSec = 5
	}
	if out.StaleDisconnectSec <= 0 {
		out.StaleDisconnectSec = 60
	}
	if out.PostWakeGraceSec <= 0 {
		out.PostWakeGraceSec = 20
	}
	if out.RestartCooldownSec <= 0 {
		out.RestartCooldownSec = 30
	}
	out.ProbeAddr = strings.TrimSpace(out.ProbeAddr)
	if out.ProbeAddr == "" {
		out.ProbeAddr = "jetski-webchannel.googleapis.com:443"
	}
	out.IdleStopAfter = strings.TrimSpace(out.IdleStopAfter)
	if out.IdleStopAfter == "0" || out.IdleStopAfter == "0s" || out.IdleStopAfter == "0m" {
		out.IdleStopAfter = ""
	}
	if out.IdleStopAfter != "" {
		d, err := time.ParseDuration(out.IdleStopAfter)
		if err != nil {
			return out, fmt.Errorf("invalid remote_control_watchdog.idle_stop_after %q: %w", out.IdleStopAfter, err)
		}
		if d < 0 {
			return out, fmt.Errorf("invalid remote_control_watchdog.idle_stop_after %q: must be positive", out.IdleStopAfter)
		}
		if d == 0 {
			out.IdleStopAfter = ""
		}
	}
	out.ScheduleLead = strings.TrimSpace(out.ScheduleLead)
	if out.ScheduleLead != "" {
		d, err := time.ParseDuration(out.ScheduleLead)
		if err != nil {
			return out, fmt.Errorf("invalid remote_control_watchdog.schedule_lead %q: %w", out.ScheduleLead, err)
		}
		if d < 0 {
			return out, fmt.Errorf("invalid remote_control_watchdog.schedule_lead %q: must be non-negative", out.ScheduleLead)
		}
	}
	if len(out.ActivityWatchPaths) > 0 {
		cleanPaths := make([]string, 0, len(out.ActivityWatchPaths))
		seen := make(map[string]bool, len(out.ActivityWatchPaths))
		for _, p := range out.ActivityWatchPaths {
			s := strings.TrimSpace(p)
			if s == "" {
				continue
			}
			expanded := ExpandPath(s)
			if !seen[expanded] {
				seen[expanded] = true
				cleanPaths = append(cleanPaths, expanded)
			}
		}
		out.ActivityWatchPaths = cleanPaths
	}
	out.IdleGuardCommand = strings.TrimSpace(out.IdleGuardCommand)
	return out, nil
}

// MemoryGitBackupConfig configures optional git commit/push history for exported memory Markdown.
type MemoryGitBackupConfig struct {
	Enabled  bool   `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Remote   string `yaml:"remote,omitempty" json:"remote,omitempty"`
	Branch   string `yaml:"branch,omitempty" json:"branch,omitempty"`
	AutoPush bool   `yaml:"auto_push,omitempty" json:"auto_push,omitempty"`
	Interval string `yaml:"interval,omitempty" json:"interval,omitempty"`
}

func (c MemoryGitBackupConfig) IntervalDuration() time.Duration {
	raw := strings.TrimSpace(c.Interval)
	if raw == "" {
		return time.Hour
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return time.Hour
	}
	return d
}

// MemoryConfig configures the shared cross-node SQLite/CRDT memory subsystem.
type MemoryConfig struct {
	Enabled        *bool                 `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	DBPath         string                `yaml:"db_path,omitempty" json:"db_path,omitempty"`
	ExportDir      string                `yaml:"export_dir,omitempty" json:"export_dir,omitempty"`
	ExportDebounce string                `yaml:"export_debounce,omitempty" json:"export_debounce,omitempty"`
	SyncInterval   string                `yaml:"sync_interval,omitempty" json:"sync_interval,omitempty"`
	BackupDir      string                `yaml:"backup_dir,omitempty" json:"backup_dir,omitempty"`
	BackupInterval string                `yaml:"backup_interval,omitempty" json:"backup_interval,omitempty"`
	BackupKeep     int                   `yaml:"backup_keep,omitempty" json:"backup_keep,omitempty"`
	GitBackup      MemoryGitBackupConfig `yaml:"git_backup,omitempty" json:"git_backup,omitempty"`
}

func DefaultMemoryConfig(dataDir string) MemoryConfig {
	dir := strings.TrimSpace(dataDir)
	if dir == "" {
		dir = defaultHomeJoin(".local", "share", "orch")
	}
	return MemoryConfig{
		Enabled:        boolPtr(true),
		DBPath:         filepath.Join(dir, "memory.db"),
		ExportDir:      filepath.Join(dir, "memory-view"),
		ExportDebounce: "2s",
		SyncInterval:   "5m",
		BackupDir:      filepath.Join(dir, "backups", "memory"),
		BackupInterval: "24h",
		BackupKeep:     14,
		GitBackup: MemoryGitBackupConfig{
			Enabled:  false,
			Remote:   "",
			Branch:   "main",
			AutoPush: false,
			Interval: "1h",
		},
	}
}

func (c MemoryConfig) IsEnabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

func (c MemoryConfig) ExportDebounceDuration() time.Duration {
	d, err := time.ParseDuration(strings.TrimSpace(c.ExportDebounce))
	if err != nil || d <= 0 {
		return 2 * time.Second
	}
	return d
}

func (c MemoryConfig) SyncIntervalDuration() time.Duration {
	d, err := time.ParseDuration(strings.TrimSpace(c.SyncInterval))
	if err != nil || d <= 0 {
		return 5 * time.Minute
	}
	return d
}

func (c MemoryConfig) BackupIntervalDuration() time.Duration {
	d, err := time.ParseDuration(strings.TrimSpace(c.BackupInterval))
	if err != nil || d <= 0 {
		return 24 * time.Hour
	}
	return d
}

func (c MemoryConfig) Normalized(dataDir string) (MemoryConfig, error) {
	def := DefaultMemoryConfig(dataDir)
	out := c
	if out.Enabled == nil {
		out.Enabled = boolPtr(true)
	}
	if strings.TrimSpace(out.DBPath) == "" {
		out.DBPath = def.DBPath
	} else {
		out.DBPath = ExpandPath(strings.TrimSpace(out.DBPath))
	}
	if strings.TrimSpace(out.ExportDir) == "" {
		out.ExportDir = def.ExportDir
	} else {
		out.ExportDir = ExpandPath(strings.TrimSpace(out.ExportDir))
	}
	if strings.TrimSpace(out.BackupDir) == "" {
		out.BackupDir = def.BackupDir
	} else {
		out.BackupDir = ExpandPath(strings.TrimSpace(out.BackupDir))
	}
	if strings.TrimSpace(out.ExportDebounce) == "" {
		out.ExportDebounce = def.ExportDebounce
	} else {
		d, err := time.ParseDuration(strings.TrimSpace(out.ExportDebounce))
		if err != nil || d <= 0 {
			return out, fmt.Errorf("invalid memory.export_debounce %q", out.ExportDebounce)
		}
		out.ExportDebounce = strings.TrimSpace(out.ExportDebounce)
	}
	if strings.TrimSpace(out.SyncInterval) == "" {
		out.SyncInterval = def.SyncInterval
	} else {
		d, err := time.ParseDuration(strings.TrimSpace(out.SyncInterval))
		if err != nil || d <= 0 {
			return out, fmt.Errorf("invalid memory.sync_interval %q", out.SyncInterval)
		}
		out.SyncInterval = strings.TrimSpace(out.SyncInterval)
	}
	if strings.TrimSpace(out.BackupInterval) == "" {
		out.BackupInterval = def.BackupInterval
	} else {
		d, err := time.ParseDuration(strings.TrimSpace(out.BackupInterval))
		if err != nil || d <= 0 {
			return out, fmt.Errorf("invalid memory.backup_interval %q", out.BackupInterval)
		}
		out.BackupInterval = strings.TrimSpace(out.BackupInterval)
	}
	if out.BackupKeep <= 0 {
		out.BackupKeep = def.BackupKeep
	}
	out.GitBackup.Remote = strings.TrimSpace(out.GitBackup.Remote)
	out.GitBackup.Branch = strings.TrimSpace(out.GitBackup.Branch)
	if out.GitBackup.Branch == "" {
		out.GitBackup.Branch = "main"
	}
	if strings.TrimSpace(out.GitBackup.Interval) == "" {
		out.GitBackup.Interval = "1h"
	} else {
		d, err := time.ParseDuration(strings.TrimSpace(out.GitBackup.Interval))
		if err != nil || d <= 0 {
			return out, fmt.Errorf("invalid memory.git_backup.interval %q", out.GitBackup.Interval)
		}
		out.GitBackup.Interval = strings.TrimSpace(out.GitBackup.Interval)
	}
	return out, nil
}

type PeerSecurityConfig struct {
	MaxConcurrentConns  int      `yaml:"max_concurrent_conns,omitempty" json:"max_concurrent_conns,omitempty"`
	MaxAuthFailsPerMin  int      `yaml:"max_auth_fails_per_min,omitempty" json:"max_auth_fails_per_min,omitempty"`
	HandshakeTimeoutSec int      `yaml:"handshake_timeout_sec,omitempty" json:"handshake_timeout_sec,omitempty"`
	AllowedCIDRs        []string `yaml:"allowed_cidrs,omitempty" json:"allowed_cidrs,omitempty"`
}

func DefaultPeerSecurityConfig() PeerSecurityConfig {
	return PeerSecurityConfig{
		MaxConcurrentConns:  64,
		MaxAuthFailsPerMin:  20,
		HandshakeTimeoutSec: 5,
	}
}

func (c PeerSecurityConfig) Normalized() (PeerSecurityConfig, error) {
	out := c
	if out.MaxConcurrentConns <= 0 {
		out.MaxConcurrentConns = 64
	}
	if out.MaxAuthFailsPerMin <= 0 {
		out.MaxAuthFailsPerMin = 20
	}
	if out.HandshakeTimeoutSec <= 0 {
		out.HandshakeTimeoutSec = 5
	}
	cleanCIDRs := make([]string, 0, len(out.AllowedCIDRs))
	for _, raw := range out.AllowedCIDRs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(s); err == nil {
			cleanCIDRs = append(cleanCIDRs, s)
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			if ip.To4() != nil {
				cleanCIDRs = append(cleanCIDRs, ip.String()+"/32")
			} else {
				cleanCIDRs = append(cleanCIDRs, ip.String()+"/128")
			}
			continue
		}
		return out, fmt.Errorf("invalid peer_security.allowed_cidrs entry %q", raw)
	}
	out.AllowedCIDRs = cleanCIDRs
	return out, nil
}

type NodeConfig struct {
	NodeID                   string                      `yaml:"node_id" json:"node_id"`
	Role                     string                      `yaml:"role" json:"role"`
	Listen                   string                      `yaml:"listen" json:"listen"`
	PeerListen               string                      `yaml:"peer_listen" json:"peer_listen"`
	PeerSecurity             PeerSecurityConfig          `yaml:"peer_security,omitempty" json:"peer_security,omitempty"`
	StateDB                  string                      `yaml:"state_db" json:"state_db"`
	RuntimeDir               string                      `yaml:"runtime_dir" json:"runtime_dir"`
	AgyBin                   string                      `yaml:"agy_bin" json:"agy_bin"`
	AgySummariesDB           string                      `yaml:"agy_summaries_db" json:"agy_summaries_db"`
	WorkerBackend            string                      `yaml:"worker_backend,omitempty" json:"worker_backend,omitempty"`
	ACPIdleTTLSec            int                         `yaml:"acp_idle_ttl_sec,omitempty" json:"acp_idle_ttl_sec,omitempty"`
	ACPMaxWarmSessions       int                         `yaml:"acp_max_warm_sessions,omitempty" json:"acp_max_warm_sessions,omitempty"`
	DefaultModel             string                      `yaml:"default_model,omitempty" json:"default_model,omitempty"`
	FallbackModels           []string                    `yaml:"fallback_models,omitempty" json:"fallback_models,omitempty"`
	AllowPeerRelay           bool                        `yaml:"allow_peer_relay,omitempty" json:"allow_peer_relay,omitempty"`
	MaxHops                  int                         `yaml:"max_hops" json:"max_hops"`
	DefaultTimeoutSec        int                         `yaml:"default_timeout_sec" json:"default_timeout_sec"`
	AllowedPaths             []string                    `yaml:"allowed_paths" json:"allowed_paths"`
	DeniedPaths              []string                    `yaml:"denied_paths" json:"denied_paths"`
	ApprovalRequired         []string                    `yaml:"approval_required" json:"approval_required"`
	CoordinatorConversations []string                    `yaml:"coordinator_conversations,omitempty" json:"coordinator_conversations,omitempty"`
	RemoteControlWatchdog    RemoteControlWatchdogConfig `yaml:"remote_control_watchdog,omitempty" json:"remote_control_watchdog,omitempty"`
	Memory                   MemoryConfig                `yaml:"memory,omitempty" json:"memory,omitempty"`
	OpenHands                OpenHandsConfig             `yaml:"openhands,omitempty" json:"openhands,omitempty"`
	Telegram                 TelegramConfig              `yaml:"telegram,omitempty" json:"telegram,omitempty"`
}

// OpenHandsConfig opts a node into the OpenHands Agent Server handler.
// Strictly opt-in: nodes without an openhands: block keep enabled=false.
// The session API key is only ever read from APIKeyFile (or the
// OPENHANDS_API_KEY env fallback in the client); inline keys are rejected.
type OpenHandsConfig struct {
	Enabled              bool   `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	BaseURL              string `yaml:"base_url,omitempty" json:"base_url,omitempty"`
	APIKeyFile           string `yaml:"api_key_file,omitempty" json:"api_key_file,omitempty"`
	InlineAPIKey         string `yaml:"api_key,omitempty" json:"-"`
	DefaultAgentProfile  string `yaml:"default_agent_profile,omitempty" json:"default_agent_profile,omitempty"`
	PollInterval         string `yaml:"poll_interval,omitempty" json:"poll_interval,omitempty"`
	DefaultMaxIterations int    `yaml:"default_max_iterations,omitempty" json:"default_max_iterations,omitempty"`
	DefaultRuntime       string `yaml:"default_runtime,omitempty" json:"default_runtime,omitempty"`
}

const (
	defaultOpenHandsBaseURL    = "http://127.0.0.1:8000"
	defaultOpenHandsPollPeriod = "3s"
	minOpenHandsPollPeriod     = 500 * time.Millisecond
)

// DefaultOpenHandsConfig returns the disabled-by-default OpenHands config.
func DefaultOpenHandsConfig() OpenHandsConfig {
	return OpenHandsConfig{Enabled: false}
}

// Normalized applies defaults and validates openhands config values.
// http:// base URLs are only allowed for loopback hosts; remote hosts require
// https://. Poll interval must parse and be at least 500ms.
func (c OpenHandsConfig) Normalized() (OpenHandsConfig, error) {
	out := c
	if strings.TrimSpace(out.InlineAPIKey) != "" {
		out.InlineAPIKey = ""
		return out, fmt.Errorf("openhands.api_key inline secrets are forbidden; use openhands.api_key_file")
	}
	out.BaseURL = strings.TrimSpace(out.BaseURL)
	if out.BaseURL == "" {
		out.BaseURL = defaultOpenHandsBaseURL
	}
	base, err := ValidateOpenHandsBaseURL(out.BaseURL)
	if err != nil {
		return out, fmt.Errorf("invalid openhands.base_url: %w", err)
	}
	out.BaseURL = base

	out.APIKeyFile = strings.TrimSpace(out.APIKeyFile)
	if out.APIKeyFile == "" {
		out.APIKeyFile = ExpandPath(filepath.Join("~", ".openhands", "agent-canvas", "api-key.txt"))
	} else {
		out.APIKeyFile = ExpandPath(out.APIKeyFile)
	}

	out.PollInterval = strings.TrimSpace(out.PollInterval)
	if out.PollInterval == "" {
		out.PollInterval = defaultOpenHandsPollPeriod
	}
	d, err := time.ParseDuration(out.PollInterval)
	if err != nil {
		return out, fmt.Errorf("invalid openhands.poll_interval %q: %w", out.PollInterval, err)
	}
	if d < minOpenHandsPollPeriod {
		return out, fmt.Errorf("invalid openhands.poll_interval %q: must be >= %s", out.PollInterval, minOpenHandsPollPeriod)
	}

	out.DefaultAgentProfile = strings.TrimSpace(out.DefaultAgentProfile)
	out.DefaultRuntime = strings.ToLower(strings.TrimSpace(out.DefaultRuntime))
	switch out.DefaultRuntime {
	case "", "local", "docker":
	default:
		return out, fmt.Errorf("invalid openhands.default_runtime %q: must be \"\", \"local\", or \"docker\"", c.DefaultRuntime)
	}

	if out.DefaultMaxIterations < 0 {
		return out, fmt.Errorf("invalid openhands.default_max_iterations %d: must be >= 0", out.DefaultMaxIterations)
	}
	return out, nil
}

// PollIntervalDuration returns the normalized poll interval as a duration
// (default 3s; invalid values fall back to the default).
func (c OpenHandsConfig) PollIntervalDuration() time.Duration {
	d, err := time.ParseDuration(strings.TrimSpace(c.PollInterval))
	if err != nil || d < minOpenHandsPollPeriod {
		return 3 * time.Second
	}
	return d
}

// ValidateOpenHandsBaseURL enforces the loopback-safe URL policy shared by
// config and the openhands client: http:// only for loopback hosts,
// https:// required remotely; no userinfo, query, or fragment.
func ValidateOpenHandsBaseURL(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", fmt.Errorf("empty openhands base_url")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("URL %q must use http:// or https://", raw)
	}
	if u.User != nil {
		return "", fmt.Errorf("URL %q must not embed userinfo", raw)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("URL %q must not include query or fragment", raw)
	}
	host := u.Hostname()
	if strings.TrimSpace(host) == "" {
		return "", fmt.Errorf("URL %q missing host", raw)
	}
	if portStr := u.Port(); portStr != "" {
		portNum, err := strconv.Atoi(portStr)
		if err != nil || portNum < 1 || portNum > 65535 {
			return "", fmt.Errorf("URL %q has invalid port %q", raw, portStr)
		}
	}
	if scheme == "http" {
		loopback := strings.EqualFold(host, "localhost")
		if !loopback {
			if ip := net.ParseIP(host); ip != nil {
				loopback = ip.IsLoopback()
			}
		}
		if !loopback {
			return "", fmt.Errorf("http:// is only allowed for loopback hosts; use https:// for %q", host)
		}
	}
	return trimmed, nil
}

// TelegramRouteConfig configures how incoming Telegram text, voice, or photo
// messages are submitted as local orchd tasks.
type TelegramRouteConfig struct {
	Capability     string `yaml:"capability,omitempty" json:"capability,omitempty"`
	ConversationID string `yaml:"conversation_id,omitempty" json:"conversation_id,omitempty"`
	ProjectID      string `yaml:"project_id,omitempty" json:"project_id,omitempty"`
	Workspace      string `yaml:"workspace,omitempty" json:"workspace,omitempty"`
	Model          string `yaml:"model,omitempty" json:"model,omitempty"`
	AutoApprove    bool   `yaml:"auto_approve,omitempty" json:"auto_approve,omitempty"`
	StagingDir     string `yaml:"staging_dir,omitempty" json:"staging_dir,omitempty"`         // used for photo_route
	PromptTemplate string `yaml:"prompt_template,omitempty" json:"prompt_template,omitempty"` // supports {{file_path}}, {{caption}}, {{transcript}}
}

// TelegramTranscriptionConfig configures optional OpenAI/Groq-compatible
// Whisper voice-note transcription for Telegram voice/audio messages.
type TelegramTranscriptionConfig struct {
	Enabled      bool   `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	BaseURL      string `yaml:"base_url,omitempty" json:"base_url,omitempty"`         // default "https://api.groq.com/openai/v1"
	APIKeyFile   string `yaml:"api_key_file,omitempty" json:"api_key_file,omitempty"` // expands ~/
	InlineAPIKey string `yaml:"api_key,omitempty" json:"-"`
	Model        string `yaml:"model,omitempty" json:"model,omitempty"`       // default "whisper-large-v3-turbo"
	Language     string `yaml:"language,omitempty" json:"language,omitempty"` // optional ISO-639-1 hint
}

// TelegramConfig configures the opt-in Telegram human-in-the-loop control and
// task-routing bridge. Strictly fail-closed on AllowedUserIDs when enabled.
type TelegramConfig struct {
	Enabled                bool                        `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	APIBaseURL             string                      `yaml:"api_base_url,omitempty" json:"api_base_url,omitempty"`     // default "https://api.telegram.org"
	BotTokenFile           string                      `yaml:"bot_token_file,omitempty" json:"bot_token_file,omitempty"` // default "~/.config/orch/secrets/telegram.token", expands ~/
	InlineBotToken         string                      `yaml:"bot_token,omitempty" json:"-"`
	AllowedUserIDs         []int64                     `yaml:"allowed_user_ids,omitempty" json:"allowed_user_ids,omitempty"` // fail-closed!
	PollTimeoutSec         int                         `yaml:"poll_timeout_sec,omitempty" json:"poll_timeout_sec,omitempty"` // default 25
	NotifyApprovals        *bool                       `yaml:"notify_approvals,omitempty" json:"notify_approvals,omitempty"`
	ApprovalNotifyDelaySec *int                        `yaml:"approval_notify_delay_sec,omitempty" json:"approval_notify_delay_sec,omitempty"` // default 8 (0 = immediate)
	NotifyCompletions      *bool                       `yaml:"notify_completions,omitempty" json:"notify_completions,omitempty"`
	NotifyFailures         *bool                       `yaml:"notify_failures,omitempty" json:"notify_failures,omitempty"`
	CockpitURL             string                      `yaml:"cockpit_url,omitempty" json:"cockpit_url,omitempty"` // default "http://127.0.0.1:7420/ui"; "none" or "-" disables links
	WakeRemoteControl      bool                        `yaml:"wake_remote_control,omitempty" json:"wake_remote_control,omitempty"`
	DefaultRoute           TelegramRouteConfig         `yaml:"default_route,omitempty" json:"default_route,omitempty"`
	PhotoRoute             TelegramRouteConfig         `yaml:"photo_route,omitempty" json:"photo_route,omitempty"`
	Transcription          TelegramTranscriptionConfig `yaml:"transcription,omitempty" json:"transcription,omitempty"`
}

const (
	defaultTelegramAPIBaseURL             = "https://api.telegram.org"
	defaultTelegramBotTokenFile           = "~/.config/orch/secrets/telegram.token"
	defaultTelegramPhotoStagingDir        = "~/.local/share/orch/telegram-inbox"
	defaultTelegramPollTimeoutSec         = 25
	defaultTelegramApprovalNotifyDelaySec = 8
	defaultTelegramCockpitURL             = "http://127.0.0.1:7420/ui"
	defaultTelegramTranscribeURL          = "https://api.groq.com/openai/v1"
	defaultTelegramTranscribeModel        = "whisper-large-v3-turbo"
)

// DefaultTelegramConfig returns the disabled-by-default Telegram bridge config.
func DefaultTelegramConfig() TelegramConfig {
	return TelegramConfig{Enabled: false}
}

// ShouldNotifyApprovals reports whether awaiting_approval push notifications are enabled.
func (c TelegramConfig) ShouldNotifyApprovals() bool {
	if c.NotifyApprovals == nil {
		return true
	}
	return *c.NotifyApprovals
}

// ApprovalNotifyDelay returns the grace window before pushing an awaiting_approval
// notification to Telegram (default 8s; 0 sends immediately).
func (c TelegramConfig) ApprovalNotifyDelay() time.Duration {
	if c.ApprovalNotifyDelaySec == nil {
		return time.Duration(defaultTelegramApprovalNotifyDelaySec) * time.Second
	}
	if *c.ApprovalNotifyDelaySec <= 0 {
		return 0
	}
	return time.Duration(*c.ApprovalNotifyDelaySec) * time.Second
}

// ShouldNotifyCompletions reports whether terminal task outcome notifications are enabled globally.
func (c TelegramConfig) ShouldNotifyCompletions() bool {
	if c.NotifyCompletions == nil {
		return true
	}
	return *c.NotifyCompletions
}

// ShouldNotifyFailures reports whether failed or timed_out background task
// notifications are enabled. When NotifyFailures is nil, it falls back to
// ShouldNotifyCompletions() for backward compatibility.
func (c TelegramConfig) ShouldNotifyFailures() bool {
	if c.NotifyFailures != nil {
		return *c.NotifyFailures
	}
	return c.ShouldNotifyCompletions()
}

func isDisabledCockpitURL(s string) bool {
	return strings.EqualFold(s, "none") || s == "-"
}

// EffectiveCockpitURL returns the trimmed Cockpit UI base URL used for #task/
// and #thread/ deep-links, defaulting to http://127.0.0.1:7420/ui when empty,
// or "" when disabled via "none" or "-".
func (c TelegramConfig) EffectiveCockpitURL() string {
	trimmed := strings.TrimRight(strings.TrimSpace(c.CockpitURL), "/")
	if trimmed == "" {
		return defaultTelegramCockpitURL
	}
	if isDisabledCockpitURL(trimmed) {
		return ""
	}
	return trimmed
}

func normalizeTelegramRoute(r TelegramRouteConfig, routeName string) (TelegramRouteConfig, error) {
	out := r
	out.Capability = strings.TrimSpace(out.Capability)
	out.ConversationID = strings.TrimSpace(out.ConversationID)
	if out.ConversationID != "" {
		if strings.ContainsRune(out.ConversationID, 0) || strings.Contains(out.ConversationID, "..") || strings.ContainsAny(out.ConversationID, "/\\,") {
			return out, fmt.Errorf("invalid telegram.%s.conversation_id %q", routeName, r.ConversationID)
		}
	}
	out.ProjectID = strings.TrimSpace(out.ProjectID)
	out.Workspace = strings.TrimSpace(out.Workspace)
	if out.Workspace != "" {
		out.Workspace = ExpandPath(out.Workspace)
	}
	out.Model = strings.TrimSpace(out.Model)
	out.StagingDir = strings.TrimSpace(out.StagingDir)
	if out.StagingDir != "" {
		out.StagingDir = ExpandPath(out.StagingDir)
	}
	out.PromptTemplate = strings.TrimSpace(out.PromptTemplate)
	return out, nil
}

// ValidateTelegramBaseURL enforces https:// for remote endpoints while allowing
// http:// on loopback hosts for unit tests (httptest.NewServer).
func ValidateTelegramBaseURL(raw string) (string, error) {
	base, err := ValidateOpenHandsBaseURL(raw)
	if err != nil {
		return "", err
	}
	return base, nil
}

// Normalized applies defaults, expands ~/ paths, and validates fail-closed Telegram settings.
func (c TelegramConfig) Normalized() (TelegramConfig, error) {
	out := c
	if strings.TrimSpace(out.InlineBotToken) != "" {
		out.InlineBotToken = ""
		return out, fmt.Errorf("telegram.bot_token inline secrets are forbidden; use telegram.bot_token_file")
	}
	if strings.TrimSpace(out.Transcription.InlineAPIKey) != "" {
		out.Transcription.InlineAPIKey = ""
		return out, fmt.Errorf("telegram.transcription.api_key inline secrets are forbidden; use telegram.transcription.api_key_file")
	}

	out.APIBaseURL = strings.TrimSpace(out.APIBaseURL)
	if out.APIBaseURL == "" {
		out.APIBaseURL = defaultTelegramAPIBaseURL
	}
	apiBase, err := ValidateTelegramBaseURL(out.APIBaseURL)
	if err != nil {
		return out, fmt.Errorf("invalid telegram.api_base_url: %w", err)
	}
	out.APIBaseURL = apiBase

	out.BotTokenFile = strings.TrimSpace(out.BotTokenFile)
	if out.BotTokenFile == "" {
		out.BotTokenFile = ExpandPath(defaultTelegramBotTokenFile)
	} else {
		out.BotTokenFile = ExpandPath(out.BotTokenFile)
	}

	if out.PollTimeoutSec < 0 {
		return out, fmt.Errorf("invalid telegram.poll_timeout_sec %d: must be >= 0", out.PollTimeoutSec)
	}
	if out.PollTimeoutSec == 0 {
		out.PollTimeoutSec = defaultTelegramPollTimeoutSec
	} else if out.PollTimeoutSec > 60 {
		out.PollTimeoutSec = 60
	}

	if out.NotifyApprovals == nil {
		out.NotifyApprovals = boolPtr(true)
	}
	if out.ApprovalNotifyDelaySec == nil {
		out.ApprovalNotifyDelaySec = intPtr(defaultTelegramApprovalNotifyDelaySec)
	} else if *out.ApprovalNotifyDelaySec < 0 {
		return out, fmt.Errorf("invalid telegram.approval_notify_delay_sec %d: must be >= 0", *out.ApprovalNotifyDelaySec)
	}
	if out.NotifyCompletions == nil {
		out.NotifyCompletions = boolPtr(true)
	}

	out.CockpitURL = strings.TrimRight(strings.TrimSpace(out.CockpitURL), "/")
	if out.CockpitURL == "" {
		out.CockpitURL = defaultTelegramCockpitURL
	} else if !isDisabledCockpitURL(out.CockpitURL) {
		u, err := url.Parse(out.CockpitURL)
		if err != nil {
			return out, fmt.Errorf("invalid telegram.cockpit_url %q: %w", c.CockpitURL, err)
		}
		scheme := strings.ToLower(u.Scheme)
		if (scheme != "http" && scheme != "https") || u.Host == "" || strings.TrimSpace(u.Hostname()) == "" || u.User != nil {
			return out, fmt.Errorf("invalid telegram.cockpit_url %q: must use http:// or https:// with a non-empty host and no userinfo", c.CockpitURL)
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return out, fmt.Errorf("invalid telegram.cockpit_url %q: must not include query or fragment", c.CockpitURL)
		}
		if portStr := u.Port(); portStr != "" {
			if portNum, err := strconv.Atoi(portStr); err != nil || portNum < 1 || portNum > 65535 {
				return out, fmt.Errorf("invalid telegram.cockpit_url %q: invalid port %q", c.CockpitURL, portStr)
			}
		}
	}

	if len(out.AllowedUserIDs) > 0 {
		seen := make(map[int64]bool, len(out.AllowedUserIDs))
		cleanIDs := make([]int64, 0, len(out.AllowedUserIDs))
		for _, id := range out.AllowedUserIDs {
			if id <= 0 {
				return out, fmt.Errorf("invalid telegram.allowed_user_ids entry %d: must be positive", id)
			}
			if !seen[id] {
				seen[id] = true
				cleanIDs = append(cleanIDs, id)
			}
		}
		out.AllowedUserIDs = cleanIDs
	}
	if out.Enabled && len(out.AllowedUserIDs) == 0 {
		return out, fmt.Errorf("telegram.allowed_user_ids must not be empty when telegram.enabled is true")
	}

	defRoute, err := normalizeTelegramRoute(out.DefaultRoute, "default_route")
	if err != nil {
		return out, err
	}
	out.DefaultRoute = defRoute

	photoRoute, err := normalizeTelegramRoute(out.PhotoRoute, "photo_route")
	if err != nil {
		return out, err
	}
	if photoRoute.StagingDir == "" {
		photoRoute.StagingDir = ExpandPath(defaultTelegramPhotoStagingDir)
	}
	out.PhotoRoute = photoRoute

	out.Transcription.BaseURL = strings.TrimSpace(out.Transcription.BaseURL)
	if out.Transcription.BaseURL == "" {
		out.Transcription.BaseURL = defaultTelegramTranscribeURL
	}
	trBase, err := ValidateTelegramBaseURL(out.Transcription.BaseURL)
	if err != nil {
		return out, fmt.Errorf("invalid telegram.transcription.base_url: %w", err)
	}
	out.Transcription.BaseURL = trBase

	out.Transcription.APIKeyFile = strings.TrimSpace(out.Transcription.APIKeyFile)
	if out.Transcription.APIKeyFile != "" {
		out.Transcription.APIKeyFile = ExpandPath(out.Transcription.APIKeyFile)
	}
	out.Transcription.Model = strings.TrimSpace(out.Transcription.Model)
	if out.Transcription.Model == "" {
		out.Transcription.Model = defaultTelegramTranscribeModel
	}
	out.Transcription.Language = strings.TrimSpace(out.Transcription.Language)

	return out, nil
}

// IsCoordinatorConversation reports whether convID is explicitly opt-in allowlisted
// as a coordinator conversation permitted to invoke orchestrator MCP tools without
// ORCH_WORKER_ISOLATED=1.
func (c NodeConfig) IsCoordinatorConversation(convID string) bool {
	target := strings.TrimSpace(convID)
	if target == "" || len(c.CoordinatorConversations) == 0 {
		return false
	}
	for _, raw := range c.CoordinatorConversations {
		if strings.TrimSpace(raw) == target {
			return true
		}
	}
	return false
}

type CapabilityDef struct {
	Name             string `yaml:"name" json:"name"`
	Description      string `yaml:"description" json:"description"`
	Handler          string `yaml:"handler" json:"handler"` // native, agy, approval_only
	Mode             string `yaml:"mode,omitempty" json:"mode,omitempty"`
	RequiresApproval bool   `yaml:"requires_approval" json:"requires_approval"`
	ReadOnly         bool   `yaml:"read_only" json:"read_only"`
	LocalOnly        bool   `yaml:"local_only,omitempty" json:"local_only,omitempty"`
	ProbeBin         string `yaml:"probe_bin,omitempty" json:"probe_bin,omitempty"`
	ProbePath        string `yaml:"probe_path,omitempty" json:"probe_path,omitempty"`
	Enabled          bool   `yaml:"enabled" json:"enabled"`
}

type CapabilitiesConfig struct {
	Capabilities []CapabilityDef `yaml:"capabilities" json:"capabilities"`
}

type PeerDef struct {
	NodeID               string   `yaml:"node_id" json:"node_id"`
	PrimaryURL           string   `yaml:"primary_url,omitempty" json:"primary_url,omitempty"`
	FallbackURL          string   `yaml:"fallback_url,omitempty" json:"fallback_url,omitempty"`
	URLs                 []string `yaml:"urls,omitempty" json:"urls,omitempty"`
	TLSServerName        string   `yaml:"tls_server_name,omitempty" json:"tls_server_name,omitempty"`
	DialTimeoutMS        int      `yaml:"dial_timeout_ms,omitempty" json:"dial_timeout_ms,omitempty"`
	Enabled              bool     `yaml:"enabled" json:"enabled"`
	AllowRelay           bool     `yaml:"allow_relay,omitempty" json:"allow_relay,omitempty"`
	AllowLocalOnly       bool     `yaml:"allow_local_only,omitempty" json:"allow_local_only,omitempty"`
	AllowedCapabilities  []string `yaml:"allowed_capabilities,omitempty" json:"allowed_capabilities,omitempty"`
	AllowedPaths         []string `yaml:"allowed_paths,omitempty" json:"allowed_paths,omitempty"`
	AllowedConversations []string `yaml:"allowed_conversations,omitempty" json:"allowed_conversations,omitempty"`
	Capabilities         []string `yaml:"capabilities,omitempty" json:"capabilities,omitempty"`
}

// EffectiveURLs returns the ordered, deduplicated list of candidate peer base URLs,
// preserving backward compatibility with primary_url/fallback_url while supporting urls[].
func (p PeerDef) EffectiveURLs() []string {
	raw := make([]string, 0, len(p.URLs)+2)
	if s := strings.TrimRight(strings.TrimSpace(p.PrimaryURL), "/"); s != "" {
		raw = append(raw, s)
	}
	if s := strings.TrimRight(strings.TrimSpace(p.FallbackURL), "/"); s != "" {
		raw = append(raw, s)
	}
	for _, u := range p.URLs {
		if s := strings.TrimRight(strings.TrimSpace(u), "/"); s != "" {
			raw = append(raw, s)
		}
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// ValidatePeerURL enforces strict HTTPS (mTLS) URLs for peer endpoints on any valid port.
func ValidatePeerURL(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", fmt.Errorf("empty peer URL")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid peer URL %q: %w", raw, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", fmt.Errorf("peer URL %q must use https:// scheme", raw)
	}
	if u.User != nil {
		return "", fmt.Errorf("peer URL %q must not embed userinfo", raw)
	}
	host := u.Hostname()
	if strings.TrimSpace(host) == "" {
		return "", fmt.Errorf("peer URL %q missing host", raw)
	}
	if portStr := u.Port(); portStr != "" {
		portNum, err := strconv.Atoi(portStr)
		if err != nil || portNum < 1 || portNum > 65535 {
			return "", fmt.Errorf("peer URL %q has invalid port %q", raw, portStr)
		}
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("peer URL %q must not include query or fragment", raw)
	}
	return trimmed, nil
}

const (
	EnvWorkerIsolated     = "ORCH_WORKER_ISOLATED"
	EnvChainConversations = "ORCH_CHAIN_CONVERSATIONS"
	EnvChainDepth         = "ORCH_CHAIN_DEPTH"
)

// ParseChainConversations splits a comma-separated conversation chain env/header value into
// trimmed, non-empty conversation IDs preserving order.
func ParseChainConversations(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// ParseChainDepth parses a non-negative integer hop depth from env/header text.
func ParseChainDepth(raw string) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// IsIsolatedWorker returns true when the current process runs inside an orchd-spawned worker environment.
func IsIsolatedWorker() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(EnvWorkerIsolated)))
	return v != "" && v != "0" && v != "false"
}

// CheckNotIsolatedWorker rejects sensitive orchd client subcommands inside isolated worker processes.
func CheckNotIsolatedWorker(subcommand string) error {
	if IsIsolatedWorker() {
		return fmt.Errorf("refusing to run orchd %s inside an isolated worker process (%s is set)", subcommand, EnvWorkerIsolated)
	}
	return nil
}

type PeersConfig struct {
	Peers []PeerDef `yaml:"peers" json:"peers"`
}

type Bundle struct {
	ConfigDir    string
	SecretsDir   string
	LocalToken   string
	Node         NodeConfig
	Capabilities CapabilitiesConfig
	Peers        PeersConfig
}

func DefaultConfigDir() string {
	if v := os.Getenv("ORCH_CONFIG_DIR"); v != "" {
		return v
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "orch")
}

func ExpandPath(p string) string {
	if p == "" {
		return p
	}
	if strings.HasPrefix(p, "~/") {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, p[2:])
	}
	return os.ExpandEnv(p)
}

// DefaultNodeID derives a sanitized lowercase node identifier from os.Hostname(),
// falling back to "local" when unavailable.
func DefaultNodeID() string {
	host, err := os.Hostname()
	if err != nil {
		return "local"
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if idx := strings.IndexByte(host, '.'); idx > 0 {
		host = host[:idx]
	}
	var b strings.Builder
	for i := 0; i < len(host); i++ {
		ch := host[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' {
			b.WriteByte(ch)
		}
	}
	out := strings.Trim(b.String(), "-_")
	if out == "" {
		return "local"
	}
	return out
}

func defaultHomeJoin(elems ...string) string {
	home, _ := os.UserHomeDir()
	if strings.TrimSpace(home) == "" {
		return filepath.Join(append([]string{"~"}, elems...)...)
	}
	return filepath.Join(append([]string{home}, elems...)...)
}

func DefaultNodeConfig() NodeConfig {
	runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
	if runtimeDir == "" {
		runtimeDir = filepath.Join(os.TempDir(), fmt.Sprintf("orch-%d", os.Getuid()))
	} else {
		runtimeDir = filepath.Join(runtimeDir, "orch")
	}
	return NodeConfig{
		NodeID:             DefaultNodeID(),
		Role:               "orchestrator",
		Listen:             "127.0.0.1:7420",
		PeerListen:         "",
		PeerSecurity:       DefaultPeerSecurityConfig(),
		StateDB:            defaultHomeJoin(".local", "share", "orch", "state.db"),
		RuntimeDir:         runtimeDir,
		AgyBin:             defaultHomeJoin(".local", "bin", "agy"),
		AgySummariesDB:     defaultHomeJoin(".gemini", "antigravity-cli", "conversation_summaries.db"),
		WorkerBackend:      "acp",
		ACPIdleTTLSec:      25,
		ACPMaxWarmSessions: 8,
		DefaultModel:       "",
		FallbackModels: []string{
			"gemini-4-carbon-medium",
			"gemini-3.8-flash-medium",
		},
		MaxHops:           4,
		DefaultTimeoutSec: 300,
		AllowedPaths: []string{
			defaultHomeJoin("git"),
			defaultHomeJoin("src"),
		},
		DeniedPaths: []string{
			defaultHomeJoin(".ssh"),
			defaultHomeJoin(".gnupg"),
			defaultHomeJoin(".gemini"),
			defaultHomeJoin(".config", "orch", "secrets"),
			"/etc",
		},
		ApprovalRequired: []string{
			"filesystem.write",
			"project.implement",
			"antigravity.delegate",
			"openhands.implement",
			"openhands.automation",
		},
		RemoteControlWatchdog: DefaultRemoteControlWatchdogConfig(),
		Memory:                DefaultMemoryConfig(defaultHomeJoin(".local", "share", "orch")),
		OpenHands:             DefaultOpenHandsConfig(),
		Telegram:              DefaultTelegramConfig(),
	}
}

func DefaultCapabilitiesConfig() CapabilitiesConfig {
	agyBin := defaultHomeJoin(".local", "bin", "agy")
	return CapabilitiesConfig{
		Capabilities: []CapabilityDef{
			{
				Name:        "filesystem.read",
				Description: "Bounded read or directory listing within allowed_paths",
				Handler:     "native",
				ReadOnly:    true,
				Enabled:     true,
			},
			{
				Name:             "filesystem.write",
				Description:      "Write a file within allowed_paths (requires approval)",
				Handler:          "native",
				RequiresApproval: true,
				ReadOnly:         false,
				Enabled:          true,
			},
			{
				Name:        "git.status",
				Description: "Run git status --short --branch in a workspace",
				Handler:     "native",
				ReadOnly:    true,
				ProbeBin:    "git",
				Enabled:     true,
			},
			{
				Name:        "antigravity.session.list",
				Description: "List Antigravity CLI sessions and active orchd workers",
				Handler:     "native",
				ReadOnly:    true,
				LocalOnly:   true,
				Enabled:     true,
			},
			{
				Name:        "task.status",
				Description: "Inspect status and recent events of an orchd task",
				Handler:     "native",
				ReadOnly:    true,
				Enabled:     true,
			},
			{
				Name:        "project.analyze",
				Description: "Run supervised agy in plan/sandbox mode to analyze a workspace",
				Handler:     "agy",
				Mode:        "plan",
				ReadOnly:    true,
				ProbeBin:    agyBin,
				Enabled:     true,
			},
			{
				Name:             "project.implement",
				Description:      "Run supervised agy in accept-edits/sandbox mode (requires approval)",
				Handler:          "agy",
				Mode:             "accept-edits",
				RequiresApproval: true,
				ReadOnly:         false,
				ProbeBin:         agyBin,
				Enabled:          true,
			},
			{
				Name:             "antigravity.delegate",
				Description:      "Delegate a prompt to a supervised agy worker (requires approval)",
				Handler:          "agy",
				Mode:             "plan",
				RequiresApproval: true,
				ReadOnly:         false,
				ProbeBin:         agyBin,
				Enabled:          true,
			},
			{
				Name:        "openhands.analyze",
				Description: "Run an OpenHands agent conversation to analyze a workspace (read-only by convention)",
				Handler:     "openhands",
				Mode:        "analyze",
				ReadOnly:    true,
				Enabled:     true,
			},
			{
				Name:             "openhands.implement",
				Description:      "Run an OpenHands agent conversation that implements changes in a workspace (requires approval)",
				Handler:          "openhands",
				Mode:             "implement",
				RequiresApproval: true,
				ReadOnly:         false,
				Enabled:          true,
			},
			{
				Name:             "openhands.automation",
				Description:      "Dispatch an OpenHands automation run and wait for its terminal status (requires approval)",
				Handler:          "openhands",
				Mode:             "automation",
				RequiresApproval: true,
				ReadOnly:         false,
				Enabled:          true,
			},
			{
				Name:             "remote_control.status",
				Description:      "Inspect local Antigravity Remote Control daemon and watchdog health",
				Handler:          "native",
				RequiresApproval: false,
				ReadOnly:         true,
				LocalOnly:        false,
				Enabled:          true,
			},
			{
				Name:             "remote_control.restart",
				Description:      "Restart local Antigravity Remote Control daemon (rate-limited, audited)",
				Handler:          "native",
				RequiresApproval: false,
				ReadOnly:         false,
				LocalOnly:        false,
				Enabled:          true,
			},
			{
				Name:             "remote_control.wake",
				Description:      "Idempotently wake local Antigravity Remote Control daemon out of standby (audited)",
				Handler:          "native",
				RequiresApproval: false,
				ReadOnly:         false,
				LocalOnly:        false,
				Enabled:          true,
			},
		},
	}
}

func Load(configDir string) (*Bundle, error) {
	if configDir == "" {
		configDir = DefaultConfigDir()
	}
	configDir = ExpandPath(configDir)
	secretsDir := filepath.Join(configDir, "secrets")

	node := DefaultNodeConfig()
	// Let omitted memory.* fields inherit filepath.Dir(node.StateDB) after node.yaml loads.
	node.Memory = MemoryConfig{}
	if err := readYAMLIfExists(filepath.Join(configDir, "node.yaml"), &node); err != nil {
		return nil, fmt.Errorf("load node.yaml: %w", err)
	}
	node.StateDB = ExpandPath(node.StateDB)
	node.RuntimeDir = ExpandPath(node.RuntimeDir)
	node.AgyBin = ExpandPath(node.AgyBin)
	node.AgySummariesDB = ExpandPath(node.AgySummariesDB)
	for i := range node.AllowedPaths {
		node.AllowedPaths[i] = ExpandPath(node.AllowedPaths[i])
	}
	for i := range node.DeniedPaths {
		node.DeniedPaths[i] = ExpandPath(node.DeniedPaths[i])
	}
	if node.Listen == "" {
		node.Listen = "127.0.0.1:7420"
	}
	if node.MaxHops <= 0 {
		node.MaxHops = 4
	}
	if node.DefaultTimeoutSec <= 0 {
		node.DefaultTimeoutSec = 300
	}
	backend, err := ValidateWorkerBackend(node.WorkerBackend)
	if err != nil {
		return nil, fmt.Errorf("load node.yaml: %w", err)
	}
	node.WorkerBackend = backend
	if node.ACPIdleTTLSec <= 0 {
		node.ACPIdleTTLSec = 25
	}
	if node.ACPMaxWarmSessions <= 0 {
		node.ACPMaxWarmSessions = 8
	}
	rcCfg, err := node.RemoteControlWatchdog.Normalized()
	if err != nil {
		return nil, fmt.Errorf("load node.yaml: %w", err)
	}
	node.RemoteControlWatchdog = rcCfg
	peerSec, err := node.PeerSecurity.Normalized()
	if err != nil {
		return nil, fmt.Errorf("load node.yaml: %w", err)
	}
	node.PeerSecurity = peerSec
	memDataDir := filepath.Dir(node.StateDB)
	memCfg, err := node.Memory.Normalized(memDataDir)
	if err != nil {
		return nil, fmt.Errorf("load node.yaml: %w", err)
	}
	node.Memory = memCfg
	ohCfg, err := node.OpenHands.Normalized()
	if err != nil {
		return nil, fmt.Errorf("load node.yaml: %w", err)
	}
	node.OpenHands = ohCfg
	tgCfg, err := node.Telegram.Normalized()
	if err != nil {
		return nil, fmt.Errorf("load node.yaml: %w", err)
	}
	node.Telegram = tgCfg
	if len(node.CoordinatorConversations) > 0 {
		seen := make(map[string]bool, len(node.CoordinatorConversations))
		clean := make([]string, 0, len(node.CoordinatorConversations))
		for _, raw := range node.CoordinatorConversations {
			cid := strings.TrimSpace(raw)
			if cid == "" {
				continue
			}
			if strings.ContainsRune(cid, 0) || strings.Contains(cid, "..") || strings.ContainsAny(cid, "/\\,") {
				return nil, fmt.Errorf("load node.yaml: invalid coordinator_conversations entry %q", raw)
			}
			if !seen[cid] {
				seen[cid] = true
				clean = append(clean, cid)
			}
		}
		node.CoordinatorConversations = clean
	}

	caps := DefaultCapabilitiesConfig()
	capsPath := filepath.Join(configDir, "capabilities.yaml")
	if _, err := os.Stat(capsPath); err == nil {
		var loaded CapabilitiesConfig
		if err := readYAMLIfExists(capsPath, &loaded); err != nil {
			return nil, fmt.Errorf("load capabilities.yaml: %w", err)
		}
		caps = loaded
	}

	var peers PeersConfig
	if err := readYAMLIfExists(filepath.Join(configDir, "peers.yaml"), &peers); err != nil {
		return nil, fmt.Errorf("load peers.yaml: %w", err)
	}
	for i := range peers.Peers {
		p := &peers.Peers[i]
		p.NodeID = strings.TrimSpace(p.NodeID)
		p.TLSServerName = strings.TrimSpace(p.TLSServerName)
		for _, u := range p.EffectiveURLs() {
			if _, err := ValidatePeerURL(u); err != nil {
				return nil, fmt.Errorf("load peers.yaml (peer %s): %w", p.NodeID, err)
			}
		}
		if len(p.AllowedConversations) > 0 {
			seen := make(map[string]bool, len(p.AllowedConversations))
			clean := make([]string, 0, len(p.AllowedConversations))
			for _, raw := range p.AllowedConversations {
				cid := strings.TrimSpace(raw)
				if cid == "" {
					continue
				}
				if strings.ContainsRune(cid, 0) || strings.Contains(cid, "..") || strings.ContainsAny(cid, "/\\") {
					return nil, fmt.Errorf("load peers.yaml (peer %s): invalid allowed_conversations entry %q", p.NodeID, raw)
				}
				if !seen[cid] {
					seen[cid] = true
					clean = append(clean, cid)
				}
			}
			p.AllowedConversations = clean
		}
	}

	tok, err := EnsureLocalToken(secretsDir)
	if err != nil {
		return nil, err
	}

	return &Bundle{
		ConfigDir:    configDir,
		SecretsDir:   secretsDir,
		LocalToken:   tok,
		Node:         node,
		Capabilities: caps,
		Peers:        peers,
	}, nil
}

// ValidateWorkerBackend normalizes and validates node.worker_backend.
// Empty string defaults to "acp".
func ValidateWorkerBackend(raw string) (string, error) {
	b := strings.ToLower(strings.TrimSpace(raw))
	if b == "" {
		return "acp", nil
	}
	switch b {
	case "acp", "print":
		return b, nil
	default:
		return "", fmt.Errorf("invalid worker_backend %q: must be \"acp\" or \"print\"", raw)
	}
}

func readYAMLIfExists(path string, out any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	return yaml.Unmarshal(data, out)
}

func EnsureLocalToken(secretsDir string) (string, error) {
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		return "", fmt.Errorf("mkdir secrets dir: %w", err)
	}
	if err := os.Chmod(secretsDir, 0o700); err != nil {
		return "", fmt.Errorf("chmod secrets dir: %w", err)
	}
	tokenPath := filepath.Join(secretsDir, "local.token")
	if data, err := os.ReadFile(tokenPath); err == nil {
		tok := strings.TrimSpace(string(data))
		if len(tok) >= 32 {
			return tok, nil
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("read local.token: %w", err)
	}

	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	tok := hex.EncodeToString(buf)
	if err := os.WriteFile(tokenPath, []byte(tok+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("write local.token: %w", err)
	}
	return tok, nil
}

// InitCA initializes a private Ed25519 CA in secretsDir (if not already present)
// and issues an initial loopback node certificate for nodeID.
func InitCA(secretsDir, nodeID string) (map[string]string, error) {
	if strings.TrimSpace(nodeID) == "" {
		nodeID = DefaultNodeID()
	}
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir secrets dir: %w", err)
	}
	caCertPath := filepath.Join(secretsDir, "ca.crt")
	caKeyPath := filepath.Join(secretsDir, "ca.key")

	if _, err := os.Stat(caCertPath); os.IsNotExist(err) {
		caPub, caPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ca key: %w", err)
		}
		serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
		caSerial, err := rand.Int(rand.Reader, serialLimit)
		if err != nil {
			return nil, err
		}
		now := time.Now().UTC()
		caTmpl := &x509.Certificate{
			SerialNumber: caSerial,
			Subject: pkix.Name{
				CommonName:   "agy-orch-ca",
				Organization: []string{"agy-orch"},
			},
			NotBefore:             now.Add(-5 * time.Minute),
			NotAfter:              now.AddDate(10, 0, 0),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caPriv)
		if err != nil {
			return nil, fmt.Errorf("create ca cert: %w", err)
		}
		caKeyPKCS8, err := x509.MarshalPKCS8PrivateKey(caPriv)
		if err != nil {
			return nil, err
		}
		if err := writePEM(caCertPath, "CERTIFICATE", caDER, 0o600); err != nil {
			return nil, err
		}
		if err := writePEM(caKeyPath, "PRIVATE KEY", caKeyPKCS8, 0o600); err != nil {
			return nil, err
		}
	}

	nodeFiles, err := IssueNodeCert(secretsDir, secretsDir, nodeID, []string{"127.0.0.1"}, []string{nodeID, "localhost"})
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"ca_cert":   caCertPath,
		"ca_key":    caKeyPath,
		"node_cert": nodeFiles["node_cert"],
		"node_key":  nodeFiles["node_key"],
	}, nil
}

// CertInfo describes non-secret metadata for an X.509 certificate.
type CertInfo struct {
	Path              string   `json:"path"`
	SubjectCN         string   `json:"subject_cn"`
	IssuerCN          string   `json:"issuer_cn"`
	Serial            string   `json:"serial"`
	NotBefore         string   `json:"not_before"`
	NotAfter          string   `json:"not_after"`
	DaysRemaining     int      `json:"days_remaining"`
	DNSNames          []string `json:"dns_names,omitempty"`
	IPAddresses       []string `json:"ip_addresses,omitempty"`
	SHA256Fingerprint string   `json:"sha256_fingerprint"`
	VerifiedByCA      bool     `json:"verified_by_ca"`
	VerifyError       string   `json:"verify_error,omitempty"`
}

// InspectCert parses an X.509 PEM certificate and optionally verifies it against caCertPath.
func InspectCert(certPath, caCertPath string) (CertInfo, error) {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return CertInfo{}, fmt.Errorf("read cert %s: %w", certPath, err)
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return CertInfo{}, fmt.Errorf("invalid PEM in %s", certPath)
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return CertInfo{}, fmt.Errorf("parse cert %s: %w", certPath, err)
	}
	sum := sha256.Sum256(cert.Raw)
	ips := make([]string, 0, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		ips = append(ips, ip.String())
	}
	dns := append([]string(nil), cert.DNSNames...)
	daysRem := int(time.Until(cert.NotAfter).Hours() / 24)
	info := CertInfo{
		Path:              certPath,
		SubjectCN:         cert.Subject.CommonName,
		IssuerCN:          cert.Issuer.CommonName,
		Serial:            cert.SerialNumber.Text(16),
		NotBefore:         cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:          cert.NotAfter.UTC().Format(time.RFC3339),
		DaysRemaining:     daysRem,
		DNSNames:          dns,
		IPAddresses:       ips,
		SHA256Fingerprint: hex.EncodeToString(sum[:]),
	}
	if strings.TrimSpace(caCertPath) != "" {
		if caPEM, err := os.ReadFile(caCertPath); err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(caPEM) {
				if _, vErr := cert.Verify(x509.VerifyOptions{
					Roots:     pool,
					KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
				}); vErr == nil {
					info.VerifiedByCA = true
				} else {
					info.VerifyError = vErr.Error()
				}
			} else {
				info.VerifyError = "failed to parse CA PEM"
			}
		} else if !os.IsNotExist(err) {
			info.VerifyError = err.Error()
		}
	}
	return info, nil
}

// MergeNodeCertSANs reads existing IP and DNS SANs from existingCertPath and appends addIPs/addDNS
// without duplicates, so rotating or adding internet SANs preserves WireGuard/LAN SANs.
func MergeNodeCertSANs(existingCertPath string, addIPs, addDNS []string) ([]string, []string, error) {
	info, err := InspectCert(existingCertPath, "")
	if err != nil {
		return nil, nil, err
	}
	ipSeen := make(map[string]bool)
	var ips []string
	for _, raw := range append(info.IPAddresses, addIPs...) {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			s = ip.String()
		}
		if !ipSeen[s] {
			ipSeen[s] = true
			ips = append(ips, s)
		}
	}
	dnsSeen := make(map[string]bool)
	var dns []string
	for _, raw := range append(info.DNSNames, addDNS...) {
		s := strings.TrimSpace(raw)
		if s == "" || dnsSeen[s] {
			continue
		}
		dnsSeen[s] = true
		dns = append(dns, s)
	}
	return ips, dns, nil
}

// IssueNodeCert issues an Ed25519 mTLS certificate (ServerAuth + ClientAuth) signed by ca.crt/ca.key
// in secretsDir with explicit IP and DNS SANs, writing <nodeID>.crt and <nodeID>.key (0600) to outDir.
func IssueNodeCert(secretsDir, outDir, nodeID string, ips []string, dnsNames []string) (map[string]string, error) {
	return IssueNodeCertWithDays(secretsDir, outDir, nodeID, ips, dnsNames, 730)
}

// IssueNodeCertWithDays issues an Ed25519 mTLS certificate valid for validDays days (default 730).
func IssueNodeCertWithDays(secretsDir, outDir, nodeID string, ips []string, dnsNames []string, validDays int) (map[string]string, error) {
	if validDays <= 0 {
		validDays = 730
	}
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return nil, fmt.Errorf("nodeID is required")
	}
	if outDir == "" {
		outDir = secretsDir
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir out dir: %w", err)
	}
	if err := os.Chmod(outDir, 0o700); err != nil {
		return nil, fmt.Errorf("chmod out dir: %w", err)
	}

	caCertPEM, err := os.ReadFile(filepath.Join(secretsDir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("read ca.crt: %w", err)
	}
	caBlock, _ := pem.Decode(caCertPEM)
	if caBlock == nil {
		return nil, fmt.Errorf("invalid ca.crt PEM")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse ca.crt: %w", err)
	}

	caKeyPEM, err := os.ReadFile(filepath.Join(secretsDir, "ca.key"))
	if err != nil {
		return nil, fmt.Errorf("read ca.key: %w", err)
	}
	keyBlock, _ := pem.Decode(caKeyPEM)
	if keyBlock == nil {
		return nil, fmt.Errorf("invalid ca.key PEM")
	}
	caPrivAny, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse ca.key: %w", err)
	}

	parsedIPs := make([]net.IP, 0, len(ips))
	for _, raw := range ips {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, fmt.Errorf("invalid IP SAN %q", s)
		}
		parsedIPs = append(parsedIPs, ip)
	}

	dnsSet := map[string]bool{}
	cleanDNS := make([]string, 0, len(dnsNames)+1)
	for _, d := range dnsNames {
		s := strings.TrimSpace(d)
		if s != "" && !dnsSet[s] {
			dnsSet[s] = true
			cleanDNS = append(cleanDNS, s)
		}
	}
	if !dnsSet[nodeID] {
		cleanDNS = append(cleanDNS, nodeID)
	}

	nodePub, nodePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate node key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	nodeSerial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	nodeTmpl := &x509.Certificate{
		SerialNumber: nodeSerial,
		Subject: pkix.Name{
			CommonName:   nodeID,
			Organization: []string{"agy-orch"},
		},
		DNSNames:    cleanDNS,
		IPAddresses: parsedIPs,
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    now.AddDate(0, 0, validDays),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	nodeDER, err := x509.CreateCertificate(rand.Reader, nodeTmpl, caCert, nodePub, caPrivAny)
	if err != nil {
		return nil, fmt.Errorf("create node cert: %w", err)
	}
	nodeKeyPKCS8, err := x509.MarshalPKCS8PrivateKey(nodePriv)
	if err != nil {
		return nil, err
	}

	certPath := filepath.Join(outDir, nodeID+".crt")
	keyPath := filepath.Join(outDir, nodeID+".key")
	// Write key first, then cert atomically so live hot-reloaders reading on cert mtime see matching key+cert.
	if err := writePEM(keyPath, "PRIVATE KEY", nodeKeyPKCS8, 0o600); err != nil {
		return nil, err
	}
	if err := writePEM(certPath, "CERTIFICATE", nodeDER, 0o600); err != nil {
		return nil, err
	}
	return map[string]string{
		"ca_cert":   filepath.Join(secretsDir, "ca.crt"),
		"node_cert": certPath,
		"node_key":  keyPath,
	}, nil
}

// BackupFileIfExists copies path to path+".bak" with 0600 permissions if path exists.
func BackupFileIfExists(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	bak := path + ".bak"
	if err := writeFileAtomic(bak, data, 0o600); err != nil {
		return "", err
	}
	return bak, nil
}

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	block := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
	return writeFileAtomic(path, block, mode)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return os.Chmod(path, mode)
}
