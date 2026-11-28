package profiler

import "errors"

var (
	ErrInvalidConversationID = errors.New("invalid conversation_id")
	ErrTranscriptNotFound    = errors.New("transcript not found")
	ErrInvalidSort           = errors.New("invalid sort parameter: must be uncached, total, or output")
)

const (
	DefaultLeaderboardLimit = 20
	MaxLeaderboardLimit     = 200
	DefaultMaxSubagentDepth = 4
	DefaultMaxLineBytes     = 32 * 1024 * 1024 // 32 MiB
	MaxTopToolOutputs       = 15
	MaxTopMessages          = 10
)

// SessionMeta holds optional session metadata joined from orchd or agy_summaries_db.
type SessionMeta struct {
	Title     string `json:"title,omitempty"`
	Workspace string `json:"workspace,omitempty"`
	Status    string `json:"status,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// ProfileOptions configures per-session profiling.
type ProfileOptions struct {
	IncludeSubagents bool
	MaxSubagentDepth int
	SummariesDB      string
	Metadata         map[string]SessionMeta
	MaxLineBytes     int64
}

// LeaderboardOptions configures multi-session leaderboard profiling.
type LeaderboardOptions struct {
	Limit        int
	Sort         string // "uncached" | "total" | "output"
	SummariesDB  string
	Metadata     map[string]SessionMeta
	MaxLineBytes int64
}

// Totals aggregates token, step, and size metrics for a session.
type Totals struct {
	Steps               int     `json:"steps"`
	MalformedLines      int     `json:"malformed_lines,omitempty"`
	PlannerTurns        int     `json:"planner_turns"`
	Checkpoints         int     `json:"checkpoints"`
	UncachedInputTokens int64   `json:"uncached_input_tokens"`
	CacheReadTokens     int64   `json:"cache_read_tokens"`
	TotalPromptTokens   int64   `json:"total_prompt_tokens"`
	OutputTokens        int64   `json:"output_tokens"`
	CacheHitPct         float64 `json:"cache_hit_pct"`
	PeakContextTokens   int64   `json:"peak_context_tokens"`
	TranscriptBytes     int64   `json:"transcript_bytes"`
	FirstTS             string  `json:"first_ts,omitempty"`
	LastTS              string  `json:"last_ts,omitempty"`
}

// ModelStats summarizes token spend for a single model (or checkpoint steps).
type ModelStats struct {
	Model               string  `json:"model"`
	Turns               int     `json:"turns"`
	UncachedInputTokens int64   `json:"uncached_input_tokens"`
	CacheReadTokens     int64   `json:"cache_read_tokens"`
	TotalPromptTokens   int64   `json:"total_prompt_tokens"`
	OutputTokens        int64   `json:"output_tokens"`
	CacheHitPct         float64 `json:"cache_hit_pct"`
}

// TurnPoint captures context and token metrics for one planner response or checkpoint step.
type TurnPoint struct {
	Turn                int      `json:"turn"`
	StepIndex           int      `json:"step_index"`
	Timestamp           string   `json:"timestamp,omitempty"`
	Type                string   `json:"type"`
	Model               string   `json:"model,omitempty"`
	UncachedInputTokens int64    `json:"uncached_input_tokens"`
	CacheReadTokens     int64    `json:"cache_read_tokens"`
	TotalContextTokens  int64    `json:"total_context_tokens"`
	ContextDelta        int64    `json:"context_delta"`
	OutputTokens        int64    `json:"output_tokens"`
	ToolNames           []string `json:"tool_names,omitempty"`
	IsCheckpoint        bool     `json:"is_checkpoint"`
}

// Hotspot represents a large tool output or user/system message contributing to context bloat.
type Hotspot struct {
	StepIndex int    `json:"step_index"`
	Kind      string `json:"kind"` // "tool_output" | "user_input" | "system_message"
	ToolName  string `json:"tool_name,omitempty"`
	Target    string `json:"target,omitempty"`
	Bytes     int    `json:"bytes"`
	EstTokens int    `json:"est_tokens"`
	Truncated bool   `json:"truncated,omitempty"`
}

// RepeatedRead tracks file paths read multiple times in the same session.
type RepeatedRead struct {
	Path        string `json:"path"`
	Count       int    `json:"count"`
	TotalBytes  int    `json:"total_bytes"`
	EstTokens   int    `json:"est_tokens"`
	StepIndices []int  `json:"step_indices,omitempty"`
}

// CacheMissSpike records a post-turn-1 planner response with zero cache read tokens
// and at least 10,000 uncached input tokens.
type CacheMissSpike struct {
	Turn            int    `json:"turn"`
	StepIndex       int    `json:"step_index"`
	Timestamp       string `json:"timestamp,omitempty"`
	Model           string `json:"model,omitempty"`
	InputTokens     int64  `json:"input_tokens"`
	OutputTokens    int64  `json:"output_tokens"`
	AfterCheckpoint bool   `json:"after_checkpoint,omitempty"`
}

// SubagentSummary summarizes one descendant subagent session.
type SubagentSummary struct {
	ConversationID string   `json:"conversation_id"`
	ParentID       string   `json:"parent_id,omitempty"`
	Title          string   `json:"title,omitempty"`
	Depth          int      `json:"depth"`
	Missing        bool     `json:"missing,omitempty"`
	Models         []string `json:"models,omitempty"`
	Totals         Totals   `json:"totals"`
}

// RollupTotals aggregates root session + all discovered descendant subagents.
type RollupTotals struct {
	SessionCount        int     `json:"session_count"`
	MissingSubagents    int     `json:"missing_subagents,omitempty"`
	Steps               int     `json:"steps"`
	PlannerTurns        int     `json:"planner_turns"`
	Checkpoints         int     `json:"checkpoints"`
	UncachedInputTokens int64   `json:"uncached_input_tokens"`
	CacheReadTokens     int64   `json:"cache_read_tokens"`
	TotalPromptTokens   int64   `json:"total_prompt_tokens"`
	OutputTokens        int64   `json:"output_tokens"`
	CacheHitPct         float64 `json:"cache_hit_pct"`
	PeakContextTokens   int64   `json:"peak_context_tokens"`
	TranscriptBytes     int64   `json:"transcript_bytes"`
}

// Hint provides a concise actionable optimization suggestion.
type Hint struct {
	Severity string `json:"severity"` // "warn" | "info"
	Code     string `json:"code"`
	Message  string `json:"message"`
}

// SessionProfile is the full context & token profile for a single conversation.
type SessionProfile struct {
	ConversationID  string            `json:"conversation_id"`
	Title           string            `json:"title,omitempty"`
	Workspace       string            `json:"workspace,omitempty"`
	Totals          Totals            `json:"totals"`
	Models          []ModelStats      `json:"models"`
	Timeline        []TurnPoint       `json:"timeline"`
	TopToolOutputs  []Hotspot         `json:"top_tool_outputs"`
	TopMessages     []Hotspot         `json:"top_messages"`
	RepeatedReads   []RepeatedRead    `json:"repeated_reads"`
	CacheMissSpikes []CacheMissSpike  `json:"cache_miss_spikes"`
	SubagentIDs     []string          `json:"subagent_ids,omitempty"`
	Subagents       []SubagentSummary `json:"subagents,omitempty"`
	Rollup          *RollupTotals     `json:"rollup,omitempty"`
	Hints           []Hint            `json:"hints"`
}

// SessionSummary is a compact leaderboard row for a local session.
type SessionSummary struct {
	ConversationID      string   `json:"conversation_id"`
	Title               string   `json:"title,omitempty"`
	Workspace           string   `json:"workspace,omitempty"`
	Models              []string `json:"models,omitempty"`
	Steps               int      `json:"steps"`
	PlannerTurns        int      `json:"planner_turns"`
	Checkpoints         int      `json:"checkpoints"`
	UncachedInputTokens int64    `json:"uncached_input_tokens"`
	CacheReadTokens     int64    `json:"cache_read_tokens"`
	TotalPromptTokens   int64    `json:"total_prompt_tokens"`
	OutputTokens        int64    `json:"output_tokens"`
	CacheHitPct         float64  `json:"cache_hit_pct"`
	PeakContextTokens   int64    `json:"peak_context_tokens"`
	TranscriptBytes     int64    `json:"transcript_bytes"`
	FirstTS             string   `json:"first_ts,omitempty"`
	LastTS              string   `json:"last_ts,omitempty"`
	SubagentCount       int      `json:"subagent_count,omitempty"`
}

// LeaderboardResult holds the sorted summary leaderboard across local sessions.
type LeaderboardResult struct {
	Sort          string           `json:"sort"`
	Limit         int              `json:"limit"`
	TotalSessions int              `json:"total_sessions"`
	Sessions      []SessionSummary `json:"sessions"`
}
