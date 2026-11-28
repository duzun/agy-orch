package profiler

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTranscript(t *testing.T, brainDir, convID string, lines []string) string {
	t.Helper()
	p := filepath.Join(brainDir, convID, ".system_generated", "logs", "transcript.jsonl")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	content := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestValidateConversationID(t *testing.T) {
	valid := []string{
		"11111111-2222-3333-4444-555555555555",
		"conv-synthetic-01",
		"session_alpha.1",
	}
	for _, id := range valid {
		if err := ValidateConversationID(id); err != nil {
			t.Fatalf("expected valid ID %q, got error: %v", id, err)
		}
	}

	invalid := []string{
		"",
		" ",
		".",
		"..",
		"../etc/passwd",
		"a/b",
		`a\b`,
		"conv..1",
		"-leading-dash",
		".hidden",
		"has space",
		"bad\x00null",
		strings.Repeat("a", 129),
	}
	for _, id := range invalid {
		err := ValidateConversationID(id)
		if !errors.Is(err, ErrInvalidConversationID) {
			t.Fatalf("expected ErrInvalidConversationID for %q, got %v", id, err)
		}
	}
}

func TestProfileSessionMetricsHotspotsSpikesAndHints(t *testing.T) {
	brainDir := t.TempDir()
	convID := "11111111-2222-3333-4444-555555555555"

	bigToolOutput := strings.Repeat("x", 40000) // 40 KiB -> triggers oversized_tool_output hint
	lines := []string{
		mustJSON(t, map[string]any{
			"step_index": 0,
			"source":     "USER_EXPLICIT",
			"type":       "USER_INPUT",
			"created_at": "2026-01-01T10:00:00Z",
			"content":    strings.Repeat("prompt ", 400),
		}),
		mustJSON(t, map[string]any{
			"step_index":        1,
			"source":            "MODEL",
			"type":              "PLANNER_RESPONSE",
			"model":             "synthetic-pro-high",
			"created_at":        "2026-01-01T10:00:02Z",
			"input_tokens":      12000,
			"cache_read_tokens": 0,
			"output_tokens":     300,
			"tool_calls": []map[string]any{
				{"name": "read_file", "args": map[string]any{"Path": "/workspace/app/main.go"}},
				{"name": "run_command", "args": map[string]any{"toolSummary": "Run unit tests", "CommandLine": "go test ./..."}},
			},
		}),
		mustJSON(t, map[string]any{
			"step_index": 2,
			"source":     "MODEL",
			"type":       "GENERIC",
			"created_at": "2026-01-01T10:00:03Z",
			"content":    strings.Repeat("package main\n", 100),
		}),
		mustJSON(t, map[string]any{
			"step_index":       3,
			"source":           "MODEL",
			"type":             "GENERIC",
			"created_at":       "2026-01-01T10:00:04Z",
			"content":          bigToolOutput,
			"truncated_fields": []string{"content"},
		}),
		// Malformed line must be tolerated gracefully
		"{not valid json",
		// Turn 2: high context, cache miss spike (cache_read == 0 and input >= 10000 after turn 1)
		mustJSON(t, map[string]any{
			"step_index":        4,
			"source":            "MODEL",
			"type":              "PLANNER_RESPONSE",
			"model":             "synthetic-pro-high",
			"created_at":        "2026-01-01T10:05:00Z",
			"input_tokens":      110000,
			"cache_read_tokens": 0,
			"output_tokens":     500,
			"tool_calls": []map[string]any{
				{"name": "read_file", "args": map[string]any{"Path": "/workspace/app/main.go"}},
			},
		}),
		mustJSON(t, map[string]any{
			"step_index": 5,
			"source":     "MODEL",
			"type":       "GENERIC",
			"created_at": "2026-01-01T10:05:01Z",
			"content":    strings.Repeat("package main\n", 100),
		}),
		// Turn 3: cache hit
		mustJSON(t, map[string]any{
			"step_index":        6,
			"source":            "MODEL",
			"type":              "PLANNER_RESPONSE",
			"model":             "synthetic-flash",
			"created_at":        "2026-01-01T10:05:10Z",
			"input_tokens":      1000,
			"cache_read_tokens": 50000,
			"output_tokens":     200,
		}),
	}
	writeTranscript(t, brainDir, convID, lines)

	prof, err := ProfileSession(brainDir, convID, ProfileOptions{
		Metadata: map[string]SessionMeta{
			convID: {Title: "Synthetic Profiling Session", Workspace: "/workspace/app"},
		},
	})
	if err != nil {
		t.Fatalf("ProfileSession failed: %v", err)
	}

	if prof.Title != "Synthetic Profiling Session" || prof.Workspace != "/workspace/app" {
		t.Fatalf("unexpected metadata: title=%q ws=%q", prof.Title, prof.Workspace)
	}
	if prof.Totals.Steps != 7 || prof.Totals.MalformedLines != 1 {
		t.Fatalf("expected 7 valid steps and 1 malformed line, got steps=%d malformed=%d", prof.Totals.Steps, prof.Totals.MalformedLines)
	}
	if prof.Totals.PlannerTurns != 3 || prof.Totals.Checkpoints != 0 {
		t.Fatalf("unexpected turn counts: planner=%d checkpoints=%d", prof.Totals.PlannerTurns, prof.Totals.Checkpoints)
	}
	if prof.Totals.UncachedInputTokens != 123000 || prof.Totals.CacheReadTokens != 50000 || prof.Totals.TotalPromptTokens != 173000 {
		t.Fatalf("unexpected token totals: %+v", prof.Totals)
	}
	if prof.Totals.OutputTokens != 1000 || prof.Totals.PeakContextTokens != 110000 {
		t.Fatalf("unexpected output/peak totals: %+v", prof.Totals)
	}
	if prof.Totals.CacheHitPct != 28.9 {
		t.Fatalf("expected cache_hit_pct=28.9, got %.1f", prof.Totals.CacheHitPct)
	}
	if len(prof.Models) != 2 {
		t.Fatalf("expected 2 models, got %d", len(prof.Models))
	}
	if prof.Models[0].Model != "synthetic-pro-high" || prof.Models[0].Turns != 2 {
		t.Fatalf("unexpected top model: %+v", prof.Models[0])
	}

	// Timeline deltas: turn 1=0, turn 2=110000-12000=+98000, turn 3=51000-110000=-59000
	if len(prof.Timeline) != 3 {
		t.Fatalf("expected 3 timeline entries, got %d", len(prof.Timeline))
	}
	if prof.Timeline[0].ContextDelta != 0 || prof.Timeline[1].ContextDelta != 98000 || prof.Timeline[2].ContextDelta != -59000 {
		t.Fatalf("unexpected timeline deltas: %d, %d, %d",
			prof.Timeline[0].ContextDelta, prof.Timeline[1].ContextDelta, prof.Timeline[2].ContextDelta)
	}

	// Tool hotspot correlation
	if len(prof.TopToolOutputs) != 3 {
		t.Fatalf("expected 3 tool hotspots, got %d", len(prof.TopToolOutputs))
	}
	topOut := prof.TopToolOutputs[0]
	if topOut.ToolName != "run_command" || topOut.Target != "Run unit tests" || topOut.Bytes != 40000 || topOut.EstTokens != 10000 || !topOut.Truncated {
		t.Fatalf("unexpected top tool output: %+v", topOut)
	}

	// Top messages
	if len(prof.TopMessages) != 1 || prof.TopMessages[0].Kind != "user_input" {
		t.Fatalf("unexpected top messages: %+v", prof.TopMessages)
	}

	// Repeated reads
	if len(prof.RepeatedReads) != 1 || prof.RepeatedReads[0].Path != "/workspace/app/main.go" || prof.RepeatedReads[0].Count != 2 {
		t.Fatalf("unexpected repeated reads: %+v", prof.RepeatedReads)
	}
	if prof.RepeatedReads[0].TotalBytes != 2600 {
		t.Fatalf("expected 2600 repeated read bytes, got %d", prof.RepeatedReads[0].TotalBytes)
	}

	// Cache miss spike
	if len(prof.CacheMissSpikes) != 1 || prof.CacheMissSpikes[0].Turn != 2 || prof.CacheMissSpikes[0].InputTokens != 110000 {
		t.Fatalf("unexpected cache miss spikes: %+v", prof.CacheMissSpikes)
	}

	// Hints should include high_context_no_compact, low_cache_hit, cache_miss_spikes, repeated_file_reads, oversized_tool_output
	hintCodes := map[string]bool{}
	for _, h := range prof.Hints {
		hintCodes[h.Code] = true
	}
	for _, want := range []string{"high_context_no_compact", "low_cache_hit", "cache_miss_spikes", "repeated_file_reads", "oversized_tool_output"} {
		if !hintCodes[want] {
			t.Fatalf("expected hint %q in %+v", want, prof.Hints)
		}
	}
}

func TestProfileSubagentRollupCycleSafeAndDepthCap(t *testing.T) {
	brainDir := t.TempDir()
	rootID := "aaaaaaaa-0000-0000-0000-000000000001"
	childID := "bbbbbbbb-0000-0000-0000-000000000002"
	grandID := "cccccccc-0000-0000-0000-000000000003"
	missingID := "dddddddd-0000-0000-0000-000000000004"

	// Root invokes child + missingID
	writeTranscript(t, brainDir, rootID, []string{
		mustJSON(t, map[string]any{
			"step_index":        0,
			"source":            "MODEL",
			"type":              "PLANNER_RESPONSE",
			"model":             "synthetic-pro",
			"input_tokens":      5000,
			"cache_read_tokens": 15000,
			"output_tokens":     400,
			"tool_calls": []map[string]any{
				{"name": "invoke_subagent", "args": map[string]any{"Role": "Worker"}},
				{"name": "invoke_subagent", "args": map[string]any{"Role": "Missing"}},
			},
		}),
		mustJSON(t, map[string]any{
			"step_index": 1,
			"source":     "MODEL",
			"type":       "GENERIC",
			"content":    `{"conversationId":"` + childID + `","logAbsoluteUri":"/tmp/brain/` + childID + `/.system_generated/logs/transcript.jsonl"}`,
		}),
		mustJSON(t, map[string]any{
			"step_index": 2,
			"source":     "MODEL",
			"type":       "GENERIC",
			"content":    `{"conversationId":"` + missingID + `"}`,
		}),
	})

	// Child invokes grandID AND creates a cycle back to rootID!
	writeTranscript(t, brainDir, childID, []string{
		mustJSON(t, map[string]any{
			"step_index":        0,
			"source":            "MODEL",
			"type":              "PLANNER_RESPONSE",
			"model":             "synthetic-flash",
			"input_tokens":      2000,
			"cache_read_tokens": 8000,
			"output_tokens":     250,
			"tool_calls": []map[string]any{
				{"name": "invoke_subagent", "args": map[string]any{"Role": "Grandchild"}},
				{"name": "invoke_subagent", "args": map[string]any{"Role": "CycleBack"}},
			},
		}),
		mustJSON(t, map[string]any{
			"step_index": 1,
			"source":     "MODEL",
			"type":       "GENERIC",
			"content":    `{"conversationId":"` + grandID + `"}`,
		}),
		mustJSON(t, map[string]any{
			"step_index": 2,
			"source":     "MODEL",
			"type":       "GENERIC",
			"content":    `{"conversationId":"` + rootID + `"}`,
		}),
	})

	// Grandchild
	writeTranscript(t, brainDir, grandID, []string{
		mustJSON(t, map[string]any{
			"step_index":        0,
			"source":            "MODEL",
			"type":              "PLANNER_RESPONSE",
			"model":             "synthetic-flash",
			"input_tokens":      1000,
			"cache_read_tokens": 2000,
			"output_tokens":     100,
		}),
	})

	prof, err := ProfileSession(brainDir, rootID, ProfileOptions{
		IncludeSubagents: true,
		MaxSubagentDepth: 3,
	})
	if err != nil {
		t.Fatalf("ProfileSession with subagents failed: %v", err)
	}
	if len(prof.Subagents) != 3 {
		t.Fatalf("expected 3 subagent entries (child, grand, missing), got %d: %+v", len(prof.Subagents), prof.Subagents)
	}
	if prof.Rollup == nil {
		t.Fatalf("expected non-nil rollup")
	}
	// Root(5000+15000) + Child(2000+8000) + Grand(1000+2000) = 8000 uncached + 25000 cached = 33000 total
	if prof.Rollup.SessionCount != 3 || prof.Rollup.MissingSubagents != 1 {
		t.Fatalf("unexpected rollup counts: %+v", prof.Rollup)
	}
	if prof.Rollup.UncachedInputTokens != 8000 || prof.Rollup.CacheReadTokens != 25000 || prof.Rollup.TotalPromptTokens != 33000 || prof.Rollup.OutputTokens != 750 {
		t.Fatalf("unexpected rollup totals: %+v", prof.Rollup)
	}

	// Verify depth cap = 1 excludes grandchild
	profCap, err := ProfileSession(brainDir, rootID, ProfileOptions{
		IncludeSubagents: true,
		MaxSubagentDepth: 1,
	})
	if err != nil {
		t.Fatalf("ProfileSession depth=1 failed: %v", err)
	}
	if len(profCap.Subagents) != 2 {
		t.Fatalf("expected depth=1 to stop at 2 direct children, got %d", len(profCap.Subagents))
	}
}

func TestLargeJSONLLineAndCheckpoint(t *testing.T) {
	brainDir := t.TempDir()
	convID := "eeeeeeee-1111-2222-3333-444444444444"

	// 2 MiB single line (well beyond default 64 KiB bufio.Scanner limit)
	largePayload := strings.Repeat("A", 2*1024*1024)
	writeTranscript(t, brainDir, convID, []string{
		mustJSON(t, map[string]any{
			"step_index":        0,
			"source":            "MODEL",
			"type":              "PLANNER_RESPONSE",
			"model":             "synthetic-flash",
			"input_tokens":      20000,
			"cache_read_tokens": 80000,
			"output_tokens":     300,
			"tool_calls":        []map[string]any{{"name": "read_file", "args": map[string]any{"Path": "/workspace/big.log"}}},
		}),
		mustJSON(t, map[string]any{
			"step_index": 1,
			"source":     "MODEL",
			"type":       "GENERIC",
			"content":    largePayload,
		}),
		mustJSON(t, map[string]any{
			"step_index":        2,
			"source":            "SYSTEM",
			"type":              "CHECKPOINT",
			"input_tokens":      5000,
			"cache_read_tokens": 95000,
			"output_tokens":     800,
		}),
		mustJSON(t, map[string]any{
			"step_index":        3,
			"source":            "MODEL",
			"type":              "PLANNER_RESPONSE",
			"model":             "synthetic-flash",
			"input_tokens":      12000,
			"cache_read_tokens": 0,
			"output_tokens":     200,
		}),
	})

	prof, err := ProfileSession(brainDir, convID, ProfileOptions{})
	if err != nil {
		t.Fatalf("ProfileSession on large line failed: %v", err)
	}
	if prof.Totals.Checkpoints != 1 || prof.Totals.PlannerTurns != 2 {
		t.Fatalf("unexpected counts: %+v", prof.Totals)
	}
	if len(prof.TopToolOutputs) != 1 || prof.TopToolOutputs[0].Bytes != len(largePayload) {
		t.Fatalf("expected 2 MiB tool output hotspot, got %+v", prof.TopToolOutputs)
	}
	if len(prof.CacheMissSpikes) != 1 || !prof.CacheMissSpikes[0].AfterCheckpoint {
		t.Fatalf("expected cache miss spike flagged as after_checkpoint, got %+v", prof.CacheMissSpikes)
	}
	if len(prof.Timeline) != 3 || !prof.Timeline[1].IsCheckpoint {
		t.Fatalf("expected checkpoint in timeline: %+v", prof.Timeline)
	}
}

func TestLeaderboardSortingAndLimit(t *testing.T) {
	brainDir := t.TempDir()
	writeTranscript(t, brainDir, "conv-a", []string{
		mustJSON(t, map[string]any{
			"step_index": 0, "source": "MODEL", "type": "PLANNER_RESPONSE", "model": "m1",
			"input_tokens": 5000, "cache_read_tokens": 90000, "output_tokens": 200,
		}),
	})
	writeTranscript(t, brainDir, "conv-b", []string{
		mustJSON(t, map[string]any{
			"step_index": 0, "source": "MODEL", "type": "PLANNER_RESPONSE", "model": "m2",
			"input_tokens": 30000, "cache_read_tokens": 10000, "output_tokens": 500,
		}),
	})
	writeTranscript(t, brainDir, "conv-c", []string{
		mustJSON(t, map[string]any{
			"step_index": 0, "source": "MODEL", "type": "PLANNER_RESPONSE", "model": "m3",
			"input_tokens": 1000, "cache_read_tokens": 1000, "output_tokens": 9000,
		}),
	})

	meta := map[string]SessionMeta{
		"conv-a": {Title: "Alpha"},
		"conv-b": {Title: "Beta"},
		"conv-c": {Title: "Gamma"},
	}

	lbUncached, err := Leaderboard(brainDir, LeaderboardOptions{Sort: "uncached", Limit: 2, Metadata: meta})
	if err != nil {
		t.Fatal(err)
	}
	if lbUncached.TotalSessions != 3 || len(lbUncached.Sessions) != 2 || lbUncached.Sessions[0].ConversationID != "conv-b" || lbUncached.Sessions[0].Title != "Beta" {
		t.Fatalf("unexpected uncached leaderboard: %+v", lbUncached)
	}

	lbTotal, err := Leaderboard(brainDir, LeaderboardOptions{Sort: "total", Limit: 10, Metadata: meta})
	if err != nil {
		t.Fatal(err)
	}
	if lbTotal.Sessions[0].ConversationID != "conv-a" {
		t.Fatalf("expected conv-a first for total sort, got %+v", lbTotal.Sessions[0])
	}

	lbOut, err := Leaderboard(brainDir, LeaderboardOptions{Sort: "output", Limit: 10, Metadata: meta})
	if err != nil {
		t.Fatal(err)
	}
	if lbOut.Sessions[0].ConversationID != "conv-c" {
		t.Fatalf("expected conv-c first for output sort, got %+v", lbOut.Sessions[0])
	}

	if _, err := Leaderboard(brainDir, LeaderboardOptions{Sort: "bogus"}); !errors.Is(err, ErrInvalidSort) {
		t.Fatalf("expected ErrInvalidSort, got %v", err)
	}
}

func TestMissingTranscriptReturnsNotFound(t *testing.T) {
	brainDir := t.TempDir()
	_, err := ProfileSession(brainDir, "conv-does-not-exist", ProfileOptions{})
	if !errors.Is(err, ErrTranscriptNotFound) {
		t.Fatalf("expected ErrTranscriptNotFound, got %v", err)
	}
}
