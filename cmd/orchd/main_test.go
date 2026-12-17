package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/duzun/agy-orch/internal/config"
	"github.com/duzun/agy-orch/internal/profiler"
)

func TestMCPAndCtlRefuseInsideIsolatedWorker(t *testing.T) {
	// Point ORCH_CONFIG_DIR to an unreadable/sentinel location to verify subcommands abort
	// BEFORE calling config.Load (which would otherwise read local.token).
	badCfg := filepath.Join(t.TempDir(), "missing-secrets")
	t.Setenv("ORCH_CONFIG_DIR", badCfg)
	t.Setenv(config.EnvWorkerIsolated, "1")

	if err := runMCP(nil); err == nil || !strings.Contains(err.Error(), config.EnvWorkerIsolated) {
		t.Fatalf("expected runMCP to refuse inside isolated worker before loading config, got %v", err)
	}
	if err := runCtl([]string{"approve", "--decision", "approved", "tsk_1"}); err == nil || !strings.Contains(err.Error(), config.EnvWorkerIsolated) {
		t.Fatalf("expected runCtl to refuse inside isolated worker before loading config, got %v", err)
	}
	if _, err := os.Stat(badCfg); !os.IsNotExist(err) {
		t.Fatalf("expected runMCP/runCtl to abort before touching secrets dir %s", badCfg)
	}
}

func TestCtlProfileCLI(t *testing.T) {
	const testToken = "cli-test-token-1234567890abcdef12"
	const convID = "11111111-2222-3333-4444-555555555555"

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/sessions/profile", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"node_id":        "node-test",
			"sort":           r.URL.Query().Get("sort"),
			"limit":          10,
			"total_sessions": 1,
			"sessions": []profiler.SessionSummary{
				{
					ConversationID:      convID,
					Title:               "Synthetic Session",
					Models:              []string{"synthetic-pro"},
					PlannerTurns:        4,
					UncachedInputTokens: 25000,
					CacheReadTokens:     75000,
					TotalPromptTokens:   100000,
					OutputTokens:        1500,
					CacheHitPct:         75.0,
					PeakContextTokens:   60000,
				},
			},
		})
	})
	mux.HandleFunc("GET /v1/sessions/{id}/profile", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		id := r.PathValue("id")
		if id == "missing-conv" {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "transcript not found"})
			return
		}
		prof := profiler.SessionProfile{
			ConversationID: id,
			Title:          "Synthetic Session",
			Workspace:      "/workspace/demo",
			Totals: profiler.Totals{
				Steps:               10,
				PlannerTurns:        4,
				UncachedInputTokens: 25000,
				CacheReadTokens:     75000,
				TotalPromptTokens:   100000,
				OutputTokens:        1500,
				CacheHitPct:         75.0,
				PeakContextTokens:   60000,
				TranscriptBytes:     8192,
			},
			Models: []profiler.ModelStats{
				{
					Model: "synthetic-pro", Turns: 4, UncachedInputTokens: 25000,
					CacheReadTokens: 75000, TotalPromptTokens: 100000, OutputTokens: 1500, CacheHitPct: 75.0,
				},
			},
			TopToolOutputs: []profiler.Hotspot{
				{StepIndex: 2, Kind: "tool_output", ToolName: "read_file", Target: "/workspace/demo/main.go", Bytes: 12000, EstTokens: 3000},
			},
			CacheMissSpikes: []profiler.CacheMissSpike{
				{Turn: 2, StepIndex: 4, Model: "synthetic-pro", InputTokens: 15000},
			},
			Hints: []profiler.Hint{
				{Severity: "warn", Code: "cache_miss_spikes", Message: "Detected 1 cache-miss spike."},
			},
		}
		if r.URL.Query().Get("subagents") == "true" {
			prof.Rollup = &profiler.RollupTotals{
				SessionCount:        2,
				UncachedInputTokens: 30000,
				CacheReadTokens:     80000,
				TotalPromptTokens:   110000,
				OutputTokens:        2000,
				CacheHitPct:         72.7,
				PeakContextTokens:   60000,
			}
			prof.Subagents = []profiler.SubagentSummary{
				{ConversationID: "22222222-3333-4444-5555-666666666666", Depth: 1, Totals: profiler.Totals{PlannerTurns: 2, UncachedInputTokens: 5000, OutputTokens: 500}},
			}
		}
		_ = json.NewEncoder(w).Encode(prof)
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	// 1. Leaderboard table output
	var buf bytes.Buffer
	if err := runCtlProfile(&buf, ts.URL, testToken, []string{"--limit", "10", "--sort", "total"}); err != nil {
		t.Fatalf("leaderboard failed: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"Session Token Leaderboard", "sort=total", "Synthetic Session", "synthetic-pro", "75.0%"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in leaderboard output:\n%s", want, out)
		}
	}

	// 2. Single session profile with flags AFTER positional conversation_id
	buf.Reset()
	if err := runCtlProfile(&buf, ts.URL, testToken, []string{convID, "--subagents"}); err != nil {
		t.Fatalf("session profile failed: %v", err)
	}
	out = buf.String()
	for _, want := range []string{"Session Profile: " + convID, "Per-Model Breakdown:", "Top Tool Output Hotspots:", "Cache-Miss Spikes", "Subagent Rollup (2 sessions", "Optimization Hints:"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in session profile output:\n%s", want, out)
		}
	}

	// 3. Single session JSON output with flags BEFORE positional conversation_id
	buf.Reset()
	if err := runCtlProfile(&buf, ts.URL, testToken, []string{"--subagents", "--json", convID}); err != nil {
		t.Fatalf("session profile --json failed: %v", err)
	}
	var parsed profiler.SessionProfile
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("expected valid JSON output, got err=%v\n%s", err, buf.String())
	}
	if parsed.Rollup == nil || parsed.Rollup.SessionCount != 2 {
		t.Fatalf("expected rollup in JSON output: %+v", parsed.Rollup)
	}

	// 4. 404 propagated cleanly
	buf.Reset()
	if err := runCtlProfile(&buf, ts.URL, testToken, []string{"missing-conv"}); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("expected 404 error for missing-conv, got %v", err)
	}
}
