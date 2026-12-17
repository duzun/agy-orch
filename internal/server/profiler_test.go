package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/duzun/agy-orch/internal/config"
	"github.com/duzun/agy-orch/internal/peer"
	"github.com/duzun/agy-orch/internal/policy"
	"github.com/duzun/agy-orch/internal/profiler"
	"github.com/duzun/agy-orch/internal/registry"
	"github.com/duzun/agy-orch/internal/state"
	"github.com/duzun/agy-orch/internal/worker"
)

func writeSyntheticTranscript(t *testing.T, brainDir, convID string, entries []map[string]any) {
	t.Helper()
	p := filepath.Join(brainDir, convID, ".system_generated", "logs", "transcript.jsonl")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	lines := make([]string, 0, len(entries))
	for _, e := range entries {
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(b))
	}
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSessionProfileEndpointsLocalOnly(t *testing.T) {
	tmp := t.TempDir()
	secrets := filepath.Join(tmp, "secrets")
	if _, err := config.InitCA(secrets, "node-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := config.IssueNodeCert(secrets, secrets, "node-a", []string{"127.0.0.1"}, []string{"node-a", "localhost"}); err != nil {
		t.Fatal(err)
	}
	if _, err := config.IssueNodeCert(secrets, secrets, "peer-b", []string{"127.0.0.1"}, []string{"peer-b", "localhost"}); err != nil {
		t.Fatal(err)
	}

	agyDir := filepath.Join(tmp, "agy-data")
	summariesDB := filepath.Join(agyDir, "conversation_summaries.db")
	brainDir := filepath.Join(agyDir, "brain")

	rootID := "11111111-1111-1111-1111-111111111111"
	childID := "22222222-2222-2222-2222-222222222222"
	smallID := "33333333-3333-3333-3333-333333333333"

	writeSyntheticTranscript(t, brainDir, rootID, []map[string]any{
		{
			"step_index": 0, "source": "MODEL", "type": "PLANNER_RESPONSE", "model": "synthetic-pro",
			"input_tokens": 15000, "cache_read_tokens": 25000, "output_tokens": 400,
			"tool_calls": []map[string]any{{"name": "invoke_subagent", "args": map[string]any{"Role": "Helper"}}},
		},
		{
			"step_index": 1, "source": "MODEL", "type": "GENERIC",
			"content": `{"conversationId":"` + childID + `"}`,
		},
	})
	writeSyntheticTranscript(t, brainDir, childID, []map[string]any{
		{
			"step_index": 0, "source": "MODEL", "type": "PLANNER_RESPONSE", "model": "synthetic-flash",
			"input_tokens": 3000, "cache_read_tokens": 7000, "output_tokens": 150,
		},
	})
	writeSyntheticTranscript(t, brainDir, smallID, []map[string]any{
		{
			"step_index": 0, "source": "MODEL", "type": "PLANNER_RESPONSE", "model": "synthetic-flash",
			"input_tokens": 1000, "cache_read_tokens": 90000, "output_tokens": 5000,
		},
	})

	nodeCfg := config.DefaultNodeConfig()
	nodeCfg.NodeID = "node-a"
	nodeCfg.StateDB = filepath.Join(tmp, "state.db")
	nodeCfg.RuntimeDir = filepath.Join(tmp, "runtime")
	nodeCfg.AgySummariesDB = summariesDB

	bundle := &config.Bundle{
		SecretsDir:   secrets,
		LocalToken:   "local-secret-token-1234567890abcdef",
		Node:         nodeCfg,
		Capabilities: config.DefaultCapabilitiesConfig(),
		Peers: config.PeersConfig{
			Peers: []config.PeerDef{{NodeID: "peer-b", Enabled: true}},
		},
	}

	st, err := state.Open(nodeCfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	pol := policy.New(nodeCfg.NodeID, nodeCfg.MaxHops, nodeCfg.AllowedPaths, nodeCfg.DeniedPaths, nodeCfg.ApprovalRequired)
	reg := registry.New(bundle.Capabilities.Capabilities, 30*time.Second)
	mgr := worker.New(nodeCfg, st, pol, reg)
	srv := New(bundle, st, pol, reg, mgr, nil)

	localTS := httptest.NewServer(srv.Handler())
	t.Cleanup(localTS.Close)

	// Peer mTLS server MUST NOT expose profiler endpoints
	srvTLS, err := peer.NewServerTLSConfig(secrets, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	peerTS := httptest.NewUnstartedServer(srv.PeerHandler())
	peerTS.TLS = srvTLS
	peerTS.StartTLS()
	t.Cleanup(peerTS.Close)

	peerClientTLS, err := peer.NewClientTLSConfig(secrets, "peer-b")
	if err != nil {
		t.Fatal(err)
	}
	peerHTTP := &http.Client{Transport: &http.Transport{TLSClientConfig: peerClientTLS}}

	for _, p := range []string{"/v1/sessions/profile", "/v1/sessions/" + rootID + "/profile"} {
		// Unauthenticated local -> 401
		r := doReq(t, localTS, "", http.MethodGet, p, nil)
		r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("GET %s without auth: expected 401, got %d", p, r.StatusCode)
		}

		// Peer mTLS -> 404 (not mounted on peerMux)
		pr, err := peerHTTP.Get(peerTS.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		pr.Body.Close()
		if pr.StatusCode != http.StatusNotFound {
			t.Fatalf("Peer GET %s: expected 404, got %d", p, pr.StatusCode)
		}
	}

	// Leaderboard sorted by uncached (default)
	resp := doReq(t, localTS, bundle.LocalToken, http.MethodGet, "/v1/sessions/profile?limit=2&sort=uncached", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 leaderboard, got %d", resp.StatusCode)
	}
	var lb struct {
		NodeID        string                    `json:"node_id"`
		Sort          string                    `json:"sort"`
		TotalSessions int                       `json:"total_sessions"`
		Sessions      []profiler.SessionSummary `json:"sessions"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&lb); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if lb.NodeID != "node-a" || lb.Sort != "uncached" || lb.TotalSessions != 3 || len(lb.Sessions) != 2 {
		t.Fatalf("unexpected leaderboard: %+v", lb)
	}
	if lb.Sessions[0].ConversationID != rootID {
		t.Fatalf("expected %s first by uncached, got %s", rootID, lb.Sessions[0].ConversationID)
	}

	// Leaderboard sorted by output -> smallID first
	resp = doReq(t, localTS, bundle.LocalToken, http.MethodGet, "/v1/sessions/profile?sort=output", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 output sort, got %d", resp.StatusCode)
	}
	_ = json.NewDecoder(resp.Body).Decode(&lb)
	resp.Body.Close()
	if len(lb.Sessions) == 0 || lb.Sessions[0].ConversationID != smallID {
		t.Fatalf("expected %s first by output, got %+v", smallID, lb.Sessions)
	}

	// Invalid sort -> 400
	resp = doReq(t, localTS, bundle.LocalToken, http.MethodGet, "/v1/sessions/profile?sort=invalid", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid sort, got %d", resp.StatusCode)
	}

	// Single session profile without subagents
	resp = doReq(t, localTS, bundle.LocalToken, http.MethodGet, "/v1/sessions/"+rootID+"/profile?subagents=false", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 session profile, got %d", resp.StatusCode)
	}
	var prof profiler.SessionProfile
	if err := json.NewDecoder(resp.Body).Decode(&prof); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if prof.Totals.UncachedInputTokens != 15000 || prof.Rollup != nil || len(prof.SubagentIDs) != 1 {
		t.Fatalf("unexpected profile without subagents: %+v", prof)
	}

	// Single session profile with subagents=true
	resp = doReq(t, localTS, bundle.LocalToken, http.MethodGet, "/v1/sessions/"+rootID+"/profile?subagents=true", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 session profile with subagents, got %d", resp.StatusCode)
	}
	var profSub profiler.SessionProfile
	if err := json.NewDecoder(resp.Body).Decode(&profSub); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if profSub.Rollup == nil || profSub.Rollup.SessionCount != 2 || profSub.Rollup.UncachedInputTokens != 18000 {
		t.Fatalf("unexpected subagent rollup: %+v", profSub.Rollup)
	}

	// Invalid conversation ID -> 400
	for _, badID := range []string{"bad..id", "-leading", "bad%20id"} {
		resp = doReq(t, localTS, bundle.LocalToken, http.MethodGet, "/v1/sessions/"+badID+"/profile", nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid id %q, got %d", badID, resp.StatusCode)
		}
	}

	// Missing transcript -> 404
	resp = doReq(t, localTS, bundle.LocalToken, http.MethodGet, "/v1/sessions/44444444-4444-4444-4444-444444444444/profile", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for missing transcript, got %d", resp.StatusCode)
	}
}
