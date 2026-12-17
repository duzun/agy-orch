package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/duzun/agy-orch/internal/config"
	"github.com/duzun/agy-orch/internal/memory"
	"github.com/duzun/agy-orch/internal/peer"
	"github.com/duzun/agy-orch/internal/policy"
	"github.com/duzun/agy-orch/internal/registry"
	"github.com/duzun/agy-orch/internal/state"
	"github.com/duzun/agy-orch/internal/worker"
)

func TestTwoNodeMemoryMTLSSyncAndLocalAPIs(t *testing.T) {
	tmp := t.TempDir()
	secrets := filepath.Join(tmp, "secrets")
	if _, err := config.InitCA(secrets, "node-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := config.IssueNodeCert(secrets, secrets, "node-a", []string{"127.0.0.1"}, []string{"node-a", "localhost"}); err != nil {
		t.Fatal(err)
	}
	if _, err := config.IssueNodeCert(secrets, secrets, "node-b", []string{"127.0.0.1"}, []string{"node-b", "localhost"}); err != nil {
		t.Fatal(err)
	}

	makeNode := func(nodeID, peerID string, peerURL string) (*Server, *httptest.Server, *httptest.Server, *memory.Manager, string, context.CancelFunc) {
		nodeDir := filepath.Join(tmp, nodeID)
		nodeCfg := config.DefaultNodeConfig()
		nodeCfg.NodeID = nodeID
		nodeCfg.StateDB = filepath.Join(nodeDir, "state.db")
		nodeCfg.RuntimeDir = filepath.Join(nodeDir, "run")
		nodeCfg.Memory = config.DefaultMemoryConfig(nodeDir)
		nodeCfg.Memory.ExportDebounce = "50ms"
		nodeCfg.Memory.SyncInterval = "1h"

		var peers []config.PeerDef
		if peerID != "" {
			peers = []config.PeerDef{{
				NodeID:        peerID,
				PrimaryURL:    peerURL,
				TLSServerName: peerID,
				Enabled:       true,
			}}
		}
		bundle := &config.Bundle{
			Node:         nodeCfg,
			Capabilities: config.DefaultCapabilitiesConfig(),
			Peers:        config.PeersConfig{Peers: peers},
			LocalToken:   "tok-" + nodeID,
			SecretsDir:   secrets,
		}
		st, err := state.Open(nodeCfg.StateDB)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })

		pol := policy.New(nodeID, 4, nil, nil, nil)
		reg := registry.New(bundle.Capabilities.Capabilities, time.Minute)
		mgr := worker.New(nodeCfg, st, pol, reg)
		pc := peer.NewClient(nodeID, secrets, peers)

		memStore, err := memory.Open(nodeCfg.Memory.DBPath, nodeID)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = memStore.Close() })

		var enabledPeers []string
		if peerID != "" {
			enabledPeers = []string{peerID}
		}
		memMgr := memory.NewManager(memStore, nodeCfg.Memory, pc, enabledPeers, nil)
		srv := New(bundle, st, pol, reg, mgr, pc)
		srv.SetMemory(memMgr)

		ctx, cancel := context.WithCancel(context.Background())
		go memMgr.Start(ctx)
		t.Cleanup(func() {
			cancel()
			memMgr.Wait()
		})

		localTS := httptest.NewServer(srv.Handler())
		t.Cleanup(localTS.Close)

		peerTLS, err := peer.NewServerTLSConfig(secrets, nodeID)
		if err != nil {
			t.Fatal(err)
		}
		peerTS := httptest.NewUnstartedServer(srv.PeerHandler())
		peerTS.TLS = peerTLS
		peerTS.StartTLS()
		t.Cleanup(peerTS.Close)

		return srv, localTS, peerTS, memMgr, bundle.LocalToken, cancel
	}

	// Start node-b first so node-a knows node-b's live mTLS URL.
	_, localB, peerB, memB, tokB, _ := makeNode("node-b", "node-a", "https://127.0.0.1:1")
	_, localA, _, memA, tokA, _ := makeNode("node-a", "node-b", peerB.URL)

	// 1. Unauthenticated local /api/memory/search must fail with 401.
	unauthResp, err := http.Get(localA.URL + "/api/memory/search?q=test")
	if err != nil {
		t.Fatal(err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Bearer token, got %d", unauthResp.StatusCode)
	}

	// 2. Write memory + entity + relation on node-a via local API.
	putA := doReq(t, localA, tokA, "POST", "/api/memory/put", map[string]any{
		"content":     "Primary wireguard peer uses mTLS on port 7421.",
		"kind":        "decision",
		"scope":       "global",
		"entity":      "WireGuardMesh",
		"entity_type": "network",
		"tags":        []string{"mesh", "mtls"},
	})
	if putA.StatusCode != http.StatusOK {
		t.Fatalf("node-a put failed: %d", putA.StatusCode)
	}
	var putABody struct {
		Memory memory.Memory `json:"memory"`
	}
	_ = json.NewDecoder(putA.Body).Decode(&putABody)
	putA.Body.Close()

	relA := doReq(t, localA, tokA, "POST", "/api/memory/relate", map[string]any{
		"from_entity":   "WireGuardMesh",
		"relation_type": "connects",
		"to_entity":     "NodeB",
	})
	if relA.StatusCode != http.StatusOK {
		t.Fatalf("node-a relate failed: %d", relA.StatusCode)
	}
	relA.Body.Close()

	// 3. Write a distinct scoped memory on node-b.
	putB := doReq(t, localB, tokB, "POST", "/api/memory/put", map[string]any{
		"content": "Backup snapshots use SQLite VACUUM INTO with 14-day retention.",
		"kind":    "fact",
		"scope":   "project:ops",
		"entity":  "NodeB",
		"tags":    []string{"backup"},
	})
	if putB.StatusCode != http.StatusOK {
		t.Fatalf("node-b put failed: %d", putB.StatusCode)
	}
	var putBBody struct {
		Memory memory.Memory `json:"memory"`
	}
	_ = json.NewDecoder(putB.Body).Decode(&putBBody)
	putB.Body.Close()

	// 4. Trigger a SINGLE bidirectional mTLS sync from node-a -> node-b via POST /api/memory/sync.
	syncResp := doReq(t, localA, tokA, "POST", "/api/memory/sync", map[string]any{"peer_id": "node-b"})
	if syncResp.StatusCode != http.StatusOK {
		t.Fatalf("node-a sync failed: %d", syncResp.StatusCode)
	}
	var syncBody struct {
		Results []memory.PeerSyncResult `json:"results"`
	}
	_ = json.NewDecoder(syncResp.Body).Decode(&syncBody)
	syncResp.Body.Close()
	if len(syncBody.Results) != 1 || syncBody.Results[0].Status != "ok" || syncBody.Results[0].Pushed == 0 || syncBody.Results[0].Pulled == 0 {
		t.Fatalf("expected bidirectional sync push+pull ok, got %+v", syncBody.Results)
	}

	// 5. Verify node-a can immediately search node-b's memory via GET /api/memory/search.
	searchA := doReq(t, localA, tokA, "GET", "/api/memory/search?q=VACUUM&scope=project:ops&entity=NodeB", nil)
	if searchA.StatusCode != http.StatusOK {
		t.Fatalf("node-a search status=%d", searchA.StatusCode)
	}
	var searchABody struct {
		Count   int             `json:"count"`
		Results []memory.Memory `json:"results"`
	}
	_ = json.NewDecoder(searchA.Body).Decode(&searchABody)
	searchA.Body.Close()
	if searchABody.Count != 1 || searchABody.Results[0].ID != putBBody.Memory.ID {
		t.Fatalf("expected node-b memory replicated to node-a, got %+v", searchABody)
	}

	// 6. Verify node-b can immediately summarize node-a's global memory via GET /api/memory/summary.
	sumB := doReq(t, localB, tokB, "GET", "/api/memory/summary?scope=global&max_items=5", nil)
	if sumB.StatusCode != http.StatusOK {
		t.Fatalf("node-b summary status=%d", sumB.StatusCode)
	}
	var sumBBody struct {
		Summary memory.SummaryResult `json:"summary"`
	}
	_ = json.NewDecoder(sumB.Body).Decode(&sumBBody)
	sumB.Body.Close()
	if len(sumBBody.Summary.Memories) != 1 || sumBBody.Summary.Memories[0].ID != putABody.Memory.ID || !strings.Contains(sumBBody.Summary.Markdown, "WireGuardMesh") {
		t.Fatalf("expected node-a global memory in node-b summary, got %+v", sumBBody.Summary)
	}

	// 7. Delete memory on node-b, sync from node-a -> tombstone propagates and disappears from node-a search.
	delB := doReq(t, localB, tokB, "POST", "/api/memory/delete", map[string]any{"id": putBBody.Memory.ID})
	if delB.StatusCode != http.StatusOK {
		t.Fatalf("node-b delete status=%d", delB.StatusCode)
	}
	delB.Body.Close()

	syncResp2 := doReq(t, localA, tokA, "POST", "/api/memory/sync", map[string]any{"peer_id": "node-b"})
	syncResp2.Body.Close()
	if syncResp2.StatusCode != http.StatusOK {
		t.Fatalf("node-a second sync status=%d", syncResp2.StatusCode)
	}

	searchAfterDel := doReq(t, localA, tokA, "GET", "/api/memory/search?q=VACUUM", nil)
	var afterDelBody struct {
		Count int `json:"count"`
	}
	_ = json.NewDecoder(searchAfterDel.Body).Decode(&afterDelBody)
	searchAfterDel.Body.Close()
	if afterDelBody.Count != 0 {
		t.Fatalf("expected tombstoned memory removed from node-a search, got count=%d", afterDelBody.Count)
	}

	// 8. Check GET /api/memory/status reflects sync_peers cursors and verify debounced Markdown export ran.
	statusA := doReq(t, localA, tokA, "GET", "/api/memory/status", nil)
	var statusBody struct {
		Enabled bool              `json:"enabled"`
		Stats   memory.Stats      `json:"stats"`
		Peers   []memory.SyncPeer `json:"peers"`
	}
	_ = json.NewDecoder(statusA.Body).Decode(&statusBody)
	statusA.Body.Close()
	if !statusBody.Enabled || len(statusBody.Peers) != 1 || statusBody.Peers[0].PeerNode != "node-b" || statusBody.Peers[0].LastPulledNs == 0 || statusBody.Peers[0].LastError != "" {
		t.Fatalf("unexpected memory status on node-a: %+v", statusBody)
	}

	// Wait briefly for debounced export (50ms) and verify INDEX.md exists on both nodes.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		bA, errA := os.ReadFile(filepath.Join(memA.Config().ExportDir, "INDEX.md"))
		bB, errB := os.ReadFile(filepath.Join(memB.Config().ExportDir, "INDEX.md"))
		if errA == nil && errB == nil && strings.Contains(string(bA), "WireGuardMesh") && strings.Contains(string(bB), "WireGuardMesh") {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("expected debounced Markdown INDEX.md export with synced content on both nodes")
}
