package memory

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func openTestStore(t *testing.T, nodeID string) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), nodeID+".db")
	st, err := Open(path, nodeID)
	if err != nil {
		t.Fatalf("Open(%s): %v", nodeID, err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestStoreCRUDFTS5SearchAndFilters(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t, "node-a")

	stats0, err := st.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if !strings.EqualFold(stats0.JournalMode, "wal") {
		t.Fatalf("expected WAL journal_mode, got %q", stats0.JournalMode)
	}

	entA, err := st.UpsertEntity(ctx, Entity{Name: "GatewayProxy", Type: "service"})
	if err != nil {
		t.Fatalf("UpsertEntity: %v", err)
	}
	entB, err := st.UpsertEntity(ctx, Entity{Name: "EdgeRouter", Type: "host"})
	if err != nil {
		t.Fatalf("UpsertEntity: %v", err)
	}

	rel, err := st.PutRelation(ctx, Relation{
		FromEntity:   entA.ID,
		RelationType: "runs_on",
		ToEntity:     entB.ID,
	})
	if err != nil {
		t.Fatalf("PutRelation: %v", err)
	}

	m1, err := st.PutMemory(ctx, Memory{
		EntityID: entA.ID,
		Scope:    "global",
		Kind:     "decision",
		Content:  "Always enforce TLS 1.3 mTLS for peer-to-peer sync on port 7421.",
		Tags:     []string{"security", "mtls"},
	})
	if err != nil {
		t.Fatalf("PutMemory m1: %v", err)
	}
	m2, err := st.PutMemory(ctx, Memory{
		Scope:   "project:alpha",
		Kind:    "constraint",
		Content: "Never commit personal hostnames or credentials to tracked files.",
		Tags:    []string{"hygiene", "security"},
	})
	if err != nil {
		t.Fatalf("PutMemory m2: %v", err)
	}

	// Search by content + punctuation-safe tokenization (port/hyphen/colon).
	got, err := st.Search(ctx, SearchOpts{Query: "TLS-1.3 mTLS:7421"})
	if err != nil {
		t.Fatalf("Search punctuation query: %v", err)
	}
	if len(got) != 1 || got[0].ID != m1.ID || got[0].EntityName != "GatewayProxy" {
		t.Fatalf("unexpected search hits for TLS query: %+v", got)
	}

	// Search by linked entity name via FTS5.
	gotEnt, err := st.Search(ctx, SearchOpts{Query: "GatewayProxy"})
	if err != nil {
		t.Fatalf("Search by entity name: %v", err)
	}
	if len(gotEnt) != 1 || gotEnt[0].ID != m1.ID {
		t.Fatalf("expected FTS5 match on entity_name, got %+v", gotEnt)
	}

	// Rename entity and verify FTS5 updates linked memories automatically.
	entA.Name = "MeshIngress"
	if _, err := st.UpsertEntity(ctx, entA); err != nil {
		t.Fatalf("UpsertEntity rename: %v", err)
	}
	gotOld, err := st.Search(ctx, SearchOpts{Query: "GatewayProxy"})
	if err != nil || len(gotOld) != 0 {
		t.Fatalf("expected old entity name removed from FTS5, got len=%d err=%v", len(gotOld), err)
	}
	gotNew, err := st.Search(ctx, SearchOpts{Query: "MeshIngress"})
	if err != nil || len(gotNew) != 1 || gotNew[0].ID != m1.ID {
		t.Fatalf("expected renamed entity name in FTS5, got %+v err=%v", gotNew, err)
	}

	// Filter by scope, kind, and tag.
	gotFiltered, err := st.Search(ctx, SearchOpts{Scope: "project:alpha", Kind: "constraint", Tag: "hygiene"})
	if err != nil || len(gotFiltered) != 1 || gotFiltered[0].ID != m2.ID {
		t.Fatalf("unexpected filtered results: %+v err=%v", gotFiltered, err)
	}

	// Summary for SessionStart hook.
	sum, err := st.Summary(ctx, "global")
	if err != nil {
		t.Fatalf("Summary: %v", err)
	}
	if len(sum.Memories) != 1 || len(sum.Relations) != 1 || !strings.Contains(sum.Markdown, "MeshIngress") {
		t.Fatalf("unexpected Summary: %+v", sum)
	}

	// DeleteMemory tombstones row and removes it from FTS5.
	if err := st.DeleteMemory(ctx, m2.ID); err != nil {
		t.Fatalf("DeleteMemory: %v", err)
	}
	gotAfterDel, err := st.Search(ctx, SearchOpts{Query: "credentials"})
	if err != nil || len(gotAfterDel) != 0 {
		t.Fatalf("expected tombstoned memory excluded from Search, got %+v err=%v", gotAfterDel, err)
	}
	tomb, err := st.GetMemory(ctx, m2.ID)
	if err != nil || tomb.DeletedAtNs == 0 {
		t.Fatalf("expected tombstoned memory retained in table, got %+v err=%v", tomb, err)
	}

	// DeleteRelation tombstones cleanly.
	if err := st.DeleteRelation(ctx, rel.ID); err != nil {
		t.Fatalf("DeleteRelation: %v", err)
	}
	tombRel, err := st.GetRelation(ctx, rel.ID)
	if err != nil || tombRel.DeletedAtNs == 0 {
		t.Fatalf("expected tombstoned relation, got %+v err=%v", tombRel, err)
	}

	// SyncPeer CRUD + Stats.
	if err := st.UpsertSyncPeer(ctx, SyncPeer{PeerNode: "node-b", LastPulledNs: 100, LastPushedNs: 200, LastSyncAt: 300}); err != nil {
		t.Fatalf("UpsertSyncPeer: %v", err)
	}
	sp, err := st.GetSyncPeer(ctx, "node-b")
	if err != nil || sp.LastPulledNs != 100 || sp.LastPushedNs != 200 {
		t.Fatalf("unexpected SyncPeer: %+v err=%v", sp, err)
	}
	stats, err := st.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.MemoriesActive != 1 || stats.MemoriesDeleted != 1 || stats.RelationsDeleted != 1 || len(stats.SyncPeers) != 1 {
		t.Fatalf("unexpected Stats: %+v", stats)
	}
	if _, err := st.GetMemory(ctx, "missing-id"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestLWWConflictResolutionAndTombstonePropagation(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t, "node-a")

	const id = "11111111-1111-4111-8111-111111111111"

	// 1. Seed initial row at ts=1000 from node-a.
	res, err := st.ApplyDelta(ctx, Delta{
		Memories: []Memory{{
			ID:          id,
			Scope:       "global",
			Kind:        "fact",
			Content:     "initial alpha value",
			Tags:        []string{"v1"},
			UpdatedAtNs: 1000,
			OriginNode:  "node-a",
		}},
	})
	if err != nil || res.MemoriesApplied != 1 {
		t.Fatalf("initial ApplyDelta: res=%+v err=%v", res, err)
	}

	// 2. Older update (ts=900) MUST lose.
	res, err = st.ApplyDelta(ctx, Delta{
		Memories: []Memory{{
			ID:          id,
			Scope:       "global",
			Kind:        "fact",
			Content:     "stale older value",
			UpdatedAtNs: 900,
			OriginNode:  "node-z",
		}},
	})
	if err != nil || res.MemoriesApplied != 0 || res.MemoriesSkipped != 1 {
		t.Fatalf("stale update should be skipped: res=%+v err=%v", res, err)
	}

	// 3. Equal timestamp (ts=1000) with higher origin_node ("node-b" > "node-a") MUST win.
	res, err = st.ApplyDelta(ctx, Delta{
		Memories: []Memory{{
			ID:          id,
			Scope:       "global",
			Kind:        "fact",
			Content:     "tiebreak beta winner",
			Tags:        []string{"v1b"},
			UpdatedAtNs: 1000,
			OriginNode:  "node-b",
		}},
	})
	if err != nil || res.MemoriesApplied != 1 {
		t.Fatalf("tie-breaker higher origin should win: res=%+v err=%v", res, err)
	}
	got, _ := st.GetMemory(ctx, id)
	if got.Content != "tiebreak beta winner" || got.OriginNode != "node-b" {
		t.Fatalf("unexpected row after tie-break: %+v", got)
	}

	// 4. Equal timestamp (ts=1000) with lower origin_node ("node-a" < "node-b") MUST lose.
	res, err = st.ApplyDelta(ctx, Delta{
		Memories: []Memory{{
			ID:          id,
			Scope:       "global",
			Kind:        "fact",
			Content:     "tiebreak loser",
			UpdatedAtNs: 1000,
			OriginNode:  "node-a",
		}},
	})
	if err != nil || res.MemoriesApplied != 0 || res.MemoriesSkipped != 1 {
		t.Fatalf("tie-breaker lower origin should lose: res=%+v err=%v", res, err)
	}

	// 5. Newer tombstone (ts=2000) beats older active row and removes from FTS5.
	res, err = st.ApplyDelta(ctx, Delta{
		Memories: []Memory{{
			ID:          id,
			Scope:       "global",
			Kind:        "fact",
			Content:     "tiebreak beta winner",
			UpdatedAtNs: 2000,
			OriginNode:  "node-a",
			DeletedAtNs: 2000,
		}},
	})
	if err != nil || res.MemoriesApplied != 1 {
		t.Fatalf("newer tombstone should apply: res=%+v err=%v", res, err)
	}
	hits, _ := st.Search(ctx, SearchOpts{Query: "tiebreak"})
	if len(hits) != 0 {
		t.Fatalf("expected tombstoned memory removed from FTS5, got %+v", hits)
	}

	// 6. Older active row (ts=1500) cannot resurrect newer tombstone (ts=2000).
	res, err = st.ApplyDelta(ctx, Delta{
		Memories: []Memory{{
			ID:          id,
			Scope:       "global",
			Kind:        "fact",
			Content:     "stale resurrection attempt",
			UpdatedAtNs: 1500,
			OriginNode:  "node-c",
			DeletedAtNs: 0,
		}},
	})
	if err != nil || res.MemoriesApplied != 0 {
		t.Fatalf("older active row must not beat newer tombstone: res=%+v err=%v", res, err)
	}

	// 7. Newer active update (ts=3000) resurrects tombstoned row and re-indexes FTS5.
	res, err = st.ApplyDelta(ctx, Delta{
		Memories: []Memory{{
			ID:          id,
			Scope:       "global",
			Kind:        "fact",
			Content:     "resurrected phoenix memory",
			Tags:        []string{"reborn"},
			UpdatedAtNs: 3000,
			OriginNode:  "node-c",
			DeletedAtNs: 0,
		}},
	})
	if err != nil || res.MemoriesApplied != 1 {
		t.Fatalf("newer active update should resurrect tombstone: res=%+v err=%v", res, err)
	}
	hits, err = st.Search(ctx, SearchOpts{Query: "phoenix"})
	if err != nil || len(hits) != 1 || hits[0].DeletedAtNs != 0 {
		t.Fatalf("expected resurrected row searchable in FTS5, got %+v err=%v", hits, err)
	}

	// 8. Replaying the exact same delta is idempotent.
	resDup, err := st.ApplyDelta(ctx, Delta{
		Memories: []Memory{{
			ID:          id,
			Scope:       "global",
			Kind:        "fact",
			Content:     "resurrected phoenix memory",
			Tags:        []string{"reborn"},
			UpdatedAtNs: 3000,
			OriginNode:  "node-c",
			DeletedAtNs: 0,
		}},
	})
	if err != nil || resDup.MemoriesApplied != 0 || resDup.MemoriesSkipped != 1 {
		t.Fatalf("expected idempotent replay skip, got res=%+v err=%v", resDup, err)
	}
}

func TestThreeNodeTransitiveConvergence(t *testing.T) {
	ctx := context.Background()
	nodeA := openTestStore(t, "node-a")
	nodeB := openTestStore(t, "node-b")
	nodeC := openTestStore(t, "node-c")

	// Shared conflict ID written concurrently on A and C with identical timestamp.
	const sharedID = "22222222-2222-4222-8222-222222222222"
	const sharedEntID = "33333333-3333-4333-8333-333333333333"

	// Node A writes an entity, a memory to be deleted later, and the shared conflict at ts=5000.
	if _, err := nodeA.UpsertEntity(ctx, Entity{ID: sharedEntID, Name: "CoreService", Type: "service", UpdatedAtNs: 4000, OriginNode: "node-a"}); err != nil {
		t.Fatal(err)
	}
	mDel, err := nodeA.PutMemory(ctx, Memory{
		EntityID:    sharedEntID,
		Scope:       "global",
		Kind:        "fact",
		Content:     "temporary note slated for deletion",
		UpdatedAtNs: 4100,
		OriginNode:  "node-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nodeA.PutMemory(ctx, Memory{
		ID:          sharedID,
		EntityID:    sharedEntID,
		Scope:       "project:mesh",
		Kind:        "decision",
		Content:     "node-a tie candidate",
		UpdatedAtNs: 5000,
		OriginNode:  "node-a",
	}); err != nil {
		t.Fatal(err)
	}

	// Node B writes its own entity, relation, and memory.
	entB, err := nodeB.UpsertEntity(ctx, Entity{Name: "RelayNode", Type: "host", UpdatedAtNs: 4200, OriginNode: "node-b"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nodeB.PutRelation(ctx, Relation{
		FromEntity:   sharedEntID,
		RelationType: "connects_to",
		ToEntity:     entB.ID,
		UpdatedAtNs:  4300,
		OriginNode:   "node-b",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := nodeB.PutMemory(ctx, Memory{
		Scope:       "node:b",
		Kind:        "fact",
		Content:     "relay runs 24/7 with standby watchdog",
		Tags:        []string{"ops"},
		UpdatedAtNs: 4400,
		OriginNode:  "node-b",
	}); err != nil {
		t.Fatal(err)
	}

	// Node C writes the shared conflict at the EXACT same ts=5000 ("node-c" > "node-a"),
	// plus deletes mDel at ts=6000 (out-of-order tombstone before seeing mDel!).
	if _, err := nodeC.PutMemory(ctx, Memory{
		ID:          sharedID,
		EntityID:    sharedEntID,
		Scope:       "project:mesh",
		Kind:        "decision",
		Content:     "node-c tie winner",
		Tags:        []string{"converged"},
		UpdatedAtNs: 5000,
		OriginNode:  "node-c",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := nodeC.ApplyDelta(ctx, Delta{
		Memories: []Memory{{
			ID:          mDel.ID,
			Scope:       "global",
			Kind:        "fact",
			Content:     "deleted on node-c",
			UpdatedAtNs: 6000,
			OriginNode:  "node-c",
			DeletedAtNs: 6000,
		}},
	}); err != nil {
		t.Fatal(err)
	}

	syncPair := func(src, dst *Store) {
		t.Helper()
		d, err := src.ExportDelta(ctx, 0)
		if err != nil {
			t.Fatalf("ExportDelta(%s): %v", src.NodeID(), err)
		}
		if _, err := dst.ApplyDelta(ctx, d); err != nil {
			t.Fatalf("ApplyDelta(%s->%s): %v", src.NodeID(), dst.NodeID(), err)
		}
	}

	// Transitive chain ONLY (A <-> B, then B <-> C, then B -> A; never direct A <-> C).
	syncPair(nodeA, nodeB)
	syncPair(nodeB, nodeC)
	syncPair(nodeC, nodeB)
	syncPair(nodeB, nodeA)

	// Export complete state from all three nodes and verify exact byte/struct convergence.
	dA, err := nodeA.ExportDelta(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	dB, err := nodeB.ExportDelta(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	dC, err := nodeC.ExportDelta(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Clear OriginNode envelope before deep-comparing replicated rows.
	dA.OriginNode, dB.OriginNode, dC.OriginNode = "", "", ""
	if !reflect.DeepEqual(dA, dB) || !reflect.DeepEqual(dB, dC) {
		t.Fatalf("3-node state diverged:\nA=%+v\nB=%+v\nC=%+v", dA, dB, dC)
	}

	// Verify winning conflict row and propagated tombstone on node A (which never spoke to C directly).
	winA, err := nodeA.GetMemory(ctx, sharedID)
	if err != nil || winA.Content != "node-c tie winner" || winA.OriginNode != "node-c" {
		t.Fatalf("expected node-c tie winner on node-a, got %+v err=%v", winA, err)
	}
	delA, err := nodeA.GetMemory(ctx, mDel.ID)
	if err != nil || delA.DeletedAtNs != 6000 {
		t.Fatalf("expected transitive tombstone on node-a, got %+v err=%v", delA, err)
	}
	searchA, _ := nodeA.Search(ctx, SearchOpts{Query: "CoreService"})
	if len(searchA) != 1 || searchA[0].ID != sharedID {
		t.Fatalf("expected only active winning memory searchable by entity on node-a, got %+v", searchA)
	}
}

func TestExportMarkdownAtomicAndStaleScopeCleanup(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t, "node-a")
	exportDir := filepath.Join(t.TempDir(), "export")

	ent, err := st.UpsertEntity(ctx, Entity{Name: "OrchDaemon", Type: "service"})
	if err != nil {
		t.Fatal(err)
	}
	ent2, err := st.UpsertEntity(ctx, Entity{Name: "SQLiteWAL", Type: "storage"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutRelation(ctx, Relation{FromEntity: ent.ID, RelationType: "uses", ToEntity: ent2.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutMemory(ctx, Memory{
		EntityID: ent.ID,
		Scope:    "global",
		Kind:     "constraint",
		Content:  "Never restart orchd while active workers are running.",
		Tags:     []string{"safety"},
	}); err != nil {
		t.Fatal(err)
	}
	mScoped, err := st.PutMemory(ctx, Memory{
		EntityID: ent.ID,
		Scope:    "project:demo-app",
		Kind:     "decision",
		Content:  "Use atomic rename for generated markdown exports.",
		Tags:     []string{"export"},
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := st.ExportMarkdown(ctx, exportDir); err != nil {
		t.Fatalf("ExportMarkdown: %v", err)
	}

	idxBytes, err := os.ReadFile(filepath.Join(exportDir, "INDEX.md"))
	if err != nil {
		t.Fatalf("read INDEX.md: %v", err)
	}
	idx := string(idxBytes)
	if !strings.HasPrefix(idx, readOnlyBanner) {
		t.Fatalf("INDEX.md missing read-only banner: %q", idx[:min(80, len(idx))])
	}
	if !strings.Contains(idx, "Never restart orchd") || !strings.Contains(idx, "scopes/project-demo-app.md") || !strings.Contains(idx, "OrchDaemon") {
		t.Fatalf("INDEX.md missing expected content:\n%s", idx)
	}

	scopePath := filepath.Join(exportDir, "scopes", "project-demo-app.md")
	scBytes, err := os.ReadFile(scopePath)
	if err != nil {
		t.Fatalf("read scope md: %v", err)
	}
	scText := string(scBytes)
	if !strings.HasPrefix(scText, readOnlyBanner) || !strings.Contains(scText, "Use atomic rename") || !strings.Contains(scText, "SQLiteWAL") {
		t.Fatalf("scope markdown missing expected content:\n%s", scText)
	}

	// Delete the only memory in project:demo-app and re-export -> stale scope file must be pruned.
	if err := st.DeleteMemory(ctx, mScoped.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.ExportMarkdown(ctx, exportDir); err != nil {
		t.Fatalf("ExportMarkdown after delete: %v", err)
	}
	if _, err := os.Stat(scopePath); !os.IsNotExist(err) {
		t.Fatalf("expected stale scope file removed, stat err=%v", err)
	}

	// Verify no leftover .tmp files in exportDir or scopes/.
	for _, d := range []string{exportDir, filepath.Join(exportDir, "scopes")} {
		entries, _ := os.ReadDir(d)
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".tmp") {
				t.Fatalf("leftover temp file in %s: %s", d, e.Name())
			}
		}
	}
}

func TestBackupSQLiteVacuumIntoAndRetention(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t, "node-a")
	backupDir := filepath.Join(t.TempDir(), "backups")

	if _, err := st.PutMemory(ctx, Memory{
		Scope:   "global",
		Kind:    "fact",
		Content: "snapshot persistence verification phrase",
		Tags:    []string{"backup"},
	}); err != nil {
		t.Fatal(err)
	}

	baseTime := time.Date(2026, 12, 13, 15, 0, 0, 0, time.UTC)
	var paths []string
	for i := 0; i < 4; i++ {
		ts := baseTime.Add(time.Duration(i) * time.Second)
		st.SetNowFunc(func() time.Time { return ts })
		p, err := st.BackupSQLite(ctx, backupDir, 2)
		if err != nil {
			t.Fatalf("BackupSQLite #%d: %v", i, err)
		}
		paths = append(paths, p)
	}

	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	var dbFiles []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".db") {
			dbFiles = append(dbFiles, e.Name())
		}
	}
	if len(dbFiles) != 2 {
		t.Fatalf("expected retention keep=2 db files, got %v", dbFiles)
	}
	if _, err := os.Stat(paths[0]); !os.IsNotExist(err) {
		t.Fatalf("expected oldest backup pruned: %s", paths[0])
	}
	if _, err := os.Stat(paths[3]); err != nil {
		t.Fatalf("expected newest backup retained: %v", err)
	}

	// Open the snapshot with memory.Open and verify data + FTS5 integrity.
	snap, err := Open(paths[3], "verify")
	if err != nil {
		t.Fatalf("Open backup snapshot: %v", err)
	}
	defer snap.Close()
	hits, err := snap.Search(ctx, SearchOpts{Query: "persistence"})
	if err != nil || len(hits) != 1 {
		t.Fatalf("expected FTS5 search to work on backup snapshot, got %+v err=%v", hits, err)
	}
}

func TestSyncGitBackupDisabledAndBareRepoPush(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t, "node-a")
	root := t.TempDir()
	exportDir := filepath.Join(root, "export")
	bareDir := filepath.Join(root, "remote.git")

	if _, err := st.PutMemory(ctx, Memory{
		Scope:   "global",
		Kind:    "fact",
		Content: "first git backed memory",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.ExportMarkdown(ctx, exportDir); err != nil {
		t.Fatal(err)
	}

	// 1. Disabled config must be a complete no-op.
	if err := SyncGitBackup(ctx, exportDir, GitBackupConfig{Enabled: false}); err != nil {
		t.Fatalf("disabled SyncGitBackup: %v", err)
	}
	if _, err := os.Stat(filepath.Join(exportDir, ".git")); !os.IsNotExist(err) {
		t.Fatalf("expected no .git directory when disabled")
	}

	// 2. Create local bare repo as remote.
	if err := os.MkdirAll(bareDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := runGit(ctx, bareDir, "init", "--bare", "-b", "main"); err != nil {
		if _, err2 := runGit(ctx, bareDir, "init", "--bare"); err2 != nil {
			t.Fatalf("git init --bare: %v", err2)
		}
	}

	cfg := GitBackupConfig{
		Enabled:  true,
		Remote:   bareDir,
		Branch:   "main",
		AutoPush: true,
	}

	// First sync commits and pushes commit #1.
	if err := SyncGitBackup(ctx, exportDir, cfg); err != nil {
		t.Fatalf("SyncGitBackup #1: %v", err)
	}
	count1, err := runGit(ctx, bareDir, "rev-list", "--count", "refs/heads/main")
	if err != nil || strings.TrimSpace(count1) != "1" {
		t.Fatalf("expected 1 commit on bare remote, got %q err=%v", count1, err)
	}

	// Second sync with unchanged Markdown must NOT create an empty commit.
	if err := st.ExportMarkdown(ctx, exportDir); err != nil {
		t.Fatal(err)
	}
	if err := SyncGitBackup(ctx, exportDir, cfg); err != nil {
		t.Fatalf("SyncGitBackup #2 (no-op): %v", err)
	}
	count2, err := runGit(ctx, bareDir, "rev-list", "--count", "refs/heads/main")
	if err != nil || strings.TrimSpace(count2) != "1" {
		t.Fatalf("expected still 1 commit on unchanged re-export, got %q err=%v", count2, err)
	}

	// Add a new memory, re-export, sync -> commit #2 pushed to bare remote.
	if _, err := st.PutMemory(ctx, Memory{
		Scope:   "project:alpha",
		Kind:    "decision",
		Content: "second git backed memory",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.ExportMarkdown(ctx, exportDir); err != nil {
		t.Fatal(err)
	}
	if err := SyncGitBackup(ctx, exportDir, cfg); err != nil {
		t.Fatalf("SyncGitBackup #3: %v", err)
	}
	count3, err := runGit(ctx, bareDir, "rev-list", "--count", "refs/heads/main")
	if err != nil || strings.TrimSpace(count3) != "2" {
		t.Fatalf("expected 2 commits on bare remote, got %q err=%v", count3, err)
	}
}
