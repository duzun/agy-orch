package state

import (
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestStoreWALAndIdempotency(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	mode, err := st.JournalMode()
	if err != nil {
		t.Fatalf("JournalMode: %v", err)
	}
	if strings.ToLower(mode) != "wal" {
		t.Fatalf("expected WAL mode, got %q", mode)
	}

	t1 := &Task{
		TaskID:         "tsk_1",
		IdempotencyKey: "idem-key-1",
		TraceID:        "trc_1",
		HopChain:       []string{"node-a"},
		MaxHops:        4,
		SenderNode:     "node-a",
		RecipientNode:  "node-a",
		Capability:     "git.status",
		Status:         "queued",
	}
	if err := st.CreateTask(t1); err != nil {
		t.Fatalf("CreateTask t1: %v", err)
	}

	// Duplicate idempotency key must fail with ErrConflict
	t2 := &Task{
		TaskID:         "tsk_2",
		IdempotencyKey: "idem-key-1",
		TraceID:        "trc_2",
		HopChain:       []string{"node-a"},
		MaxHops:        4,
		Capability:     "git.status",
		Status:         "queued",
	}
	if err := st.CreateTask(t2); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate idempotency_key, got %v", err)
	}

	got, err := st.GetTaskByIdempotencyKey("local", "idem-key-1")
	if err != nil || got.TaskID != "tsk_1" {
		t.Fatalf("GetTaskByIdempotencyKey: got=%+v err=%v", got, err)
	}

	// Same idempotency_key under a different owner_principal must NOT conflict
	peerATask := &Task{
		TaskID:         "tsk_peer_a_idem",
		IdempotencyKey: "idem-key-1",
		TraceID:        "trc_pa_1",
		HopChain:       []string{"peer-a"},
		MaxHops:        4,
		OriginNode:     "peer-a",
		OwnerPrincipal: "peer:peer-a",
		SenderNode:     "peer-a",
		RecipientNode:  "node-a",
		Capability:     "git.status",
		Status:         "queued",
	}
	if err := st.CreateTask(peerATask); err != nil {
		t.Fatalf("expected different owner_principal with same idempotency_key to succeed, got %v", err)
	}
	peerBTask := &Task{
		TaskID:         "tsk_peer_b_idem",
		IdempotencyKey: "idem-key-1",
		TraceID:        "trc_pb_1",
		HopChain:       []string{"peer-b"},
		MaxHops:        4,
		OriginNode:     "peer-b",
		OwnerPrincipal: "peer:peer-b",
		SenderNode:     "peer-b",
		RecipientNode:  "node-a",
		Capability:     "git.status",
		Status:         "queued",
	}
	if err := st.CreateTask(peerBTask); err != nil {
		t.Fatalf("expected peer:peer-b with same idempotency_key to succeed, got %v", err)
	}

	// Duplicate for same peer:peer-a must fail with ErrConflict and look up only peer:peer-a
	peerADup := &Task{
		TaskID:         "tsk_peer_a_dup",
		IdempotencyKey: "idem-key-1",
		TraceID:        "trc_pa_2",
		OwnerPrincipal: "peer:peer-a",
		SenderNode:     "peer-a",
		Capability:     "git.status",
		Status:         "queued",
	}
	if err := st.CreateTask(peerADup); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate peer:peer-a idempotency_key, got %v", err)
	}
	gotPA, err := st.GetTaskByIdempotencyKey("peer:peer-a", "idem-key-1")
	if err != nil || gotPA.TaskID != "tsk_peer_a_idem" {
		t.Fatalf("unexpected scoped lookup result: got=%+v err=%v", gotPA, err)
	}

	// Empty idempotency keys should be allowed multiple times (stored as NULL)
	for _, id := range []string{"tsk_3", "tsk_4"} {
		if err := st.CreateTask(&Task{
			TaskID:     id,
			TraceID:    "trc_" + id,
			Capability: "git.status",
			Status:     "queued",
		}); err != nil {
			t.Fatalf("CreateTask empty idem %s: %v", id, err)
		}
	}

	if err := st.AppendTaskEvent("tsk_1", "started", map[string]any{"ok": true}); err != nil {
		t.Fatalf("AppendTaskEvent: %v", err)
	}
	evts, err := st.ListTaskEvents("tsk_1", 10)
	if err != nil || len(evts) != 1 {
		t.Fatalf("ListTaskEvents: len=%d err=%v", len(evts), err)
	}

	if err := st.AppendAudit("local", "test.action", "tsk_1", map[string]any{"k": "v"}); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}
	audits, err := st.ListAudit(10)
	if err != nil || len(audits) != 1 {
		t.Fatalf("ListAudit: len=%d err=%v", len(audits), err)
	}
}

func TestRecoverOrphanedTasks(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	// Dead PID (very high unlikely PID)
	orphan := &Task{
		TaskID:        "tsk_orphan",
		TraceID:       "trc_orphan",
		SenderNode:    "node-a",
		RecipientNode: "node-a",
		Capability:    "project.analyze",
		Status:        "running",
		WorkerPID:     4194300,
	}
	if err := st.CreateTask(orphan); err != nil {
		t.Fatal(err)
	}
	// Remote delegated task should NOT be marked orphaned by local PID check
	remote := &Task{
		TaskID:        "tsk_remote",
		TraceID:       "trc_remote",
		SenderNode:    "node-a",
		RecipientNode: "node-b",
		Capability:    "project.analyze",
		Status:        "running",
		WorkerPID:     0,
	}
	if err := st.CreateTask(remote); err != nil {
		t.Fatal(err)
	}

	recovered, err := st.RecoverOrphanedTasks("node-a")
	if err != nil {
		t.Fatalf("RecoverOrphanedTasks: %v", err)
	}
	if len(recovered) != 1 || recovered[0] != "tsk_orphan" {
		t.Fatalf("expected [tsk_orphan], got %v", recovered)
	}

	gotOrphan, _ := st.GetTask("tsk_orphan")
	if gotOrphan.Status != "failed" || gotOrphan.ErrorText != "orch_restart_interrupted" {
		t.Fatalf("unexpected orphan state: status=%s err=%q", gotOrphan.Status, gotOrphan.ErrorText)
	}
	gotRemote, _ := st.GetTask("tsk_remote")
	if gotRemote.Status != "running" {
		t.Fatalf("remote task should remain running, got %s", gotRemote.Status)
	}
}

func TestStoreLegacySchemaMigrationAndOwnerEvents(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")

	// Create legacy v1 schema with global idempotency_key TEXT UNIQUE and without origin_node / owner_principal
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	legacySQL := `
	PRAGMA foreign_keys=ON;
	CREATE TABLE tasks (
		task_id TEXT PRIMARY KEY,
		idempotency_key TEXT UNIQUE,
		trace_id TEXT NOT NULL,
		hop_chain_json TEXT NOT NULL DEFAULT '[]',
		max_hops INTEGER NOT NULL DEFAULT 4,
		sender_node TEXT NOT NULL DEFAULT '',
		recipient_node TEXT NOT NULL DEFAULT '',
		capability TEXT NOT NULL,
		description TEXT NOT NULL DEFAULT '',
		context_json TEXT NOT NULL DEFAULT '{}',
		constraints_json TEXT NOT NULL DEFAULT '{}',
		priority INTEGER NOT NULL DEFAULT 0,
		status TEXT NOT NULL,
		result_json TEXT NOT NULL DEFAULT '{}',
		error_text TEXT NOT NULL DEFAULT '',
		reply_to_json TEXT NOT NULL DEFAULT '{}',
		worker_pid INTEGER NOT NULL DEFAULT 0,
		conversation_id TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);
	CREATE TABLE task_events (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		task_id TEXT NOT NULL,
		event_type TEXT NOT NULL,
		payload_json TEXT NOT NULL DEFAULT '{}',
		created_at TEXT NOT NULL,
		FOREIGN KEY(task_id) REFERENCES tasks(task_id) ON DELETE CASCADE
	);
	CREATE TABLE sessions (
		conversation_id TEXT PRIMARY KEY,
		node_id TEXT NOT NULL DEFAULT '',
		project_id TEXT NOT NULL DEFAULT '',
		workspace TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT '',
		task_id TEXT NOT NULL DEFAULT '',
		updated_at TEXT NOT NULL
	);
	INSERT INTO tasks (task_id, idempotency_key, trace_id, sender_node, recipient_node, capability, status, created_at, updated_at)
		VALUES ('tsk_legacy', 'shared-k', 'trc_legacy', 'node-a', 'node-b', 'git.status', 'completed', '2026-11-21T00:00:00Z', '2026-11-21T00:00:00Z');
	INSERT INTO task_events (task_id, event_type, payload_json, created_at)
		VALUES ('tsk_legacy', 'completed', '{"ok":true}', '2026-11-21T00:00:01Z');
	`
	if _, err := rawDB.Exec(legacySQL); err != nil {
		rawDB.Close()
		t.Fatal(err)
	}
	rawDB.Close()

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open migrated DB: %v", err)
	}
	defer st.Close()

	// Legacy row preserved with empty owner_principal (fail-closed)
	leg, err := st.GetTask("tsk_legacy")
	if err != nil {
		t.Fatalf("GetTask legacy: %v", err)
	}
	if leg.OriginNode != "node-a" || leg.OwnerPrincipal != "" {
		t.Fatalf("unexpected migrated legacy columns: origin=%q owner=%q", leg.OriginNode, leg.OwnerPrincipal)
	}

	// Global unique constraint was removed, so another owner can use 'shared-k'
	if err := st.CreateTask(&Task{
		TaskID:         "tsk_new_a",
		IdempotencyKey: "shared-k",
		TraceID:        "trc_a",
		OriginNode:     "peer-a",
		OwnerPrincipal: "peer:peer-a",
		SenderNode:     "peer-a",
		RecipientNode:  "node-b",
		Capability:     "git.status",
		Status:         "queued",
	}); err != nil {
		t.Fatalf("CreateTask after migration failed: %v", err)
	}
	_ = st.AppendTaskEvent("tsk_new_a", "started", map[string]any{"p": "a"})

	if err := st.CreateTask(&Task{
		TaskID:         "tsk_new_b",
		IdempotencyKey: "shared-k",
		TraceID:        "trc_b",
		OriginNode:     "peer-b",
		OwnerPrincipal: "peer:peer-b",
		SenderNode:     "peer-b",
		RecipientNode:  "node-b",
		Capability:     "git.status",
		Status:         "queued",
	}); err != nil {
		t.Fatalf("CreateTask peer-b after migration failed: %v", err)
	}
	_ = st.AppendTaskEvent("tsk_new_b", "started", map[string]any{"p": "b"})

	evA, err := st.ListEventsSinceForOwner("peer:peer-a", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(evA) != 1 || evA[0].TaskID != "tsk_new_a" {
		t.Fatalf("expected only tsk_new_a event for peer:peer-a, got %+v", evA)
	}
}

func TestStoreSubscribePublishAndClose(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "stream.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	ch, unsub := st.Subscribe()
	slowCh, slowUnsub := st.Subscribe()
	defer unsub()
	defer slowUnsub()

	// Fill slow consumer channel to verify Publish never blocks on slow subscribers
	for i := 0; i < 300; i++ {
		st.Publish(StreamNotification{Kind: "task_updated", TaskID: "tsk_flood"})
	}
	// Drain ch so subsequent real DB writes are easy to observe
	for len(ch) > 0 {
		<-ch
	}

	task := &Task{
		TaskID:         "tsk_stream_1",
		TraceID:        "trc_stream_1",
		SenderNode:     "node-a",
		RecipientNode:  "node-a",
		Capability:     "git.status",
		Status:         "queued",
		ConversationID: "conv_1",
	}
	if err := st.CreateTask(task); err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if err := st.AppendTaskEvent("tsk_stream_1", "started", map[string]any{"ok": true}); err != nil {
		t.Fatalf("AppendTaskEvent: %v", err)
	}

	var gotUpdated, gotEvent bool
	deadline := time.After(2 * time.Second)
	for !(gotUpdated && gotEvent) {
		select {
		case n, ok := <-ch:
			if !ok {
				t.Fatal("channel closed unexpectedly")
			}
			if n.Kind == "task_updated" && n.TaskID == "tsk_stream_1" && n.Status == "queued" {
				gotUpdated = true
			}
			if n.Kind == "task_event" && n.TaskID == "tsk_stream_1" && n.Event != nil && n.Event.ID > 0 && n.Event.EventType == "started" {
				gotEvent = true
			}
		case <-deadline:
			t.Fatalf("timed out waiting for notifications: gotUpdated=%v gotEvent=%v", gotUpdated, gotEvent)
		}
	}

	// Double unsubscribe must be safe/idempotent, and Close must close remaining subscriber channels + Done().
	unsub()
	unsub()
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-st.Done():
	case <-time.After(time.Second):
		t.Fatal("Done() not closed after Store.Close()")
	}
	// Drain buffered slowCh and confirm channel closes cleanly
	for {
		_, ok := <-slowCh
		if !ok {
			break
		}
	}
}

func TestStoreIdempotentRemoteAndWorkerUpdates(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "idem-updates.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	ch, unsub := st.Subscribe()
	defer unsub()

	task := &Task{
		TaskID:        "tsk_idem_upd",
		TraceID:       "trc_idem_upd",
		SenderNode:    "node-a",
		RecipientNode: "node-b",
		Capability:    "project.analyze",
		Status:        "running",
	}
	if err := st.CreateTask(task); err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	// Drain initial task_updated
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("expected initial task_updated notification")
	}

	// First changed UpdateTaskWorker publishes and bumps updated_at
	time.Sleep(2 * time.Millisecond)
	if err := st.UpdateTaskWorker("tsk_idem_upd", 4242, "conv_abc"); err != nil {
		t.Fatalf("UpdateTaskWorker: %v", err)
	}
	select {
	case n := <-ch:
		if n.Kind != "task_updated" || n.ConversationID != "conv_abc" {
			t.Fatalf("unexpected notification after worker update: %+v", n)
		}
	case <-time.After(time.Second):
		t.Fatal("expected notification after changed UpdateTaskWorker")
	}

	// First changed UpdateTaskRemoteState publishes and bumps updated_at
	resRaw := json.RawMessage(`{"status":"ok"}`)
	time.Sleep(2 * time.Millisecond)
	if err := st.UpdateTaskRemoteState("tsk_idem_upd", "completed", resRaw, ""); err != nil {
		t.Fatalf("UpdateTaskRemoteState: %v", err)
	}
	select {
	case n := <-ch:
		if n.Kind != "task_updated" || n.Status != "completed" {
			t.Fatalf("unexpected notification after remote state update: %+v", n)
		}
	case <-time.After(time.Second):
		t.Fatal("expected notification after changed UpdateTaskRemoteState")
	}

	got1, err := st.GetTask("tsk_idem_upd")
	if err != nil {
		t.Fatalf("GetTask: %v", err)
	}

	// Repeated identical updates must be no-ops: zero updated_at change, zero notifications
	time.Sleep(5 * time.Millisecond)
	if err := st.UpdateTaskWorker("tsk_idem_upd", 4242, "conv_abc"); err != nil {
		t.Fatalf("UpdateTaskWorker repeat: %v", err)
	}
	if err := st.UpdateTaskRemoteState("tsk_idem_upd", "completed", resRaw, ""); err != nil {
		t.Fatalf("UpdateTaskRemoteState repeat: %v", err)
	}

	got2, err := st.GetTask("tsk_idem_upd")
	if err != nil {
		t.Fatalf("GetTask after repeats: %v", err)
	}
	if got2.UpdatedAt != got1.UpdatedAt {
		t.Fatalf("expected updated_at unchanged on idempotent updates: before=%q after=%q", got1.UpdatedAt, got2.UpdatedAt)
	}
	select {
	case n := <-ch:
		t.Fatalf("unexpected notification on idempotent updates: %+v", n)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestNormalizeCoordinatorSessionsOwner(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "coord-norm.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	seed := []Session{
		{
			ConversationID: "conv-coord-1",
			NodeID:         "node-a",
			Workspace:      "/ws/a",
			Status:         "completed",
			OwnerPrincipal: "peer:peer-b",
		},
		{
			ConversationID: "conv-coord-2",
			NodeID:         "node-a",
			Workspace:      "/ws/a",
			Status:         "completed",
			OwnerPrincipal: "peer:peer-c",
		},
		{
			ConversationID: "conv-coord-already-local",
			NodeID:         "node-a",
			Workspace:      "/ws/a",
			Status:         "completed",
			OwnerPrincipal: "local",
		},
		{
			ConversationID: "conv-peer-private",
			NodeID:         "node-a",
			Workspace:      "/ws/a",
			Status:         "completed",
			OwnerPrincipal: "peer:peer-b",
		},
	}
	for _, s := range seed {
		if err := st.UpsertSession(s); err != nil {
			t.Fatalf("UpsertSession(%s): %v", s.ConversationID, err)
		}
	}

	// Empty / whitespace-only input is a safe no-op
	if n, err := st.NormalizeCoordinatorSessionsOwner([]string{"", "   "}); err != nil || n != 0 {
		t.Fatalf("expected 0 affected rows for empty input, got n=%d err=%v", n, err)
	}

	// Normalize coordinator IDs (with whitespace, duplicates, and non-existent ID):
	// should heal conv-coord-1 and conv-coord-2 (2 rows), skip already-local, and leave conv-peer-private untouched.
	affected, err := st.NormalizeCoordinatorSessionsOwner([]string{
		"  conv-coord-1 ",
		"conv-coord-1",
		"conv-coord-2",
		"conv-coord-already-local",
		"conv-coord-unpersisted",
		"",
	})
	if err != nil {
		t.Fatalf("NormalizeCoordinatorSessionsOwner: %v", err)
	}
	if affected != 2 {
		t.Fatalf("expected 2 affected rows, got %d", affected)
	}

	for _, cid := range []string{"conv-coord-1", "conv-coord-2", "conv-coord-already-local"} {
		got, err := st.GetSession(cid)
		if err != nil {
			t.Fatalf("GetSession(%s): %v", cid, err)
		}
		if got.OwnerPrincipal != "local" {
			t.Fatalf("expected %s OwnerPrincipal='local', got %q", cid, got.OwnerPrincipal)
		}
	}

	priv, err := st.GetSession("conv-peer-private")
	if err != nil {
		t.Fatalf("GetSession(conv-peer-private): %v", err)
	}
	if priv.OwnerPrincipal != "peer:peer-b" {
		t.Fatalf("expected non-coordinator peer session untouched as 'peer:peer-b', got %q", priv.OwnerPrincipal)
	}

	// Second run is idempotent and affects 0 rows
	affectedAgain, err := st.NormalizeCoordinatorSessionsOwner([]string{"conv-coord-1", "conv-coord-2"})
	if err != nil || affectedAgain != 0 {
		t.Fatalf("expected 0 affected rows on second run, got n=%d err=%v", affectedAgain, err)
	}
}
