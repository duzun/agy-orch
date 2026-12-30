package state

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict")
)

type StreamNotification struct {
	Kind           string     `json:"kind"` // "task_event" | "task_updated"
	TaskID         string     `json:"task_id"`
	Status         string     `json:"status,omitempty"`
	ConversationID string     `json:"conversation_id,omitempty"`
	NodeID         string     `json:"node_id,omitempty"`
	Event          *TaskEvent `json:"event,omitempty"`
}

type Store struct {
	db        *sql.DB
	subMu     sync.RWMutex
	nextSubID uint64
	subs      map[uint64]chan StreamNotification
	subClosed bool
	doneCh    chan struct{}
}

type Task struct {
	TaskID         string          `json:"task_id"`
	IdempotencyKey string          `json:"idempotency_key,omitempty"`
	TraceID        string          `json:"trace_id"`
	HopChain       []string        `json:"hop_chain"`
	MaxHops        int             `json:"max_hops"`
	OriginNode     string          `json:"origin_node,omitempty"`
	OwnerPrincipal string          `json:"owner_principal,omitempty"`
	SenderNode     string          `json:"sender_node"`
	RecipientNode  string          `json:"recipient_node"`
	Capability     string          `json:"capability"`
	Description    string          `json:"description"`
	Context        json.RawMessage `json:"context,omitempty"`
	Constraints    json.RawMessage `json:"constraints,omitempty"`
	Priority       int             `json:"priority"`
	Status         string          `json:"status"`
	Result         json.RawMessage `json:"result,omitempty"`
	ErrorText      string          `json:"error_text,omitempty"`
	ReplyTo        json.RawMessage `json:"reply_to,omitempty"`
	WorkerPID      int             `json:"worker_pid,omitempty"`
	ConversationID string          `json:"conversation_id,omitempty"`
	CreatedAt      string          `json:"created_at"`
	UpdatedAt      string          `json:"updated_at"`
}

type TaskEvent struct {
	ID        int64           `json:"id"`
	TaskID    string          `json:"task_id"`
	EventType string          `json:"event_type"`
	Payload   json.RawMessage `json:"payload"`
	CreatedAt string          `json:"created_at"`
}

type Session struct {
	ConversationID string `json:"conversation_id"`
	NodeID         string `json:"node_id"`
	ProjectID      string `json:"project_id"`
	Workspace      string `json:"workspace"`
	Status         string `json:"status"`
	TaskID         string `json:"task_id,omitempty"`
	OwnerPrincipal string `json:"owner_principal,omitempty"`
	UpdatedAt      string `json:"updated_at"`
}

type Peer struct {
	NodeID       string   `json:"node_id"`
	PrimaryURL   string   `json:"primary_url"`
	FallbackURL  string   `json:"fallback_url"`
	Capabilities []string `json:"capabilities"`
	LastSeen     string   `json:"last_seen"`
	Status       string   `json:"status"`
}

type Approval struct {
	ApprovalID string `json:"approval_id"`
	TaskID     string `json:"task_id"`
	Reason     string `json:"reason"`
	Decision   string `json:"decision"`
	DecidedAt  string `json:"decided_at,omitempty"`
}

type AuditEntry struct {
	ID        int64           `json:"id"`
	Actor     string          `json:"actor"`
	Action    string          `json:"action"`
	Target    string          `json:"target"`
	Details   json.RawMessage `json:"details"`
	CreatedAt string          `json:"created_at"`
}

const schemaTablesSQL = `
CREATE TABLE IF NOT EXISTS tasks (
	task_id TEXT PRIMARY KEY,
	idempotency_key TEXT,
	trace_id TEXT NOT NULL,
	hop_chain_json TEXT NOT NULL DEFAULT '[]',
	max_hops INTEGER NOT NULL DEFAULT 4,
	origin_node TEXT NOT NULL DEFAULT '',
	owner_principal TEXT NOT NULL DEFAULT '',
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

CREATE TABLE IF NOT EXISTS task_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	task_id TEXT NOT NULL,
	event_type TEXT NOT NULL,
	payload_json TEXT NOT NULL DEFAULT '{}',
	created_at TEXT NOT NULL,
	FOREIGN KEY(task_id) REFERENCES tasks(task_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS sessions (
	conversation_id TEXT PRIMARY KEY,
	node_id TEXT NOT NULL DEFAULT '',
	project_id TEXT NOT NULL DEFAULT '',
	workspace TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT '',
	task_id TEXT NOT NULL DEFAULT '',
	owner_principal TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS peers (
	node_id TEXT PRIMARY KEY,
	primary_url TEXT NOT NULL DEFAULT '',
	fallback_url TEXT NOT NULL DEFAULT '',
	capabilities_json TEXT NOT NULL DEFAULT '[]',
	last_seen TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'disabled'
);

CREATE TABLE IF NOT EXISTS approvals (
	approval_id TEXT PRIMARY KEY,
	task_id TEXT NOT NULL,
	reason TEXT NOT NULL DEFAULT '',
	decision TEXT NOT NULL DEFAULT 'pending',
	decided_at TEXT NOT NULL DEFAULT '',
	FOREIGN KEY(task_id) REFERENCES tasks(task_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_log (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	actor TEXT NOT NULL,
	action TEXT NOT NULL,
	target TEXT NOT NULL DEFAULT '',
	details_json TEXT NOT NULL DEFAULT '{}',
	created_at TEXT NOT NULL
);
`

const schemaIndexesSQL = `
CREATE UNIQUE INDEX IF NOT EXISTS idx_tasks_owner_idempotency
	ON tasks(owner_principal, idempotency_key)
	WHERE idempotency_key IS NOT NULL AND idempotency_key != '';
CREATE INDEX IF NOT EXISTS idx_tasks_owner_principal ON tasks(owner_principal);
CREATE INDEX IF NOT EXISTS idx_task_events_task_id ON task_events(task_id);
CREATE INDEX IF NOT EXISTS idx_approvals_task_id ON approvals(task_id);
`

func Open(dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
		return nil, fmt.Errorf("mkdir db dir: %w", err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA busy_timeout=5000;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			db.Close()
			return nil, fmt.Errorf("exec %s: %w", p, err)
		}
	}
	if _, err := db.Exec(schemaTablesSQL); err != nil {
		db.Close()
		return nil, fmt.Errorf("init schema tables: %w", err)
	}
	if err := migrateSchema(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	if _, err := db.Exec(schemaIndexesSQL); err != nil {
		db.Close()
		return nil, fmt.Errorf("init schema indexes: %w", err)
	}
	return &Store{
		db:     db,
		subs:   make(map[uint64]chan StreamNotification),
		doneCh: make(chan struct{}),
	}, nil
}

func tableColumns(db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.Query("PRAGMA table_info(" + table + ");")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols := make(map[string]bool)
	for rows.Next() {
		var cid, notnull, pk int
		var name, ctype string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols[strings.ToLower(name)] = true
	}
	return cols, rows.Err()
}

func migrateSchema(db *sql.DB) error {
	var ddl string
	if err := db.QueryRow("SELECT COALESCE(sql, '') FROM sqlite_master WHERE type='table' AND name='tasks'").Scan(&ddl); err != nil {
		return err
	}
	taskColsMap, err := tableColumns(db, "tasks")
	if err != nil {
		return err
	}

	upperDDL := strings.ToUpper(ddl)
	hasGlobalUniqueIdem := strings.Contains(upperDDL, "IDEMPOTENCY_KEY TEXT UNIQUE") ||
		strings.Contains(upperDDL, "\"IDEMPOTENCY_KEY\" TEXT UNIQUE")

	if hasGlobalUniqueIdem {
		originExpr := "origin_node"
		if !taskColsMap["origin_node"] {
			originExpr = "sender_node"
		}
		ownerExpr := "owner_principal"
		if !taskColsMap["owner_principal"] {
			ownerExpr = "''"
		}
		if _, err := db.Exec("PRAGMA foreign_keys=OFF;"); err != nil {
			return err
		}
		rebuildSQL := fmt.Sprintf(`
			BEGIN IMMEDIATE;
			CREATE TABLE tasks_new (
				task_id TEXT PRIMARY KEY,
				idempotency_key TEXT,
				trace_id TEXT NOT NULL,
				hop_chain_json TEXT NOT NULL DEFAULT '[]',
				max_hops INTEGER NOT NULL DEFAULT 4,
				origin_node TEXT NOT NULL DEFAULT '',
				owner_principal TEXT NOT NULL DEFAULT '',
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
			INSERT INTO tasks_new (
				task_id, idempotency_key, trace_id, hop_chain_json, max_hops,
				origin_node, owner_principal, sender_node, recipient_node, capability,
				description, context_json, constraints_json, priority, status,
				result_json, error_text, reply_to_json, worker_pid, conversation_id,
				created_at, updated_at
			) SELECT
				task_id, idempotency_key, trace_id, hop_chain_json, max_hops,
				%s, %s, sender_node, recipient_node, capability,
				description, context_json, constraints_json, priority, status,
				result_json, error_text, reply_to_json, worker_pid, conversation_id,
				created_at, updated_at
			FROM tasks;
			DROP TABLE tasks;
			ALTER TABLE tasks_new RENAME TO tasks;
			COMMIT;
		`, originExpr, ownerExpr)
		_, execErr := db.Exec(rebuildSQL)
		_, fkErr := db.Exec("PRAGMA foreign_keys=ON;")
		if execErr != nil {
			_, _ = db.Exec("ROLLBACK;")
			return execErr
		}
		if fkErr != nil {
			return fkErr
		}
	} else {
		if !taskColsMap["origin_node"] {
			if _, err := db.Exec("ALTER TABLE tasks ADD COLUMN origin_node TEXT NOT NULL DEFAULT ''"); err != nil {
				return err
			}
		}
		if !taskColsMap["owner_principal"] {
			if _, err := db.Exec("ALTER TABLE tasks ADD COLUMN owner_principal TEXT NOT NULL DEFAULT ''"); err != nil {
				return err
			}
		}
	}

	sessCols, err := tableColumns(db, "sessions")
	if err != nil {
		return err
	}
	if !sessCols["owner_principal"] {
		if _, err := db.Exec("ALTER TABLE sessions ADD COLUMN owner_principal TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.subMu.Lock()
	if !s.subClosed {
		s.subClosed = true
		if s.doneCh != nil {
			close(s.doneCh)
		}
		for id, ch := range s.subs {
			delete(s.subs, id)
			close(ch)
		}
	}
	s.subMu.Unlock()
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Done returns a channel that is closed when Store.Close is called.
func (s *Store) Done() <-chan struct{} {
	if s == nil || s.doneCh == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return s.doneCh
}

// Subscribe registers a non-blocking stream listener and returns an idempotent unsubscribe func.
func (s *Store) Subscribe() (<-chan StreamNotification, func()) {
	ch := make(chan StreamNotification, 256)
	if s == nil {
		close(ch)
		return ch, func() {}
	}
	s.subMu.Lock()
	if s.subClosed {
		s.subMu.Unlock()
		close(ch)
		return ch, func() {}
	}
	id := s.nextSubID
	s.nextSubID++
	if s.subs == nil {
		s.subs = make(map[uint64]chan StreamNotification)
	}
	s.subs[id] = ch
	s.subMu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			s.subMu.Lock()
			if c, ok := s.subs[id]; ok {
				delete(s.subs, id)
				close(c)
			}
			s.subMu.Unlock()
		})
	}
	return ch, unsub
}

// Publish sends n to all active subscribers without blocking slow consumers.
func (s *Store) Publish(n StreamNotification) {
	if s == nil {
		return
	}
	s.subMu.RLock()
	defer s.subMu.RUnlock()
	if s.subClosed {
		return
	}
	for _, ch := range s.subs {
		select {
		case ch <- n:
		default:
		}
	}
}

func (s *Store) JournalMode() (string, error) {
	var mode string
	err := s.db.QueryRow("PRAGMA journal_mode;").Scan(&mode)
	return mode, err
}

func nowRFC3339() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}

func rawOrDefault(r json.RawMessage, def string) string {
	if len(r) == 0 {
		return def
	}
	return string(r)
}

func (s *Store) CreateTask(t *Task) error {
	now := nowRFC3339()
	if t.CreatedAt == "" {
		t.CreatedAt = now
	}
	t.UpdatedAt = now
	if t.HopChain == nil {
		t.HopChain = []string{}
	}
	if strings.TrimSpace(t.OwnerPrincipal) == "" {
		t.OwnerPrincipal = "local"
	}
	if strings.TrimSpace(t.OriginNode) == "" {
		t.OriginNode = t.SenderNode
	}
	hopBytes, err := json.Marshal(t.HopChain)
	if err != nil {
		return err
	}
	var idem sql.NullString
	if strings.TrimSpace(t.IdempotencyKey) != "" {
		idem = sql.NullString{String: t.IdempotencyKey, Valid: true}
	}

	_, err = s.db.Exec(`
		INSERT INTO tasks (
			task_id, idempotency_key, trace_id, hop_chain_json, max_hops,
			origin_node, owner_principal, sender_node, recipient_node, capability, description,
			context_json, constraints_json, priority, status,
			result_json, error_text, reply_to_json, worker_pid,
			conversation_id, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		t.TaskID, idem, t.TraceID, string(hopBytes), t.MaxHops,
		t.OriginNode, t.OwnerPrincipal, t.SenderNode, t.RecipientNode, t.Capability, t.Description,
		rawOrDefault(t.Context, "{}"), rawOrDefault(t.Constraints, "{}"), t.Priority, t.Status,
		rawOrDefault(t.Result, "{}"), t.ErrorText, rawOrDefault(t.ReplyTo, "{}"), t.WorkerPID,
		t.ConversationID, t.CreatedAt, t.UpdatedAt,
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return ErrConflict
		}
		return err
	}
	s.Publish(StreamNotification{
		Kind:           "task_updated",
		TaskID:         t.TaskID,
		Status:         t.Status,
		ConversationID: t.ConversationID,
	})
	return nil
}

func scanTask(row interface{ Scan(...any) error }) (*Task, error) {
	var t Task
	var idem sql.NullString
	var hopJSON, ctxJSON, consJSON, resJSON, replyJSON string
	err := row.Scan(
		&t.TaskID, &idem, &t.TraceID, &hopJSON, &t.MaxHops,
		&t.OriginNode, &t.OwnerPrincipal, &t.SenderNode, &t.RecipientNode, &t.Capability, &t.Description,
		&ctxJSON, &consJSON, &t.Priority, &t.Status,
		&resJSON, &t.ErrorText, &replyJSON, &t.WorkerPID,
		&t.ConversationID, &t.CreatedAt, &t.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if idem.Valid {
		t.IdempotencyKey = idem.String
	}
	_ = json.Unmarshal([]byte(hopJSON), &t.HopChain)
	if t.HopChain == nil {
		t.HopChain = []string{}
	}
	t.Context = json.RawMessage(ctxJSON)
	t.Constraints = json.RawMessage(consJSON)
	t.Result = json.RawMessage(resJSON)
	t.ReplyTo = json.RawMessage(replyJSON)
	return &t, nil
}

const taskCols = `task_id, idempotency_key, trace_id, hop_chain_json, max_hops,
	origin_node, owner_principal, sender_node, recipient_node, capability, description,
	context_json, constraints_json, priority, status,
	result_json, error_text, reply_to_json, worker_pid,
	conversation_id, created_at, updated_at`

func (s *Store) GetTask(taskID string) (*Task, error) {
	return scanTask(s.db.QueryRow("SELECT "+taskCols+" FROM tasks WHERE task_id = ?", taskID))
}

func (s *Store) GetTaskByIdempotencyKey(ownerPrincipal, key string) (*Task, error) {
	if key == "" {
		return nil, ErrNotFound
	}
	return scanTask(s.db.QueryRow(
		"SELECT "+taskCols+" FROM tasks WHERE owner_principal = ? AND idempotency_key = ?",
		ownerPrincipal, key,
	))
}

func (s *Store) ListTasks(status string, limit int) ([]*Task, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	var rows *sql.Rows
	var err error
	if status != "" {
		rows, err = s.db.Query("SELECT "+taskCols+" FROM tasks WHERE status = ? ORDER BY created_at DESC LIMIT ?", status, limit)
	} else {
		rows, err = s.db.Query("SELECT "+taskCols+" FROM tasks ORDER BY created_at DESC LIMIT ?", limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Task{}
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// TaskActivitySummary returns the number of active/pending tasks
// (queued, pending, running, awaiting_approval) and the latest task update timestamp.
func (s *Store) TaskActivitySummary() (int, time.Time, error) {
	var activeCount int
	var latestStr string
	err := s.db.QueryRow(`
		SELECT
			COALESCE(SUM(CASE WHEN status IN ('queued', 'pending', 'running', 'awaiting_approval') THEN 1 ELSE 0 END), 0),
			COALESCE(MAX(updated_at), '')
		FROM tasks
	`).Scan(&activeCount, &latestStr)
	if err != nil {
		return 0, time.Time{}, err
	}
	if latestStr == "" {
		return activeCount, time.Time{}, nil
	}
	ts, err := time.Parse(time.RFC3339Nano, latestStr)
	if err != nil {
		ts, _ = time.Parse(time.RFC3339, latestStr)
	}
	return activeCount, ts, nil
}

func (s *Store) UpdateTaskStatus(taskID, status, errText string) error {
	res, err := s.db.Exec(
		"UPDATE tasks SET status = ?, error_text = ?, updated_at = ? WHERE task_id = ?",
		status, errText, nowRFC3339(), taskID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	s.Publish(StreamNotification{
		Kind:   "task_updated",
		TaskID: taskID,
		Status: status,
	})
	return nil
}

func (s *Store) UpdateTaskWorker(taskID string, pid int, conversationID string) error {
	res, err := s.db.Exec(
		`UPDATE tasks
		SET worker_pid = ?, conversation_id = CASE WHEN ? != '' THEN ? ELSE conversation_id END, updated_at = ?
		WHERE task_id = ? AND (worker_pid != ? OR (? != '' AND conversation_id != ?))`,
		pid, conversationID, conversationID, nowRFC3339(), taskID, pid, conversationID, conversationID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		s.Publish(StreamNotification{
			Kind:           "task_updated",
			TaskID:         taskID,
			ConversationID: conversationID,
		})
	}
	return nil
}

func (s *Store) SetTaskResult(taskID, status string, result any, errText string) error {
	var resBytes []byte
	if result != nil {
		var err error
		resBytes, err = json.Marshal(result)
		if err != nil {
			return err
		}
	} else {
		resBytes = []byte("{}")
	}
	_, err := s.db.Exec(
		"UPDATE tasks SET status = ?, result_json = ?, error_text = ?, worker_pid = 0, updated_at = ? WHERE task_id = ?",
		status, string(resBytes), errText, nowRFC3339(), taskID,
	)
	if err != nil {
		return err
	}
	s.Publish(StreamNotification{
		Kind:   "task_updated",
		TaskID: taskID,
		Status: status,
	})
	return nil
}

func (s *Store) AppendTaskEvent(taskID, eventType string, payload any) error {
	var b []byte
	switch v := payload.(type) {
	case json.RawMessage:
		b = v
	case []byte:
		b = v
	case nil:
		b = []byte("{}")
	default:
		var err error
		b, err = json.Marshal(v)
		if err != nil {
			return err
		}
	}
	if len(b) == 0 {
		b = []byte("{}")
	}
	createdAt := nowRFC3339()
	res, err := s.db.Exec(
		"INSERT INTO task_events (task_id, event_type, payload_json, created_at) VALUES (?, ?, ?, ?)",
		taskID, eventType, string(b), createdAt,
	)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	ev := &TaskEvent{
		ID:        id,
		TaskID:    taskID,
		EventType: eventType,
		Payload:   append(json.RawMessage(nil), b...),
		CreatedAt: createdAt,
	}
	s.Publish(StreamNotification{
		Kind:   "task_event",
		TaskID: taskID,
		Event:  ev,
	})
	return nil
}

func (s *Store) ListTaskEvents(taskID string, limit int) ([]TaskEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(
		"SELECT id, task_id, event_type, payload_json, created_at FROM task_events WHERE task_id = ? ORDER BY id DESC LIMIT ?",
		taskID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskEvent{}
	for rows.Next() {
		var e TaskEvent
		var p string
		if err := rows.Scan(&e.ID, &e.TaskID, &e.EventType, &p, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.Payload = json.RawMessage(p)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) UpsertSession(sess Session) error {
	if sess.UpdatedAt == "" {
		sess.UpdatedAt = nowRFC3339()
	}
	if strings.TrimSpace(sess.OwnerPrincipal) == "" {
		sess.OwnerPrincipal = "local"
	}
	_, err := s.db.Exec(`
		INSERT INTO sessions (conversation_id, node_id, project_id, workspace, status, task_id, owner_principal, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(conversation_id) DO UPDATE SET
			node_id = excluded.node_id,
			project_id = excluded.project_id,
			workspace = excluded.workspace,
			status = excluded.status,
			task_id = excluded.task_id,
			owner_principal = CASE WHEN sessions.owner_principal != '' THEN sessions.owner_principal ELSE excluded.owner_principal END,
			updated_at = excluded.updated_at`,
		sess.ConversationID, sess.NodeID, sess.ProjectID, sess.Workspace, sess.Status, sess.TaskID, sess.OwnerPrincipal, sess.UpdatedAt,
	)
	return err
}

// NormalizeCoordinatorSessionsOwner sets owner_principal = 'local' for any existing
// sessions row whose conversation_id is in convIDs (trimmed, non-empty, deduplicated)
// and whose owner_principal != 'local', returning the total affected row count.
func (s *Store) NormalizeCoordinatorSessionsOwner(convIDs []string) (int64, error) {
	if s == nil || s.db == nil || len(convIDs) == 0 {
		return 0, nil
	}
	seen := make(map[string]bool, len(convIDs))
	cleaned := make([]string, 0, len(convIDs))
	for _, raw := range convIDs {
		cid := strings.TrimSpace(raw)
		if cid == "" || seen[cid] {
			continue
		}
		seen[cid] = true
		cleaned = append(cleaned, cid)
	}
	if len(cleaned) == 0 {
		return 0, nil
	}

	var total int64
	const batchSize = 500
	for start := 0; start < len(cleaned); start += batchSize {
		end := start + batchSize
		if end > len(cleaned) {
			end = len(cleaned)
		}
		batch := cleaned[start:end]
		placeholders := make([]string, len(batch))
		args := make([]any, len(batch))
		for i, cid := range batch {
			placeholders[i] = "?"
			args[i] = cid
		}
		query := fmt.Sprintf(
			"UPDATE sessions SET owner_principal = 'local' WHERE conversation_id IN (%s) AND owner_principal != 'local'",
			strings.Join(placeholders, ","),
		)
		res, err := s.db.Exec(query, args...)
		if err != nil {
			return total, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

func (s *Store) GetSession(conversationID string) (*Session, error) {
	var sess Session
	err := s.db.QueryRow(
		"SELECT conversation_id, node_id, project_id, workspace, status, task_id, owner_principal, updated_at FROM sessions WHERE conversation_id = ?",
		conversationID,
	).Scan(&sess.ConversationID, &sess.NodeID, &sess.ProjectID, &sess.Workspace, &sess.Status, &sess.TaskID, &sess.OwnerPrincipal, &sess.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &sess, nil
}

func (s *Store) ListSessions(limit int) ([]Session, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(
		"SELECT conversation_id, node_id, project_id, workspace, status, task_id, owner_principal, updated_at FROM sessions ORDER BY updated_at DESC LIMIT ?",
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Session{}
	for rows.Next() {
		var sess Session
		if err := rows.Scan(&sess.ConversationID, &sess.NodeID, &sess.ProjectID, &sess.Workspace, &sess.Status, &sess.TaskID, &sess.OwnerPrincipal, &sess.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

func (s *Store) UpsertPeer(p Peer) error {
	capsJSON, err := json.Marshal(p.Capabilities)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`
		INSERT INTO peers (node_id, primary_url, fallback_url, capabilities_json, last_seen, status)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(node_id) DO UPDATE SET
			primary_url = excluded.primary_url,
			fallback_url = excluded.fallback_url,
			capabilities_json = excluded.capabilities_json,
			last_seen = excluded.last_seen,
			status = excluded.status`,
		p.NodeID, p.PrimaryURL, p.FallbackURL, string(capsJSON), p.LastSeen, p.Status,
	)
	return err
}

func (s *Store) ListPeers() ([]Peer, error) {
	rows, err := s.db.Query("SELECT node_id, primary_url, fallback_url, capabilities_json, last_seen, status FROM peers ORDER BY node_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Peer{}
	for rows.Next() {
		var p Peer
		var capsJSON string
		if err := rows.Scan(&p.NodeID, &p.PrimaryURL, &p.FallbackURL, &capsJSON, &p.LastSeen, &p.Status); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(capsJSON), &p.Capabilities)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) CreateApproval(a Approval) error {
	if a.Decision == "" {
		a.Decision = "pending"
	}
	_, err := s.db.Exec(
		"INSERT INTO approvals (approval_id, task_id, reason, decision, decided_at) VALUES (?, ?, ?, ?, ?)",
		a.ApprovalID, a.TaskID, a.Reason, a.Decision, a.DecidedAt,
	)
	return err
}

func (s *Store) GetApprovalByTask(taskID string) (*Approval, error) {
	var a Approval
	err := s.db.QueryRow(
		"SELECT approval_id, task_id, reason, decision, decided_at FROM approvals WHERE task_id = ? ORDER BY rowid DESC LIMIT 1",
		taskID,
	).Scan(&a.ApprovalID, &a.TaskID, &a.Reason, &a.Decision, &a.DecidedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &a, nil
}

func (s *Store) DecideApproval(taskID, decision, reason string) error {
	res, err := s.db.Exec(
		"UPDATE approvals SET decision = ?, reason = CASE WHEN ? != '' THEN ? ELSE reason END, decided_at = ? WHERE task_id = ? AND decision = 'pending'",
		decision, reason, reason, nowRFC3339(), taskID,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) AppendAudit(actor, action, target string, details any) error {
	var b []byte
	if details == nil {
		b = []byte("{}")
	} else {
		var err error
		b, err = json.Marshal(details)
		if err != nil {
			return err
		}
	}
	_, err := s.db.Exec(
		"INSERT INTO audit_log (actor, action, target, details_json, created_at) VALUES (?, ?, ?, ?, ?)",
		actor, action, target, string(b), nowRFC3339(),
	)
	return err
}

func (s *Store) ListAudit(limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(
		"SELECT id, actor, action, target, details_json, created_at FROM audit_log ORDER BY id DESC LIMIT ?",
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		var d string
		if err := rows.Scan(&e.ID, &e.Actor, &e.Action, &e.Target, &d, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.Details = json.RawMessage(d)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) ListEventsSince(sinceID int64, limit int) ([]TaskEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(
		"SELECT id, task_id, event_type, payload_json, created_at FROM task_events WHERE id > ? ORDER BY id ASC LIMIT ?",
		sinceID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskEvent{}
	for rows.Next() {
		var e TaskEvent
		var p string
		if err := rows.Scan(&e.ID, &e.TaskID, &e.EventType, &p, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.Payload = json.RawMessage(p)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) ListEventsSinceForOwner(ownerPrincipal string, sinceID int64, limit int) ([]TaskEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if strings.TrimSpace(ownerPrincipal) == "" {
		return []TaskEvent{}, nil
	}
	rows, err := s.db.Query(`
		SELECT e.id, e.task_id, e.event_type, e.payload_json, e.created_at
		FROM task_events e
		INNER JOIN tasks t ON t.task_id = e.task_id
		WHERE e.id > ? AND t.owner_principal = ?
		ORDER BY e.id ASC LIMIT ?`,
		sinceID, ownerPrincipal, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskEvent{}
	for rows.Next() {
		var e TaskEvent
		var p string
		if err := rows.Scan(&e.ID, &e.TaskID, &e.EventType, &p, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.Payload = json.RawMessage(p)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) UpdateTaskRemoteState(taskID, status string, result json.RawMessage, errText string) error {
	resJSON := rawOrDefault(result, "{}")
	res, err := s.db.Exec(
		`UPDATE tasks
		SET status = ?, result_json = ?, error_text = ?, updated_at = ?
		WHERE task_id = ? AND (status != ? OR result_json != ? OR error_text != ?)`,
		status, resJSON, errText, nowRFC3339(), taskID, status, resJSON, errText,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		s.Publish(StreamNotification{
			Kind:   "task_updated",
			TaskID: taskID,
			Status: status,
		})
	}
	return nil
}

// RecoverOrphanedTasks marks any local 'running' tasks whose worker_pid is no longer alive
// as 'failed' ('orch_restart_interrupted') and records an audit log entry.
func (s *Store) RecoverOrphanedTasks(selfNodeID string) ([]string, error) {
	tasks, err := s.ListTasks("running", 500)
	if err != nil {
		return nil, err
	}
	var recovered []string
	for _, t := range tasks {
		if t.RecipientNode != "" && selfNodeID != "" && t.RecipientNode != selfNodeID {
			continue
		}
		alive := false
		if t.WorkerPID > 0 {
			if err := syscall.Kill(t.WorkerPID, 0); err == nil {
				alive = true
			}
		}
		if alive {
			continue
		}
		if err := s.SetTaskResult(t.TaskID, "failed", nil, "orch_restart_interrupted"); err != nil {
			return recovered, err
		}
		_ = s.AppendTaskEvent(t.TaskID, "failed", map[string]any{
			"reason":  "orch_restart_interrupted",
			"old_pid": t.WorkerPID,
		})
		_ = s.AppendAudit("system", "task.orphan_recovered", t.TaskID, map[string]any{
			"reason":  "orch_restart_interrupted",
			"old_pid": t.WorkerPID,
		})
		recovered = append(recovered, t.TaskID)
	}
	return recovered, nil
}
