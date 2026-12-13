package memory

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	_ "modernc.org/sqlite"
)

var (
	ErrNotFound = errors.New("memory record not found")
	ErrInvalid  = errors.New("invalid memory input")
)

const DefaultScope = "global"
const DefaultKind = "fact"

// Entity represents a lightweight knowledge-graph node with LWW-Element-Set metadata.
type Entity struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Type        string `json:"type"`
	UpdatedAtNs int64  `json:"updated_at_ns"`
	OriginNode  string `json:"origin_node"`
	DeletedAtNs int64  `json:"deleted_at_ns"`
}

// Memory represents a scoped memory item with optional entity linkage and LWW-Element-Set metadata.
type Memory struct {
	ID          string   `json:"id"`
	EntityID    string   `json:"entity_id,omitempty"`
	EntityName  string   `json:"entity_name,omitempty"`
	Scope       string   `json:"scope"`
	Kind        string   `json:"kind"`
	Content     string   `json:"content"`
	Tags        []string `json:"tags"`
	UpdatedAtNs int64    `json:"updated_at_ns"`
	OriginNode  string   `json:"origin_node"`
	DeletedAtNs int64    `json:"deleted_at_ns"`
	Rank        float64  `json:"rank,omitempty"`
}

// Relation represents a directed edge between two entities with LWW-Element-Set metadata.
type Relation struct {
	ID           string `json:"id"`
	FromEntity   string `json:"from_entity"`
	RelationType string `json:"relation_type"`
	ToEntity     string `json:"to_entity"`
	UpdatedAtNs  int64  `json:"updated_at_ns"`
	OriginNode   string `json:"origin_node"`
	DeletedAtNs  int64  `json:"deleted_at_ns"`
}

// SyncPeer tracks per-peer CRDT delta cursors and last sync diagnostics.
type SyncPeer struct {
	PeerNode     string `json:"peer_node"`
	LastPulledNs int64  `json:"last_pulled_ns"`
	LastPushedNs int64  `json:"last_pushed_ns"`
	LastSyncAt   int64  `json:"last_sync_at"`
	LastError    string `json:"last_error,omitempty"`
}

// SearchOpts filters FTS5 and scoped memory lookups.
type SearchOpts struct {
	Query    string
	Scope    string
	Kind     string
	EntityID string
	Tag      string
	Limit    int
}

// SummaryResult provides a compact snapshot suitable for SessionStart hooks.
type SummaryResult struct {
	Scope     string     `json:"scope"`
	Memories  []Memory   `json:"memories"`
	Entities  []Entity   `json:"entities"`
	Relations []Relation `json:"relations"`
	Markdown  string     `json:"markdown"`
}

// Stats summarizes active/tombstoned row counts and sync cursor state.
type Stats struct {
	EntitiesActive   int            `json:"entities_active"`
	EntitiesDeleted  int            `json:"entities_deleted"`
	MemoriesActive   int            `json:"memories_active"`
	MemoriesDeleted  int            `json:"memories_deleted"`
	RelationsActive  int            `json:"relations_active"`
	RelationsDeleted int            `json:"relations_deleted"`
	Scopes           map[string]int `json:"scopes"`
	MaxUpdatedAtNs   int64          `json:"max_updated_at_ns"`
	JournalMode      string         `json:"journal_mode"`
	SyncPeers        []SyncPeer     `json:"sync_peers,omitempty"`
}

const memorySchemaSQL = `
CREATE TABLE IF NOT EXISTS entities (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	type TEXT NOT NULL DEFAULT '',
	updated_at_ns INTEGER NOT NULL,
	origin_node TEXT NOT NULL,
	deleted_at_ns INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_entities_updated ON entities(updated_at_ns);
CREATE INDEX IF NOT EXISTS idx_entities_active_name ON entities(deleted_at_ns, name);

CREATE TABLE IF NOT EXISTS memories (
	id TEXT PRIMARY KEY,
	entity_id TEXT NOT NULL DEFAULT '',
	scope TEXT NOT NULL DEFAULT 'global',
	kind TEXT NOT NULL DEFAULT 'fact',
	content TEXT NOT NULL,
	tags TEXT NOT NULL DEFAULT '[]',
	updated_at_ns INTEGER NOT NULL,
	origin_node TEXT NOT NULL,
	deleted_at_ns INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_memories_updated ON memories(updated_at_ns);
CREATE INDEX IF NOT EXISTS idx_memories_active_scope_kind ON memories(deleted_at_ns, scope, kind, updated_at_ns DESC);
CREATE INDEX IF NOT EXISTS idx_memories_entity ON memories(entity_id);

CREATE TABLE IF NOT EXISTS relations (
	id TEXT PRIMARY KEY,
	from_entity TEXT NOT NULL,
	relation_type TEXT NOT NULL,
	to_entity TEXT NOT NULL,
	updated_at_ns INTEGER NOT NULL,
	origin_node TEXT NOT NULL,
	deleted_at_ns INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_relations_updated ON relations(updated_at_ns);
CREATE INDEX IF NOT EXISTS idx_relations_from_to ON relations(deleted_at_ns, from_entity, to_entity);

CREATE TABLE IF NOT EXISTS sync_peers (
	peer_node TEXT PRIMARY KEY,
	last_pulled_ns INTEGER NOT NULL DEFAULT 0,
	last_pushed_ns INTEGER NOT NULL DEFAULT 0,
	last_sync_at INTEGER NOT NULL DEFAULT 0,
	last_error TEXT NOT NULL DEFAULT ''
);

CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
	memory_id UNINDEXED,
	content,
	tags,
	scope,
	kind,
	entity_name,
	tokenize='unicode61'
);
`

// Store wraps the SQLite database for shared cross-node memory.
type Store struct {
	db     *sql.DB
	path   string
	nodeID string

	clockMu     sync.Mutex
	nowFn       func() time.Time
	lastLocalNs int64
}

// Open opens (or initializes) a SQLite memory store with WAL mode and FTS5.
func Open(path, nodeID string) (*Store, error) {
	p := strings.TrimSpace(path)
	if p == "" {
		return nil, fmt.Errorf("%w: empty database path", ErrInvalid)
	}
	if p != ":memory:" && !strings.HasPrefix(p, "file:") {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return nil, fmt.Errorf("create memory db dir: %w", err)
		}
	}
	db, err := sql.Open("sqlite", p)
	if err != nil {
		return nil, fmt.Errorf("open memory sqlite: %w", err)
	}
	// Single connection prevents SQLITE_BUSY write contention inside a process while
	// WAL mode + busy_timeout handles external readers / VACUUM INTO snapshots cleanly.
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=OFF;",
	}
	for _, stmt := range pragmas {
		if _, err := db.Exec(stmt); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %s: %w", stmt, err)
		}
	}
	if _, err := db.Exec(memorySchemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init memory schema: %w", err)
	}
	if p != ":memory:" && !strings.HasPrefix(p, "file:") {
		_ = os.Chmod(p, 0o600)
	}

	return &Store{
		db:     db,
		path:   p,
		nodeID: strings.TrimSpace(nodeID),
		nowFn:  time.Now,
	}, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// NodeID returns the local node identifier stamped as origin_node on local writes.
func (s *Store) NodeID() string {
	return s.nodeID
}

// SetNowFunc overrides the wall clock (intended for deterministic unit tests).
func (s *Store) SetNowFunc(fn func() time.Time) {
	s.clockMu.Lock()
	if fn == nil {
		s.nowFn = time.Now
	} else {
		s.nowFn = fn
	}
	s.clockMu.Unlock()
}

func (s *Store) now() time.Time {
	s.clockMu.Lock()
	fn := s.nowFn
	s.clockMu.Unlock()
	return fn()
}

// nextTimestampNs returns a strictly monotonic nanosecond timestamp that is also
// strictly greater than prevNs (if non-zero), ensuring local mutations always win
// over the prior local state even under coarse clocks.
func (s *Store) nextTimestampNs(prevNs int64) int64 {
	s.clockMu.Lock()
	defer s.clockMu.Unlock()
	ts := s.nowFn().UnixNano()
	if ts <= s.lastLocalNs {
		ts = s.lastLocalNs + 1
	}
	if prevNs > 0 && ts <= prevNs {
		ts = prevNs + 1
	}
	s.lastLocalNs = ts
	return ts
}

// newUUID generates an RFC 4122 version-4 UUID using crypto/rand.
func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	var out [36]byte
	hex.Encode(out[0:8], b[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], b[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], b[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], b[8:10])
	out[23] = '-'
	hex.Encode(out[24:36], b[10:16])
	return string(out[:]), nil
}

func normalizeTags(tags []string) []string {
	if len(tags) == 0 {
		return []string{}
	}
	seen := make(map[string]bool, len(tags))
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		s := strings.TrimSpace(t)
		if s == "" {
			continue
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func encodeTags(tags []string) string {
	b, err := json.Marshal(normalizeTags(tags))
	if err != nil {
		return "[]"
	}
	return string(b)
}

func decodeTags(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{}
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return []string{}
	}
	if out == nil {
		return []string{}
	}
	return out
}

func (s *Store) originOrDefault(origin string) string {
	if o := strings.TrimSpace(origin); o != "" {
		return o
	}
	if s.nodeID != "" {
		return s.nodeID
	}
	return "local"
}

// UpsertEntity inserts or updates an entity and refreshes FTS entries for any linked memories.
func (s *Store) UpsertEntity(ctx context.Context, e Entity) (Entity, error) {
	e.Name = strings.TrimSpace(e.Name)
	e.Type = strings.TrimSpace(e.Type)
	if e.Name == "" {
		return Entity{}, fmt.Errorf("%w: entity name is required", ErrInvalid)
	}
	if strings.TrimSpace(e.ID) == "" {
		id, err := newUUID()
		if err != nil {
			return Entity{}, err
		}
		e.ID = id
	} else {
		e.ID = strings.TrimSpace(e.ID)
	}
	e.OriginNode = s.originOrDefault(e.OriginNode)
	e.DeletedAtNs = 0

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Entity{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var prevUpdated int64
	_ = tx.QueryRowContext(ctx, `SELECT updated_at_ns FROM entities WHERE id = ?`, e.ID).Scan(&prevUpdated)
	if e.UpdatedAtNs <= 0 {
		e.UpdatedAtNs = s.nextTimestampNs(prevUpdated)
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO entities (id, name, type, updated_at_ns, origin_node, deleted_at_ns)
		VALUES (?, ?, ?, ?, ?, 0)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			type = excluded.type,
			updated_at_ns = excluded.updated_at_ns,
			origin_node = excluded.origin_node,
			deleted_at_ns = 0
	`, e.ID, e.Name, e.Type, e.UpdatedAtNs, e.OriginNode)
	if err != nil {
		return Entity{}, err
	}

	if err := syncEntityMemoriesFTSTx(ctx, tx, e.ID); err != nil {
		return Entity{}, err
	}
	if err := tx.Commit(); err != nil {
		return Entity{}, err
	}
	return e, nil
}

// DeleteEntity tombstones an entity (setting deleted_at_ns and updated_at_ns) and refreshes FTS.
func (s *Store) DeleteEntity(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("%w: entity id is required", ErrInvalid)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var prevUpdated int64
	if err := tx.QueryRowContext(ctx, `SELECT updated_at_ns FROM entities WHERE id = ?`, id).Scan(&prevUpdated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	ts := s.nextTimestampNs(prevUpdated)
	origin := s.originOrDefault("")
	_, err = tx.ExecContext(ctx, `
		UPDATE entities
		SET deleted_at_ns = ?, updated_at_ns = ?, origin_node = ?
		WHERE id = ?
	`, ts, ts, origin, id)
	if err != nil {
		return err
	}
	if err := syncEntityMemoriesFTSTx(ctx, tx, id); err != nil {
		return err
	}
	return tx.Commit()
}

// GetEntity fetches an entity by ID (including tombstones so callers can inspect DeletedAtNs).
func (s *Store) GetEntity(ctx context.Context, id string) (Entity, error) {
	var e Entity
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, type, updated_at_ns, origin_node, deleted_at_ns
		FROM entities WHERE id = ?
	`, strings.TrimSpace(id)).Scan(&e.ID, &e.Name, &e.Type, &e.UpdatedAtNs, &e.OriginNode, &e.DeletedAtNs)
	if errors.Is(err, sql.ErrNoRows) {
		return Entity{}, ErrNotFound
	}
	return e, err
}

// PutMemory inserts or updates an active memory and updates the FTS5 index atomically.
func (s *Store) PutMemory(ctx context.Context, m Memory) (Memory, error) {
	m.Content = strings.TrimSpace(m.Content)
	if m.Content == "" {
		return Memory{}, fmt.Errorf("%w: memory content is required", ErrInvalid)
	}
	m.Scope = strings.TrimSpace(m.Scope)
	if m.Scope == "" {
		m.Scope = DefaultScope
	}
	m.Kind = strings.TrimSpace(m.Kind)
	if m.Kind == "" {
		m.Kind = DefaultKind
	}
	m.EntityID = strings.TrimSpace(m.EntityID)
	m.Tags = normalizeTags(m.Tags)
	if strings.TrimSpace(m.ID) == "" {
		id, err := newUUID()
		if err != nil {
			return Memory{}, err
		}
		m.ID = id
	} else {
		m.ID = strings.TrimSpace(m.ID)
	}
	m.OriginNode = s.originOrDefault(m.OriginNode)
	m.DeletedAtNs = 0

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Memory{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var prevUpdated int64
	_ = tx.QueryRowContext(ctx, `SELECT updated_at_ns FROM memories WHERE id = ?`, m.ID).Scan(&prevUpdated)
	if m.UpdatedAtNs <= 0 {
		m.UpdatedAtNs = s.nextTimestampNs(prevUpdated)
	}

	tagsJSON := encodeTags(m.Tags)
	_, err = tx.ExecContext(ctx, `
		INSERT INTO memories (id, entity_id, scope, kind, content, tags, updated_at_ns, origin_node, deleted_at_ns)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
		ON CONFLICT(id) DO UPDATE SET
			entity_id = excluded.entity_id,
			scope = excluded.scope,
			kind = excluded.kind,
			content = excluded.content,
			tags = excluded.tags,
			updated_at_ns = excluded.updated_at_ns,
			origin_node = excluded.origin_node,
			deleted_at_ns = 0
	`, m.ID, m.EntityID, m.Scope, m.Kind, m.Content, tagsJSON, m.UpdatedAtNs, m.OriginNode)
	if err != nil {
		return Memory{}, err
	}

	if err := syncMemoryFTSTx(ctx, tx, m.ID); err != nil {
		return Memory{}, err
	}
	if m.EntityID != "" {
		_ = tx.QueryRowContext(ctx, `SELECT name FROM entities WHERE id = ? AND deleted_at_ns = 0`, m.EntityID).Scan(&m.EntityName)
	}
	if err := tx.Commit(); err != nil {
		return Memory{}, err
	}
	return m, nil
}

// DeleteMemory tombstones a memory (sets deleted_at_ns = now and updated_at_ns = now)
// and removes it from FTS5.
func (s *Store) DeleteMemory(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("%w: memory id is required", ErrInvalid)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var prevUpdated int64
	if err := tx.QueryRowContext(ctx, `SELECT updated_at_ns FROM memories WHERE id = ?`, id).Scan(&prevUpdated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	ts := s.nextTimestampNs(prevUpdated)
	origin := s.originOrDefault("")
	_, err = tx.ExecContext(ctx, `
		UPDATE memories
		SET deleted_at_ns = ?, updated_at_ns = ?, origin_node = ?
		WHERE id = ?
	`, ts, ts, origin, id)
	if err != nil {
		return err
	}
	if err := syncMemoryFTSTx(ctx, tx, id); err != nil {
		return err
	}
	return tx.Commit()
}

// GetMemory fetches a memory by ID (including tombstones).
func (s *Store) GetMemory(ctx context.Context, id string) (Memory, error) {
	var m Memory
	var tagsRaw string
	err := s.db.QueryRowContext(ctx, `
		SELECT m.id, m.entity_id, COALESCE(e.name, ''), m.scope, m.kind, m.content, m.tags,
		       m.updated_at_ns, m.origin_node, m.deleted_at_ns
		FROM memories m
		LEFT JOIN entities e ON e.id = m.entity_id AND e.deleted_at_ns = 0
		WHERE m.id = ?
	`, strings.TrimSpace(id)).Scan(
		&m.ID, &m.EntityID, &m.EntityName, &m.Scope, &m.Kind, &m.Content, &tagsRaw,
		&m.UpdatedAtNs, &m.OriginNode, &m.DeletedAtNs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Memory{}, ErrNotFound
	}
	if err != nil {
		return Memory{}, err
	}
	m.Tags = decodeTags(tagsRaw)
	return m, nil
}

// PutRelation inserts or updates a directed relation between two entities.
func (s *Store) PutRelation(ctx context.Context, r Relation) (Relation, error) {
	r.FromEntity = strings.TrimSpace(r.FromEntity)
	r.RelationType = strings.TrimSpace(r.RelationType)
	r.ToEntity = strings.TrimSpace(r.ToEntity)
	if r.FromEntity == "" || r.RelationType == "" || r.ToEntity == "" {
		return Relation{}, fmt.Errorf("%w: from_entity, relation_type, and to_entity are required", ErrInvalid)
	}
	if strings.TrimSpace(r.ID) == "" {
		id, err := newUUID()
		if err != nil {
			return Relation{}, err
		}
		r.ID = id
	} else {
		r.ID = strings.TrimSpace(r.ID)
	}
	r.OriginNode = s.originOrDefault(r.OriginNode)
	r.DeletedAtNs = 0

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Relation{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var prevUpdated int64
	_ = tx.QueryRowContext(ctx, `SELECT updated_at_ns FROM relations WHERE id = ?`, r.ID).Scan(&prevUpdated)
	if r.UpdatedAtNs <= 0 {
		r.UpdatedAtNs = s.nextTimestampNs(prevUpdated)
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO relations (id, from_entity, relation_type, to_entity, updated_at_ns, origin_node, deleted_at_ns)
		VALUES (?, ?, ?, ?, ?, ?, 0)
		ON CONFLICT(id) DO UPDATE SET
			from_entity = excluded.from_entity,
			relation_type = excluded.relation_type,
			to_entity = excluded.to_entity,
			updated_at_ns = excluded.updated_at_ns,
			origin_node = excluded.origin_node,
			deleted_at_ns = 0
	`, r.ID, r.FromEntity, r.RelationType, r.ToEntity, r.UpdatedAtNs, r.OriginNode)
	if err != nil {
		return Relation{}, err
	}
	if err := tx.Commit(); err != nil {
		return Relation{}, err
	}
	return r, nil
}

// DeleteRelation tombstones a relation.
func (s *Store) DeleteRelation(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("%w: relation id is required", ErrInvalid)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var prevUpdated int64
	if err := tx.QueryRowContext(ctx, `SELECT updated_at_ns FROM relations WHERE id = ?`, id).Scan(&prevUpdated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	ts := s.nextTimestampNs(prevUpdated)
	origin := s.originOrDefault("")
	_, err = tx.ExecContext(ctx, `
		UPDATE relations
		SET deleted_at_ns = ?, updated_at_ns = ?, origin_node = ?
		WHERE id = ?
	`, ts, ts, origin, id)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// GetRelation fetches a relation by ID (including tombstones).
func (s *Store) GetRelation(ctx context.Context, id string) (Relation, error) {
	var r Relation
	err := s.db.QueryRowContext(ctx, `
		SELECT id, from_entity, relation_type, to_entity, updated_at_ns, origin_node, deleted_at_ns
		FROM relations WHERE id = ?
	`, strings.TrimSpace(id)).Scan(
		&r.ID, &r.FromEntity, &r.RelationType, &r.ToEntity, &r.UpdatedAtNs, &r.OriginNode, &r.DeletedAtNs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Relation{}, ErrNotFound
	}
	return r, err
}

// syncMemoryFTSTx keeps memories_fts strictly synchronized with active rows in memories.
func syncMemoryFTSTx(ctx context.Context, tx *sql.Tx, memoryID string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM memories_fts WHERE memory_id = ?`, memoryID); err != nil {
		return err
	}
	var content, tagsRaw, scope, kind, entityName string
	var deletedAt int64
	err := tx.QueryRowContext(ctx, `
		SELECT m.content, m.tags, m.scope, m.kind, COALESCE(e.name, ''), m.deleted_at_ns
		FROM memories m
		LEFT JOIN entities e ON e.id = m.entity_id AND e.deleted_at_ns = 0
		WHERE m.id = ?
	`, memoryID).Scan(&content, &tagsRaw, &scope, &kind, &entityName, &deletedAt)
	if errors.Is(err, sql.ErrNoRows) || deletedAt != 0 {
		return nil
	}
	if err != nil {
		return err
	}
	tagsText := strings.Join(decodeTags(tagsRaw), " ")
	_, err = tx.ExecContext(ctx, `
		INSERT INTO memories_fts (memory_id, content, tags, scope, kind, entity_name)
		VALUES (?, ?, ?, ?, ?, ?)
	`, memoryID, content, tagsText, scope, kind, entityName)
	return err
}

// syncEntityMemoriesFTSTx refreshes FTS5 rows for all memories referencing entityID.
func syncEntityMemoriesFTSTx(ctx context.Context, tx *sql.Tx, entityID string) error {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM memories WHERE entity_id = ?`, entityID)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	for _, id := range ids {
		if err := syncMemoryFTSTx(ctx, tx, id); err != nil {
			return err
		}
	}
	return nil
}

// buildFTSQuery converts arbitrary user search text into a safe FTS5 MATCH query
// aligned with unicode61 tokenization (avoiding syntax errors on punctuation).
func buildFTSQuery(raw string) string {
	var tokens []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}
	for _, r := range raw {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	if len(tokens) == 0 {
		return ""
	}
	parts := make([]string, len(tokens))
	for i, tok := range tokens {
		parts[i] = `"` + strings.ReplaceAll(tok, `"`, `""`) + `"*`
	}
	return strings.Join(parts, " ")
}

// Search performs fast FTS5 BM25 search (or filtered recency listing when Query is empty)
// over active (non-deleted) memories.
func (s *Store) Search(ctx context.Context, opts SearchOpts) ([]Memory, error) {
	limit := opts.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 200 {
		limit = 200
	}

	var where []string
	var args []any
	where = append(where, "m.deleted_at_ns = 0")

	if scope := strings.TrimSpace(opts.Scope); scope != "" {
		where = append(where, "m.scope = ?")
		args = append(args, scope)
	}
	if kind := strings.TrimSpace(opts.Kind); kind != "" {
		where = append(where, "m.kind = ?")
		args = append(args, kind)
	}
	if entityID := strings.TrimSpace(opts.EntityID); entityID != "" {
		where = append(where, "m.entity_id = ?")
		args = append(args, entityID)
	}

	tagFilter := strings.TrimSpace(opts.Tag)
	queryLimit := limit
	if tagFilter != "" {
		// Fetch extra candidates before exact JSON-tag filtering.
		queryLimit = limit * 5
		if queryLimit < 100 {
			queryLimit = 100
		}
	}

	ftsQuery := buildFTSQuery(opts.Query)
	var sqlStmt string
	if ftsQuery != "" {
		where = append([]string{"memories_fts MATCH ?"}, where...)
		args = append([]any{ftsQuery}, args...)
		args = append(args, queryLimit)
		sqlStmt = fmt.Sprintf(`
			SELECT m.id, m.entity_id, COALESCE(e.name, ''), m.scope, m.kind, m.content, m.tags,
			       m.updated_at_ns, m.origin_node, m.deleted_at_ns, bm25(memories_fts) AS rank
			FROM memories_fts
			JOIN memories m ON m.id = memories_fts.memory_id
			LEFT JOIN entities e ON e.id = m.entity_id AND e.deleted_at_ns = 0
			WHERE %s
			ORDER BY rank ASC, m.updated_at_ns DESC, m.id ASC
			LIMIT ?
		`, strings.Join(where, " AND "))
	} else if strings.TrimSpace(opts.Query) != "" {
		// Query contained only punctuation with no searchable tokens.
		return []Memory{}, nil
	} else {
		args = append(args, queryLimit)
		sqlStmt = fmt.Sprintf(`
			SELECT m.id, m.entity_id, COALESCE(e.name, ''), m.scope, m.kind, m.content, m.tags,
			       m.updated_at_ns, m.origin_node, m.deleted_at_ns, 0.0 AS rank
			FROM memories m
			LEFT JOIN entities e ON e.id = m.entity_id AND e.deleted_at_ns = 0
			WHERE %s
			ORDER BY m.updated_at_ns DESC, m.id ASC
			LIMIT ?
		`, strings.Join(where, " AND "))
	}

	rows, err := s.db.QueryContext(ctx, sqlStmt, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Memory, 0)
	for rows.Next() {
		var m Memory
		var tagsRaw string
		if err := rows.Scan(
			&m.ID, &m.EntityID, &m.EntityName, &m.Scope, &m.Kind, &m.Content, &tagsRaw,
			&m.UpdatedAtNs, &m.OriginNode, &m.DeletedAtNs, &m.Rank,
		); err != nil {
			return nil, err
		}
		m.Tags = decodeTags(tagsRaw)
		if tagFilter != "" && !hasTag(m.Tags, tagFilter) {
			continue
		}
		out = append(out, m)
		if len(out) >= limit {
			break
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func hasTag(tags []string, want string) bool {
	for _, t := range tags {
		if strings.EqualFold(t, want) {
			return true
		}
	}
	return false
}

// Summary builds a compact active summary for a scope (defaults to "global"),
// suitable for injecting into SessionStart hooks.
func (s *Store) Summary(ctx context.Context, scope string) (SummaryResult, error) {
	scope = strings.TrimSpace(scope)
	if scope == "" {
		scope = DefaultScope
	}
	mems, err := s.Search(ctx, SearchOpts{Scope: scope, Limit: 50})
	if err != nil {
		return SummaryResult{}, err
	}

	entitySet := make(map[string]bool)
	for _, m := range mems {
		if m.EntityID != "" {
			entitySet[m.EntityID] = true
		}
	}

	entities, err := s.listActiveEntities(ctx)
	if err != nil {
		return SummaryResult{}, err
	}
	relations, err := s.listActiveRelations(ctx)
	if err != nil {
		return SummaryResult{}, err
	}

	var scopedEntities []Entity
	var scopedRelations []Relation
	if scope == DefaultScope {
		scopedEntities = entities
		scopedRelations = relations
	} else {
		for _, e := range entities {
			if entitySet[e.ID] {
				scopedEntities = append(scopedEntities, e)
			}
		}
		for _, r := range relations {
			if entitySet[r.FromEntity] || entitySet[r.ToEntity] {
				scopedRelations = append(scopedRelations, r)
			}
		}
	}

	var md strings.Builder
	md.WriteString(fmt.Sprintf("## Shared Memory Summary (`%s`)\n\n", scope))
	if len(mems) == 0 {
		md.WriteString("_No active memories in this scope._\n")
	} else {
		for _, m := range mems {
			tagStr := ""
			if len(m.Tags) > 0 {
				tagStr = " [" + strings.Join(m.Tags, ", ") + "]"
			}
			entStr := ""
			if m.EntityName != "" {
				entStr = " (" + m.EntityName + ")"
			}
			md.WriteString(fmt.Sprintf("- **[%s]%s:** %s%s\n", m.Kind, entStr, m.Content, tagStr))
		}
	}
	if len(scopedRelations) > 0 {
		nameByID := make(map[string]string, len(entities))
		for _, e := range entities {
			nameByID[e.ID] = e.Name
		}
		md.WriteString("\n### Relations\n")
		for _, r := range scopedRelations {
			from := nameByID[r.FromEntity]
			if from == "" {
				from = r.FromEntity
			}
			to := nameByID[r.ToEntity]
			if to == "" {
				to = r.ToEntity
			}
			md.WriteString(fmt.Sprintf("- %s — `%s` → %s\n", from, r.RelationType, to))
		}
	}

	return SummaryResult{
		Scope:     scope,
		Memories:  mems,
		Entities:  scopedEntities,
		Relations: scopedRelations,
		Markdown:  md.String(),
	}, nil
}

// Stats returns counts, scopes, journal mode, max timestamp, and sync peer state.
func (s *Store) Stats(ctx context.Context) (Stats, error) {
	st := Stats{
		Scopes: make(map[string]int),
	}
	_ = s.db.QueryRowContext(ctx, `PRAGMA journal_mode;`).Scan(&st.JournalMode)

	countPair := func(table string) (active, deleted int, maxNs int64, err error) {
		err = s.db.QueryRowContext(ctx, fmt.Sprintf(`
			SELECT
				COALESCE(SUM(CASE WHEN deleted_at_ns = 0 THEN 1 ELSE 0 END), 0),
				COALESCE(SUM(CASE WHEN deleted_at_ns != 0 THEN 1 ELSE 0 END), 0),
				COALESCE(MAX(updated_at_ns), 0)
			FROM %s
		`, table)).Scan(&active, &deleted, &maxNs)
		return
	}

	var maxE, maxM, maxR int64
	var err error
	if st.EntitiesActive, st.EntitiesDeleted, maxE, err = countPair("entities"); err != nil {
		return st, err
	}
	if st.MemoriesActive, st.MemoriesDeleted, maxM, err = countPair("memories"); err != nil {
		return st, err
	}
	if st.RelationsActive, st.RelationsDeleted, maxR, err = countPair("relations"); err != nil {
		return st, err
	}
	st.MaxUpdatedAtNs = max(maxE, max(maxM, maxR))

	rows, err := s.db.QueryContext(ctx, `
		SELECT scope, COUNT(*) FROM memories WHERE deleted_at_ns = 0 GROUP BY scope ORDER BY scope ASC
	`)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var scope string
		var cnt int
		if err := rows.Scan(&scope, &cnt); err != nil {
			return st, err
		}
		st.Scopes[scope] = cnt
	}
	if err := rows.Err(); err != nil {
		return st, err
	}

	peers, err := s.ListSyncPeers(ctx)
	if err != nil {
		return st, err
	}
	st.SyncPeers = peers
	return st, nil
}

// UpsertSyncPeer records sync cursor progress for a remote peer node.
func (s *Store) UpsertSyncPeer(ctx context.Context, p SyncPeer) error {
	p.PeerNode = strings.TrimSpace(p.PeerNode)
	if p.PeerNode == "" {
		return fmt.Errorf("%w: peer_node is required", ErrInvalid)
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sync_peers (peer_node, last_pulled_ns, last_pushed_ns, last_sync_at, last_error)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(peer_node) DO UPDATE SET
			last_pulled_ns = excluded.last_pulled_ns,
			last_pushed_ns = excluded.last_pushed_ns,
			last_sync_at = excluded.last_sync_at,
			last_error = excluded.last_error
	`, p.PeerNode, p.LastPulledNs, p.LastPushedNs, p.LastSyncAt, p.LastError)
	return err
}

// GetSyncPeer fetches sync cursor state for a peer node.
func (s *Store) GetSyncPeer(ctx context.Context, peerNode string) (SyncPeer, error) {
	var p SyncPeer
	err := s.db.QueryRowContext(ctx, `
		SELECT peer_node, last_pulled_ns, last_pushed_ns, last_sync_at, last_error
		FROM sync_peers WHERE peer_node = ?
	`, strings.TrimSpace(peerNode)).Scan(&p.PeerNode, &p.LastPulledNs, &p.LastPushedNs, &p.LastSyncAt, &p.LastError)
	if errors.Is(err, sql.ErrNoRows) {
		return SyncPeer{}, ErrNotFound
	}
	return p, err
}

// ListSyncPeers lists all persisted peer sync cursors ordered by peer_node.
func (s *Store) ListSyncPeers(ctx context.Context) ([]SyncPeer, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT peer_node, last_pulled_ns, last_pushed_ns, last_sync_at, last_error
		FROM sync_peers ORDER BY peer_node ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]SyncPeer, 0)
	for rows.Next() {
		var p SyncPeer
		if err := rows.Scan(&p.PeerNode, &p.LastPulledNs, &p.LastPushedNs, &p.LastSyncAt, &p.LastError); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) listActiveEntities(ctx context.Context) ([]Entity, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, type, updated_at_ns, origin_node, deleted_at_ns
		FROM entities
		WHERE deleted_at_ns = 0
		ORDER BY type ASC, name ASC, id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Entity, 0)
	for rows.Next() {
		var e Entity
		if err := rows.Scan(&e.ID, &e.Name, &e.Type, &e.UpdatedAtNs, &e.OriginNode, &e.DeletedAtNs); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) listActiveMemories(ctx context.Context) ([]Memory, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT m.id, m.entity_id, COALESCE(e.name, ''), m.scope, m.kind, m.content, m.tags,
		       m.updated_at_ns, m.origin_node, m.deleted_at_ns
		FROM memories m
		LEFT JOIN entities e ON e.id = m.entity_id AND e.deleted_at_ns = 0
		WHERE m.deleted_at_ns = 0
		ORDER BY m.scope ASC, m.kind ASC, m.updated_at_ns DESC, m.id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Memory, 0)
	for rows.Next() {
		var m Memory
		var tagsRaw string
		if err := rows.Scan(
			&m.ID, &m.EntityID, &m.EntityName, &m.Scope, &m.Kind, &m.Content, &tagsRaw,
			&m.UpdatedAtNs, &m.OriginNode, &m.DeletedAtNs,
		); err != nil {
			return nil, err
		}
		m.Tags = decodeTags(tagsRaw)
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) listActiveRelations(ctx context.Context) ([]Relation, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, from_entity, relation_type, to_entity, updated_at_ns, origin_node, deleted_at_ns
		FROM relations
		WHERE deleted_at_ns = 0
		ORDER BY from_entity ASC, relation_type ASC, to_entity ASC, id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Relation, 0)
	for rows.Next() {
		var r Relation
		if err := rows.Scan(&r.ID, &r.FromEntity, &r.RelationType, &r.ToEntity, &r.UpdatedAtNs, &r.OriginNode, &r.DeletedAtNs); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
