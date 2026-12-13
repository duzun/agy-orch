package memory

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// Delta carries CRDT LWW-Element-Set rows (including tombstones) updated after SinceNs.
type Delta struct {
	OriginNode string     `json:"origin_node,omitempty"`
	SinceNs    int64      `json:"since_ns"`
	MaxNs      int64      `json:"max_ns"`
	Entities   []Entity   `json:"entities"`
	Memories   []Memory   `json:"memories"`
	Relations  []Relation `json:"relations"`
}

// MergeResult summarizes the deterministic outcome of ApplyDelta.
type MergeResult struct {
	EntitiesApplied  int   `json:"entities_applied"`
	EntitiesSkipped  int   `json:"entities_skipped"`
	MemoriesApplied  int   `json:"memories_applied"`
	MemoriesSkipped  int   `json:"memories_skipped"`
	RelationsApplied int   `json:"relations_applied"`
	RelationsSkipped int   `json:"relations_skipped"`
	MaxNs            int64 `json:"max_ns"`
}

// lwwWins implements deterministic LWW-Element-Set conflict resolution:
// incoming wins strictly on higher updated_at_ns, or on equal updated_at_ns
// with lexicographically greater origin_node.
func lwwWins(inUpdatedNs int64, inOrigin string, localUpdatedNs int64, localOrigin string) bool {
	if inUpdatedNs != localUpdatedNs {
		return inUpdatedNs > localUpdatedNs
	}
	return inOrigin > localOrigin
}

func (s *Store) observeTimestampNs(ts int64) {
	if ts <= 0 {
		return
	}
	s.clockMu.Lock()
	if ts > s.lastLocalNs {
		s.lastLocalNs = ts
	}
	s.clockMu.Unlock()
}

// ExportDelta returns all entities, memories, and relations (including tombstones)
// with updated_at_ns > sinceNs, ordered deterministically, along with max_ns.
func (s *Store) ExportDelta(ctx context.Context, sinceNs int64) (Delta, error) {
	delta := Delta{
		OriginNode: s.nodeID,
		SinceNs:    sinceNs,
		MaxNs:      sinceNs,
		Entities:   make([]Entity, 0),
		Memories:   make([]Memory, 0),
		Relations:  make([]Relation, 0),
	}

	// Use a read transaction for a consistent snapshot across all three tables.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return Delta{}, err
	}
	defer func() { _ = tx.Rollback() }()

	eRows, err := tx.QueryContext(ctx, `
		SELECT id, name, type, updated_at_ns, origin_node, deleted_at_ns
		FROM entities
		WHERE updated_at_ns > ?
		ORDER BY updated_at_ns ASC, id ASC
	`, sinceNs)
	if err != nil {
		return Delta{}, err
	}
	for eRows.Next() {
		var e Entity
		if err := eRows.Scan(&e.ID, &e.Name, &e.Type, &e.UpdatedAtNs, &e.OriginNode, &e.DeletedAtNs); err != nil {
			_ = eRows.Close()
			return Delta{}, err
		}
		if e.UpdatedAtNs > delta.MaxNs {
			delta.MaxNs = e.UpdatedAtNs
		}
		delta.Entities = append(delta.Entities, e)
	}
	if err := eRows.Err(); err != nil {
		_ = eRows.Close()
		return Delta{}, err
	}
	_ = eRows.Close()

	mRows, err := tx.QueryContext(ctx, `
		SELECT id, entity_id, scope, kind, content, tags, updated_at_ns, origin_node, deleted_at_ns
		FROM memories
		WHERE updated_at_ns > ?
		ORDER BY updated_at_ns ASC, id ASC
	`, sinceNs)
	if err != nil {
		return Delta{}, err
	}
	for mRows.Next() {
		var m Memory
		var tagsRaw string
		if err := mRows.Scan(
			&m.ID, &m.EntityID, &m.Scope, &m.Kind, &m.Content, &tagsRaw,
			&m.UpdatedAtNs, &m.OriginNode, &m.DeletedAtNs,
		); err != nil {
			_ = mRows.Close()
			return Delta{}, err
		}
		m.Tags = decodeTags(tagsRaw)
		if m.UpdatedAtNs > delta.MaxNs {
			delta.MaxNs = m.UpdatedAtNs
		}
		delta.Memories = append(delta.Memories, m)
	}
	if err := mRows.Err(); err != nil {
		_ = mRows.Close()
		return Delta{}, err
	}
	_ = mRows.Close()

	rRows, err := tx.QueryContext(ctx, `
		SELECT id, from_entity, relation_type, to_entity, updated_at_ns, origin_node, deleted_at_ns
		FROM relations
		WHERE updated_at_ns > ?
		ORDER BY updated_at_ns ASC, id ASC
	`, sinceNs)
	if err != nil {
		return Delta{}, err
	}
	for rRows.Next() {
		var r Relation
		if err := rRows.Scan(
			&r.ID, &r.FromEntity, &r.RelationType, &r.ToEntity,
			&r.UpdatedAtNs, &r.OriginNode, &r.DeletedAtNs,
		); err != nil {
			_ = rRows.Close()
			return Delta{}, err
		}
		if r.UpdatedAtNs > delta.MaxNs {
			delta.MaxNs = r.UpdatedAtNs
		}
		delta.Relations = append(delta.Relations, r)
	}
	if err := rRows.Err(); err != nil {
		_ = rRows.Close()
		return Delta{}, err
	}
	_ = rRows.Close()

	return delta, nil
}

// ApplyDelta transactionally merges incoming CRDT rows using LWW-Element-Set rules
// and updates the FTS5 index for all affected active/tombstoned memories.
func (s *Store) ApplyDelta(ctx context.Context, delta Delta) (MergeResult, error) {
	var res MergeResult
	res.MaxNs = delta.MaxNs

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MergeResult{}, err
	}
	defer func() { _ = tx.Rollback() }()

	appliedEntities := make(map[string]bool)
	appliedMemories := make(map[string]bool)

	for _, e := range delta.Entities {
		id := strings.TrimSpace(e.ID)
		if id == "" || e.UpdatedAtNs <= 0 {
			res.EntitiesSkipped++
			continue
		}
		e.ID = id
		if e.UpdatedAtNs > res.MaxNs {
			res.MaxNs = e.UpdatedAtNs
		}

		var localUpdated int64
		var localOrigin string
		err := tx.QueryRowContext(ctx, `SELECT updated_at_ns, origin_node FROM entities WHERE id = ?`, id).Scan(&localUpdated, &localOrigin)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return MergeResult{}, err
		}
		if err == nil && !lwwWins(e.UpdatedAtNs, e.OriginNode, localUpdated, localOrigin) {
			res.EntitiesSkipped++
			continue
		}

		_, err = tx.ExecContext(ctx, `
			INSERT INTO entities (id, name, type, updated_at_ns, origin_node, deleted_at_ns)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				name = excluded.name,
				type = excluded.type,
				updated_at_ns = excluded.updated_at_ns,
				origin_node = excluded.origin_node,
				deleted_at_ns = excluded.deleted_at_ns
		`, e.ID, e.Name, e.Type, e.UpdatedAtNs, e.OriginNode, e.DeletedAtNs)
		if err != nil {
			return MergeResult{}, err
		}
		res.EntitiesApplied++
		appliedEntities[e.ID] = true
	}

	for _, m := range delta.Memories {
		id := strings.TrimSpace(m.ID)
		if id == "" || m.UpdatedAtNs <= 0 {
			res.MemoriesSkipped++
			continue
		}
		m.ID = id
		if strings.TrimSpace(m.Scope) == "" {
			m.Scope = DefaultScope
		}
		if strings.TrimSpace(m.Kind) == "" {
			m.Kind = DefaultKind
		}
		if m.UpdatedAtNs > res.MaxNs {
			res.MaxNs = m.UpdatedAtNs
		}

		var localUpdated int64
		var localOrigin string
		err := tx.QueryRowContext(ctx, `SELECT updated_at_ns, origin_node FROM memories WHERE id = ?`, id).Scan(&localUpdated, &localOrigin)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return MergeResult{}, err
		}
		if err == nil && !lwwWins(m.UpdatedAtNs, m.OriginNode, localUpdated, localOrigin) {
			res.MemoriesSkipped++
			continue
		}

		tagsJSON := encodeTags(m.Tags)
		_, err = tx.ExecContext(ctx, `
			INSERT INTO memories (id, entity_id, scope, kind, content, tags, updated_at_ns, origin_node, deleted_at_ns)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				entity_id = excluded.entity_id,
				scope = excluded.scope,
				kind = excluded.kind,
				content = excluded.content,
				tags = excluded.tags,
				updated_at_ns = excluded.updated_at_ns,
				origin_node = excluded.origin_node,
				deleted_at_ns = excluded.deleted_at_ns
		`, m.ID, m.EntityID, m.Scope, m.Kind, m.Content, tagsJSON, m.UpdatedAtNs, m.OriginNode, m.DeletedAtNs)
		if err != nil {
			return MergeResult{}, err
		}
		res.MemoriesApplied++
		appliedMemories[m.ID] = true
	}

	for _, r := range delta.Relations {
		id := strings.TrimSpace(r.ID)
		if id == "" || r.UpdatedAtNs <= 0 {
			res.RelationsSkipped++
			continue
		}
		r.ID = id
		if r.UpdatedAtNs > res.MaxNs {
			res.MaxNs = r.UpdatedAtNs
		}

		var localUpdated int64
		var localOrigin string
		err := tx.QueryRowContext(ctx, `SELECT updated_at_ns, origin_node FROM relations WHERE id = ?`, id).Scan(&localUpdated, &localOrigin)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return MergeResult{}, err
		}
		if err == nil && !lwwWins(r.UpdatedAtNs, r.OriginNode, localUpdated, localOrigin) {
			res.RelationsSkipped++
			continue
		}

		_, err = tx.ExecContext(ctx, `
			INSERT INTO relations (id, from_entity, relation_type, to_entity, updated_at_ns, origin_node, deleted_at_ns)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				from_entity = excluded.from_entity,
				relation_type = excluded.relation_type,
				to_entity = excluded.to_entity,
				updated_at_ns = excluded.updated_at_ns,
				origin_node = excluded.origin_node,
				deleted_at_ns = excluded.deleted_at_ns
		`, r.ID, r.FromEntity, r.RelationType, r.ToEntity, r.UpdatedAtNs, r.OriginNode, r.DeletedAtNs)
		if err != nil {
			return MergeResult{}, err
		}
		res.RelationsApplied++
	}

	// Synchronize FTS5 for all directly applied memories first.
	for memID := range appliedMemories {
		if err := syncMemoryFTSTx(ctx, tx, memID); err != nil {
			return MergeResult{}, err
		}
	}
	// Refresh FTS5 for any existing memories whose linked entity changed.
	for entID := range appliedEntities {
		if err := syncEntityMemoriesFTSTx(ctx, tx, entID); err != nil {
			return MergeResult{}, err
		}
	}

	if err := tx.Commit(); err != nil {
		return MergeResult{}, err
	}
	s.observeTimestampNs(res.MaxNs)
	return res, nil
}
