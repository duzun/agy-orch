package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/duzun/agy-orch/internal/memory"
)

func (s *Server) SetMemory(m *memory.Manager) {
	s.mem = m
}

func (s *Server) requireMemory(w http.ResponseWriter) *memory.Manager {
	if s.mem == nil || s.mem.Store() == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "memory store not enabled"})
		return nil
	}
	return s.mem
}

// POST /v1/memory/sync (mTLS peer endpoint)
func (s *Server) handlePeerMemorySync(w http.ResponseWriter, r *http.Request) {
	mem := s.requireMemory(w)
	if mem == nil {
		return
	}
	peerCN := peerCNFromCtx(r.Context())
	var req memory.SyncRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid sync json: " + err.Error()})
		return
	}
	resp, err := mem.HandleIncomingSync(r.Context(), peerCN, req)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// GET /api/memory/search?q=...&scope=...&entity=...&kind=...&tag=...&limit=...
func (s *Server) handleMemorySearch(w http.ResponseWriter, r *http.Request) {
	mem := s.requireMemory(w)
	if mem == nil {
		return
	}
	q := r.URL.Query()
	opts := memory.SearchOpts{
		Query: strings.TrimSpace(q.Get("q")),
		Scope: strings.TrimSpace(q.Get("scope")),
		Kind:  strings.TrimSpace(q.Get("kind")),
		Tag:   strings.TrimSpace(q.Get("tag")),
	}
	if opts.Query == "" {
		opts.Query = strings.TrimSpace(q.Get("query"))
	}
	if limStr := strings.TrimSpace(q.Get("limit")); limStr != "" {
		if n, err := strconv.Atoi(limStr); err == nil && n > 0 {
			opts.Limit = n
		}
	}
	if entParam := strings.TrimSpace(q.Get("entity")); entParam != "" {
		ent, err := mem.Store().FindEntityByNameOrID(r.Context(), entParam)
		if err != nil {
			if errors.Is(err, memory.ErrNotFound) {
				writeJSON(w, http.StatusOK, map[string]any{
					"node_id": s.bundle.Node.NodeID,
					"count":   0,
					"results": []memory.Memory{},
				})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		opts.EntityID = ent.ID
	}

	results, err := mem.Store().Search(r.Context(), opts)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id": s.bundle.Node.NodeID,
		"count":   len(results),
		"results": results,
	})
}

// GET /api/memory/summary?scope=...&max_items=...
func (s *Server) handleMemorySummary(w http.ResponseWriter, r *http.Request) {
	mem := s.requireMemory(w)
	if mem == nil {
		return
	}
	q := r.URL.Query()
	scope := strings.TrimSpace(q.Get("scope"))
	sum, err := mem.Store().Summary(r.Context(), scope)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if maxStr := strings.TrimSpace(q.Get("max_items")); maxStr != "" {
		if n, err := strconv.Atoi(maxStr); err == nil && n > 0 && len(sum.Memories) > n {
			sum.Memories = sum.Memories[:n]
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id": s.bundle.Node.NodeID,
		"summary": sum,
	})
}

// GET /api/memory/status
func (s *Server) handleMemoryStatus(w http.ResponseWriter, r *http.Request) {
	mem := s.requireMemory(w)
	if mem == nil {
		return
	}
	stats, err := mem.Store().Stats(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	cfg := mem.Config()
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":    s.bundle.Node.NodeID,
		"enabled":    cfg.IsEnabled(),
		"db_path":    cfg.DBPath,
		"export_dir": cfg.ExportDir,
		"stats":      stats,
		"peers":      stats.SyncPeers,
	})
}

// POST /api/memory/sync (manual sync with all enabled peers or specific peer_id)
func (s *Server) handleMemorySyncTrigger(w http.ResponseWriter, r *http.Request) {
	mem := s.requireMemory(w)
	if mem == nil {
		return
	}
	var req struct {
		PeerID string `json:"peer_id"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json: " + err.Error()})
			return
		}
	}
	var results []memory.PeerSyncResult
	if pid := strings.TrimSpace(req.PeerID); pid != "" {
		results = []memory.PeerSyncResult{mem.SyncPeer(r.Context(), pid)}
	} else {
		results = mem.SyncAllPeers(r.Context())
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id": s.bundle.Node.NodeID,
		"results": results,
	})
}

// POST /api/memory/put
func (s *Server) handleMemoryPut(w http.ResponseWriter, r *http.Request) {
	mem := s.requireMemory(w)
	if mem == nil {
		return
	}
	var req struct {
		ID         string   `json:"id"`
		Content    string   `json:"content"`
		Kind       string   `json:"kind"`
		Scope      string   `json:"scope"`
		Entity     string   `json:"entity"`
		EntityType string   `json:"entity_type"`
		Tags       []string `json:"tags"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json: " + err.Error()})
		return
	}

	var entityID string
	var resolvedEntity *memory.Entity
	if strings.TrimSpace(req.Entity) != "" {
		ent, err := mem.Store().ResolveOrCreateEntity(r.Context(), req.Entity, req.EntityType)
		if err != nil {
			code := http.StatusInternalServerError
			if errors.Is(err, memory.ErrInvalid) {
				code = http.StatusBadRequest
			}
			writeJSON(w, code, map[string]any{"error": err.Error()})
			return
		}
		entityID = ent.ID
		resolvedEntity = &ent
	}

	saved, err := mem.Store().PutMemory(r.Context(), memory.Memory{
		ID:       req.ID,
		EntityID: entityID,
		Scope:    req.Scope,
		Kind:     req.Kind,
		Content:  req.Content,
		Tags:     req.Tags,
	})
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, memory.ErrInvalid) {
			code = http.StatusBadRequest
		}
		writeJSON(w, code, map[string]any{"error": err.Error()})
		return
	}
	mem.NotifyLocalWrite()

	resp := map[string]any{
		"node_id": s.bundle.Node.NodeID,
		"memory":  saved,
	}
	if resolvedEntity != nil {
		resp["entity"] = resolvedEntity
	}
	writeJSON(w, http.StatusOK, resp)
}

// POST /api/memory/relate
func (s *Server) handleMemoryRelate(w http.ResponseWriter, r *http.Request) {
	mem := s.requireMemory(w)
	if mem == nil {
		return
	}
	var req struct {
		FromEntity     string `json:"from_entity"`
		FromEntityType string `json:"from_entity_type"`
		RelationType   string `json:"relation_type"`
		ToEntity       string `json:"to_entity"`
		ToEntityType   string `json:"to_entity_type"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json: " + err.Error()})
		return
	}
	if strings.TrimSpace(req.FromEntity) == "" || strings.TrimSpace(req.RelationType) == "" || strings.TrimSpace(req.ToEntity) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "from_entity, relation_type, and to_entity are required"})
		return
	}
	fromEnt, err := mem.Store().ResolveOrCreateEntity(r.Context(), req.FromEntity, req.FromEntityType)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	toEnt, err := mem.Store().ResolveOrCreateEntity(r.Context(), req.ToEntity, req.ToEntityType)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	rel, err := mem.Store().PutRelation(r.Context(), memory.Relation{
		FromEntity:   fromEnt.ID,
		RelationType: req.RelationType,
		ToEntity:     toEnt.ID,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	mem.NotifyLocalWrite()

	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":     s.bundle.Node.NodeID,
		"relation":    rel,
		"from_entity": fromEnt,
		"to_entity":   toEnt,
	})
}

// POST /api/memory/delete and DELETE /api/memory/{id}
func (s *Server) handleMemoryDelete(w http.ResponseWriter, r *http.Request) {
	mem := s.requireMemory(w)
	if mem == nil {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	kind := strings.TrimSpace(r.URL.Query().Get("type"))
	if id == "" {
		var req struct {
			ID   string `json:"id"`
			Type string `json:"type"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json: " + err.Error()})
			return
		}
		id = strings.TrimSpace(req.ID)
		if kind == "" {
			kind = strings.TrimSpace(req.Type)
		}
	}
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "id is required"})
		return
	}

	var err error
	switch strings.ToLower(kind) {
	case "entity":
		err = mem.Store().DeleteEntity(r.Context(), id)
	case "relation":
		err = mem.Store().DeleteRelation(r.Context(), id)
	default:
		err = mem.Store().DeleteMemory(r.Context(), id)
	}
	if err != nil {
		if errors.Is(err, memory.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	mem.NotifyLocalWrite()

	writeJSON(w, http.StatusOK, map[string]any{
		"node_id": s.bundle.Node.NodeID,
		"deleted": true,
		"id":      id,
	})
}
