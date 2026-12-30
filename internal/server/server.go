package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/duzun/agy-orch/internal/config"
	"github.com/duzun/agy-orch/internal/memory"
	"github.com/duzun/agy-orch/internal/peer"
	"github.com/duzun/agy-orch/internal/policy"
	"github.com/duzun/agy-orch/internal/profiler"
	"github.com/duzun/agy-orch/internal/registry"
	"github.com/duzun/agy-orch/internal/remotecontrol"
	"github.com/duzun/agy-orch/internal/state"
	"github.com/duzun/agy-orch/internal/telegram"
	"github.com/duzun/agy-orch/internal/ui"
	"github.com/duzun/agy-orch/internal/worker"
)

type ctxKey string

const ctxKeyPeerCN ctxKey = "peer_cn"

type Server struct {
	bundle        *config.Bundle
	store         *state.Store
	policy        *policy.Engine
	registry      *registry.Registry
	workers       *worker.Manager
	peerClient    *peer.Client
	rc            *remotecontrol.Watchdog
	mem           *memory.Manager
	tg            *telegram.Bridge
	peerListeners *PeerListenerManager
	startedAt     time.Time
	rootMux       *http.ServeMux
	localMux      *http.ServeMux
	peerMux       *http.ServeMux
	watchMu       sync.Mutex
	watchedTasks  map[string]struct{}
}

// ConfigurePolicy applies relay, coordinator conversation, and per-peer authorization rules from bundle onto pol.
func ConfigurePolicy(pol *policy.Engine, bundle *config.Bundle) {
	if pol == nil || bundle == nil {
		return
	}
	pol.SetRelayPolicy(bundle.Node.AllowPeerRelay)
	pol.SetCoordinatorConversations(bundle.Node.CoordinatorConversations)
	peerPols := make(map[string]policy.PeerPolicy, len(bundle.Peers.Peers))
	for _, p := range bundle.Peers.Peers {
		caps := make(map[string]bool, len(p.AllowedCapabilities))
		for _, c := range p.AllowedCapabilities {
			if s := strings.TrimSpace(c); s != "" {
				caps[s] = true
			}
		}
		convs := make(map[string]bool, len(p.AllowedConversations))
		for _, cid := range p.AllowedConversations {
			if s := strings.TrimSpace(cid); s != "" {
				convs[s] = true
			}
		}
		peerPols[p.NodeID] = policy.PeerPolicy{
			Enabled:              p.Enabled,
			AllowRelay:           p.AllowRelay,
			AllowLocalOnly:       p.AllowLocalOnly,
			AllowedCapabilities:  caps,
			AllowedPaths:         p.AllowedPaths,
			AllowedConversations: convs,
		}
	}
	pol.SetPeerPolicies(peerPols)
}

func New(bundle *config.Bundle, store *state.Store, pol *policy.Engine, reg *registry.Registry, mgr *worker.Manager, pc *peer.Client) *Server {
	ConfigurePolicy(pol, bundle)
	if store != nil && bundle != nil && len(bundle.Node.CoordinatorConversations) > 0 {
		_, _ = store.NormalizeCoordinatorSessionsOwner(bundle.Node.CoordinatorConversations)
	}
	s := &Server{
		bundle:       bundle,
		store:        store,
		policy:       pol,
		registry:     reg,
		workers:      mgr,
		peerClient:   pc,
		startedAt:    time.Now(),
		rootMux:      http.NewServeMux(),
		localMux:     http.NewServeMux(),
		peerMux:      http.NewServeMux(),
		watchedTasks: make(map[string]struct{}),
	}
	s.routes()
	return s
}

func (s *Server) SetRemoteControl(rc *remotecontrol.Watchdog) {
	s.rc = rc
}

func (s *Server) SetTelegram(tg *telegram.Bridge) {
	s.tg = tg
}

func (s *Server) SetPeerListenerManager(m *PeerListenerManager) {
	s.peerListeners = m
}

func (s *Server) Handler() http.Handler {
	return s.rootMux
}

func (s *Server) PeerHandler() http.Handler {
	return s.peerAuthMiddleware(s.peerMux)
}

func ValidateLoopbackListen(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing non-loopback listen address %q for local API", addr)
	}
	return nil
}

// ValidatePeerListenAddrs parses comma-separated peer_listen addresses and enforces
// that every address binds to an explicit, non-wildcard IP address.
func ValidatePeerListenAddrs(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		addr := strings.TrimSpace(p)
		if addr == "" {
			continue
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid peer_listen address %q: %w", addr, err)
		}
		if host == "" || host == "*" || port == "" {
			return nil, fmt.Errorf("refusing wildcard peer_listen address %q", addr)
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return nil, fmt.Errorf("peer_listen host %q must be an explicit IP address", host)
		}
		if ip.IsUnspecified() {
			return nil, fmt.Errorf("refusing unspecified/wildcard IP in peer_listen %q", addr)
		}
		out = append(out, addr)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("peer_listen contains no valid addresses")
	}
	return out, nil
}

func (s *Server) routes() {
	// Local loopback API (Bearer token auth)
	s.localMux.HandleFunc("GET /v1/health", s.handleHealth)
	s.localMux.HandleFunc("GET /v1/capabilities", s.handleCapabilities)
	s.localMux.HandleFunc("GET /v1/sessions", s.handleSessions)
	s.localMux.HandleFunc("GET /v1/sessions/profile", s.handleSessionsProfile)
	s.localMux.HandleFunc("GET /v1/sessions/{id}/profile", s.handleSessionProfile)
	s.localMux.HandleFunc("POST /v1/tasks", s.handleTaskSubmit)
	s.localMux.HandleFunc("GET /v1/tasks", s.handleTaskList)
	s.localMux.HandleFunc("GET /v1/tasks/{id}", s.handleTaskGet)
	s.localMux.HandleFunc("POST /v1/tasks/{id}/approve", s.handleTaskApprove)
	s.localMux.HandleFunc("POST /v1/tasks/{id}/cancel", s.handleTaskCancel)
	s.localMux.HandleFunc("POST /v1/tasks/{id}/context", s.handleTaskContext)
	s.localMux.HandleFunc("GET /v1/events", s.handleEvents)
	s.localMux.HandleFunc("GET /v1/events/stream", s.handleEventStream)
	s.localMux.HandleFunc("POST /v1/stop-all", s.handleStopAll)
	s.localMux.HandleFunc("GET /v1/audit", s.handleAudit)
	s.localMux.HandleFunc("GET /v1/peers", s.handlePeers)
	s.localMux.HandleFunc("GET /v1/peers/{id}/capabilities", s.handlePeerCapabilities)
	s.localMux.HandleFunc("GET /v1/remote-control", s.handleRemoteControlStatus)
	s.localMux.HandleFunc("POST /v1/remote-control/restart", s.handleRemoteControlRestart)
	s.localMux.HandleFunc("GET /v1/remote-control/wake", s.handleRemoteControlWakeStatus)
	s.localMux.HandleFunc("POST /v1/remote-control/wake", s.handleRemoteControlWake)
	s.localMux.HandleFunc("POST /v1/remote-control/standby", s.handleRemoteControlStandby)
	s.localMux.HandleFunc("GET /v1/peers/{id}/remote-control", s.handlePeerRemoteControlStatus)
	s.localMux.HandleFunc("POST /v1/peers/{id}/remote-control/restart", s.handlePeerRemoteControlRestart)
	s.localMux.HandleFunc("POST /v1/peers/{id}/remote-control/wake", s.handlePeerRemoteControlWake)
	// Local Shared Memory API (Bearer-protected, loopback-only)
	s.localMux.HandleFunc("GET /api/memory/search", s.handleMemorySearch)
	s.localMux.HandleFunc("GET /api/memory/summary", s.handleMemorySummary)
	s.localMux.HandleFunc("GET /api/memory/status", s.handleMemoryStatus)
	s.localMux.HandleFunc("POST /api/memory/sync", s.handleMemorySyncTrigger)
	s.localMux.HandleFunc("POST /api/memory/put", s.handleMemoryPut)
	s.localMux.HandleFunc("POST /api/memory/relate", s.handleMemoryRelate)
	s.localMux.HandleFunc("POST /api/memory/delete", s.handleMemoryDelete)
	s.localMux.HandleFunc("DELETE /api/memory/{id}", s.handleMemoryDelete)

	// Local loopback root mux: serve embedded static UI at /ui and /ui/ (local-only, never on peerMux),
	// while keeping all /v1/* API routes strictly behind Bearer authMiddleware.
	uiHandler := ui.Handler()
	s.rootMux.Handle("GET /ui", uiHandler)
	s.rootMux.Handle("GET /ui/", uiHandler)
	s.rootMux.Handle("/", s.authMiddleware(s.localMux))

	// Peer mTLS API (strictly scoped — NEVER exposes /ui, stop-all, approve, audit, sessions, or peers)
	s.peerMux.HandleFunc("GET /v1/health", s.handleHealth)
	s.peerMux.HandleFunc("GET /v1/capabilities", s.handleCapabilities)
	s.peerMux.HandleFunc("POST /v1/tasks", s.handleTaskSubmit)
	s.peerMux.HandleFunc("GET /v1/tasks/{id}", s.handleTaskGet)
	s.peerMux.HandleFunc("POST /v1/tasks/{id}/cancel", s.handleTaskCancel)
	s.peerMux.HandleFunc("POST /v1/tasks/{id}/context", s.handleTaskContext)
	s.peerMux.HandleFunc("GET /v1/events", s.handleEvents)
	s.peerMux.HandleFunc("GET /v1/remote-control", s.handleRemoteControlStatus)
	s.peerMux.HandleFunc("POST /v1/remote-control/restart", s.handleRemoteControlRestart)
	s.peerMux.HandleFunc("POST /v1/remote-control/wake", s.handleRemoteControlWake)
	s.peerMux.HandleFunc("POST /v1/memory/sync", s.handlePeerMemorySync)
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	expected := []byte("Bearer " + s.bundle.LocalToken)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := []byte(r.Header.Get("Authorization"))
		if len(got) != len(expected) || subtle.ConstantTimeCompare(got, expected) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) peerAuthMiddleware(next http.Handler) http.Handler {
	enabledPeers := make(map[string]bool, len(s.bundle.Peers.Peers))
	for _, p := range s.bundle.Peers.Peers {
		if p.Enabled {
			enabledPeers[p.NodeID] = true
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			_ = s.store.AppendAudit("peer", "peer.auth_rejected", r.RemoteAddr, map[string]any{"reason": "missing_client_cert"})
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "client certificate required"})
			return
		}
		cn := strings.TrimSpace(r.TLS.PeerCertificates[0].Subject.CommonName)
		if cn == "" || !enabledPeers[cn] {
			_ = s.store.AppendAudit("peer", "peer.auth_rejected", cn, map[string]any{
				"remote_addr": r.RemoteAddr,
				"reason":      "peer_cn_not_enabled",
			})
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "peer CN not authorized: " + cn})
			return
		}
		ctx := context.WithValue(r.Context(), ctxKeyPeerCN, cn)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func peerCNFromCtx(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKeyPeerCN).(string); ok {
		return v
	}
	return ""
}

func actorFromCtx(ctx context.Context) string {
	if cn := peerCNFromCtx(ctx); cn != "" {
		return "peer:" + cn
	}
	return "local"
}

func (s *Server) callerFromCtx(ctx context.Context) policy.Principal {
	if cn := peerCNFromCtx(ctx); cn != "" {
		return policy.PeerPrincipal(cn)
	}
	return policy.LocalPrincipal(s.bundle.Node.NodeID)
}

func taskAuthInfo(t *state.Task) policy.TaskAuthInfo {
	if t == nil {
		return policy.TaskAuthInfo{}
	}
	return policy.TaskAuthInfo{
		OwnerPrincipal: t.OwnerPrincipal,
		OriginNode:     t.OriginNode,
		SenderNode:     t.SenderNode,
		RecipientNode:  t.RecipientNode,
		HopChain:       t.HopChain,
	}
}

func (s *Server) canAccessTask(ctx context.Context, t *state.Task) bool {
	return s.policy.CanAccessTask(s.callerFromCtx(ctx), taskAuthInfo(t))
}

func strFromMapAny(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if str, ok := v.(string); ok && strings.TrimSpace(str) != "" {
				return str
			}
		}
	}
	return ""
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func newID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	mode, _ := s.store.JournalMode()
	resp := map[string]any{
		"status":            "ok",
		"node_id":           s.bundle.Node.NodeID,
		"role":              s.bundle.Node.Role,
		"listen":            s.bundle.Node.Listen,
		"peer_listen":       s.bundle.Node.PeerListen,
		"uptime_sec":        int(time.Since(s.startedAt).Seconds()),
		"active_workers":    s.workers.ActiveCount(),
		"worker_backend":    s.bundle.Node.WorkerBackend,
		"acp_warm_sessions": s.workers.ACPWarmCount(),
		"db_journal_mode":   mode,
	}
	if s.rc != nil {
		resp["remote_control"] = s.rc.Snapshot()
	}
	if s.bundle.Node.OpenHands.Enabled {
		// Compact summary only; never exposes API keys or secrets.
		resp["openhands"] = map[string]any{
			"enabled":  true,
			"base_url": s.bundle.Node.OpenHands.BaseURL,
		}
	}
	if s.bundle.Node.Telegram.Enabled {
		if s.tg != nil {
			resp["telegram"] = s.tg.Snapshot()
		} else {
			resp["telegram"] = telegram.Snapshot{
				Enabled:           true,
				State:             telegram.StateWaitingForToken,
				AllowedUsersCount: len(s.bundle.Node.Telegram.AllowedUserIDs),
			}
		}
	}
	if s.peerListeners != nil {
		statuses := s.peerListeners.Snapshot()
		bound := 0
		for _, st := range statuses {
			if st.State == "bound" {
				bound++
			}
		}
		resp["peer_listeners"] = statuses
		resp["peer_listeners_bound"] = bound
		resp["peer_listeners_total"] = len(statuses)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":      s.bundle.Node.NodeID,
		"capabilities": s.registry.List(),
	})
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if q := r.URL.Query().Get("limit"); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n > 0 {
			limit = n
		}
	}
	sessions, err := s.workers.ListSessions(limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":  s.bundle.Node.NodeID,
		"sessions": sessions,
	})
}

func (s *Server) sessionMetadataMap() map[string]profiler.SessionMeta {
	meta := map[string]profiler.SessionMeta{}
	if s.workers == nil {
		return meta
	}
	sessions, err := s.workers.ListSessions(200)
	if err != nil {
		return meta
	}
	for _, sess := range sessions {
		if sess.ConversationID == "" {
			continue
		}
		meta[sess.ConversationID] = profiler.SessionMeta{
			Title:     sess.Title,
			Workspace: sess.Workspace,
			Status:    sess.Status,
			UpdatedAt: sess.UpdatedAt,
		}
	}
	return meta
}

func (s *Server) handleSessionsProfile(w http.ResponseWriter, r *http.Request) {
	limit := profiler.DefaultLeaderboardLimit
	if q := strings.TrimSpace(r.URL.Query().Get("limit")); q != "" {
		n, err := strconv.Atoi(q)
		if err != nil || n <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid limit parameter"})
			return
		}
		limit = n
	}
	sortParam := strings.TrimSpace(r.URL.Query().Get("sort"))
	brainDir := profiler.BrainDirFromSummariesDB(s.bundle.Node.AgySummariesDB)

	res, err := profiler.Leaderboard(brainDir, profiler.LeaderboardOptions{
		Limit:       limit,
		Sort:        sortParam,
		SummariesDB: s.bundle.Node.AgySummariesDB,
		Metadata:    s.sessionMetadataMap(),
	})
	if err != nil {
		if errors.Is(err, profiler.ErrInvalidSort) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":        s.bundle.Node.NodeID,
		"sort":           res.Sort,
		"limit":          res.Limit,
		"total_sessions": res.TotalSessions,
		"sessions":       res.Sessions,
	})
}

func (s *Server) handleSessionProfile(w http.ResponseWriter, r *http.Request) {
	convID := r.PathValue("id")
	if err := profiler.ValidateConversationID(convID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	includeSubagents := false
	if q := strings.TrimSpace(r.URL.Query().Get("subagents")); q != "" {
		switch strings.ToLower(q) {
		case "true", "1", "yes":
			includeSubagents = true
		case "false", "0", "no":
			includeSubagents = false
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid subagents parameter: must be true or false"})
			return
		}
	}

	brainDir := profiler.BrainDirFromSummariesDB(s.bundle.Node.AgySummariesDB)
	prof, err := profiler.ProfileSession(brainDir, convID, profiler.ProfileOptions{
		IncludeSubagents: includeSubagents,
		SummariesDB:      s.bundle.Node.AgySummariesDB,
		Metadata:         s.sessionMetadataMap(),
	})
	if err != nil {
		switch {
		case errors.Is(err, profiler.ErrInvalidConversationID):
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		case errors.Is(err, profiler.ErrTranscriptNotFound):
			writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		default:
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		}
		return
	}
	writeJSON(w, http.StatusOK, prof)
}

type submitTaskRequest struct {
	IdempotencyKey       string          `json:"idempotency_key,omitempty"`
	TraceID              string          `json:"trace_id,omitempty"`
	HopChain             []string        `json:"hop_chain,omitempty"`
	MaxHops              int             `json:"max_hops,omitempty"`
	SenderNode           string          `json:"sender_node,omitempty"`
	RecipientNode        string          `json:"recipient_node,omitempty"`
	CallerConversationID string          `json:"caller_conversation_id,omitempty"`
	ConversationChain    []string        `json:"conversation_chain,omitempty"`
	ChainDepth           int             `json:"chain_depth,omitempty"`
	Capability           string          `json:"capability"`
	Description          string          `json:"description,omitempty"`
	Context              json.RawMessage `json:"context,omitempty"`
	Constraints          json.RawMessage `json:"constraints,omitempty"`
	Priority             int             `json:"priority,omitempty"`
	ReplyTo              json.RawMessage `json:"reply_to,omitempty"`
	AutoApprove          bool            `json:"auto_approve,omitempty"`
	ApprovalReason       string          `json:"approval_reason,omitempty"`
}

// mergeConversationChain merges authoritative header chain metadata (injected by orchd mcp from
// coordinator worker env) with explicit request fields without allowing a caller to strip ancestors
// or lower chain depth.
func mergeConversationChain(r *http.Request, req submitTaskRequest) ([]string, int) {
	hdrChain := config.ParseChainConversations(r.Header.Get("X-Orch-Chain-Conversations"))
	hdrDepth := config.ParseChainDepth(r.Header.Get("X-Orch-Chain-Depth"))

	seen := make(map[string]bool, len(hdrChain)+len(req.ConversationChain)+1)
	merged := make([]string, 0, len(hdrChain)+len(req.ConversationChain)+1)
	add := func(raw string) {
		cid := strings.TrimSpace(raw)
		if cid == "" || seen[cid] {
			return
		}
		seen[cid] = true
		merged = append(merged, cid)
	}
	for _, c := range hdrChain {
		add(c)
	}
	for _, c := range req.ConversationChain {
		add(c)
	}
	add(req.CallerConversationID)

	depth := hdrDepth
	if req.ChainDepth > depth {
		depth = req.ChainDepth
	}
	if len(merged) > depth {
		depth = len(merged)
	}
	return merged, depth
}

func (s *Server) handleTaskSubmit(w http.ResponseWriter, r *http.Request) {
	var req submitTaskRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json: " + err.Error()})
		return
	}
	if strings.TrimSpace(req.Capability) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "capability is required"})
		return
	}

	peerCN := peerCNFromCtx(r.Context())
	actor := actorFromCtx(r.Context())
	caller := s.callerFromCtx(r.Context())
	ownerPrincipal := caller.CanonicalID()
	originNode := s.bundle.Node.NodeID

	// Peer mTLS requests must authenticate sender_node and hop_chain provenance against client cert CN.
	if peerCN != "" {
		if req.AutoApprove {
			_ = s.store.AppendAudit(actor, "peer.auto_approve_rejected", req.Capability, map[string]any{
				"cert_cn": peerCN,
			})
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": "auto_approve is forbidden for peer requests",
			})
			return
		}
		if strings.TrimSpace(req.SenderNode) != peerCN {
			_ = s.store.AppendAudit(actor, "peer.sender_mismatch", req.Capability, map[string]any{
				"cert_cn":     peerCN,
				"sender_node": req.SenderNode,
			})
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": fmt.Sprintf("sender_node %q does not match client cert CN %q", req.SenderNode, peerCN),
			})
			return
		}
		origin, err := s.policy.ValidatePeerHopProvenance(peerCN, req.HopChain)
		if err != nil {
			_ = s.store.AppendAudit(actor, "peer.hop_provenance_mismatch", req.Capability, map[string]any{
				"cert_cn":   peerCN,
				"hop_chain": req.HopChain,
				"error":     err.Error(),
			})
			writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
			return
		}
		originNode = origin
	}

	// 1. Loop & max_hops hard-bound prevention (both node hop_chain and coordinator conversation chain)
	if err := s.policy.ValidateHops(req.HopChain, req.MaxHops); err != nil {
		_ = s.store.AppendAudit(actor, "task.rejected_loop", req.Capability, map[string]any{
			"hop_chain": req.HopChain,
			"max_hops":  req.MaxHops,
			"error":     err.Error(),
		})
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error()})
		return
	}

	chainConvs, chainDepth := mergeConversationChain(r, req)
	req.ConversationChain = chainConvs
	req.ChainDepth = chainDepth

	// Pre-extract target conversation_id from context (if present) for early loop/depth rejection
	var preTargetConvID string
	if trimmedCtx := bytes.TrimSpace(req.Context); len(trimmedCtx) > 0 && string(trimmedCtx) != "null" {
		var tmpCtx map[string]any
		if json.Unmarshal(trimmedCtx, &tmpCtx) == nil && tmpCtx != nil {
			preTargetConvID = strFromMapAny(tmpCtx, "conversation_id", "conversation")
		}
	}
	if len(chainConvs) > 0 || chainDepth > 0 {
		if err := s.policy.ValidateConversationChain(chainConvs, chainDepth, preTargetConvID, req.MaxHops); err != nil {
			_ = s.store.AppendAudit(actor, "task.rejected_chain_loop", req.Capability, map[string]any{
				"conversation_chain": chainConvs,
				"chain_depth":        chainDepth,
				"target_conv_id":     preTargetConvID,
				"max_hops":           req.MaxHops,
				"error":              err.Error(),
			})
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error()})
			return
		}
	}

	// 2. Outbound peer delegation / relay when recipient_node != self
	recipient := strings.TrimSpace(req.RecipientNode)
	if recipient != "" && recipient != s.bundle.Node.NodeID {
		if caller.IsPeer() {
			if err := s.policy.AuthorizeRelay(caller); err != nil {
				_ = s.store.AppendAudit(actor, "peer.relay_rejected", recipient, map[string]any{
					"capability": req.Capability,
					"error":      err.Error(),
				})
				writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
				return
			}
		}
		s.handleOutboundDelegation(w, r, req, actor, caller, originNode, ownerPrincipal)
		return
	}

	// 3. Local capability lookup & caller capability authorization
	capDef, ok := s.registry.Get(req.Capability)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unknown capability: " + req.Capability})
		return
	}
	if !capDef.Available {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "capability unavailable: " + capDef.Detail})
		return
	}
	if err := s.policy.AuthorizeCapability(caller, capDef.Name, capDef.LocalOnly); err != nil {
		_ = s.store.AppendAudit(actor, "task.rejected_capability", req.Capability, map[string]any{
			"error": err.Error(),
		})
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
		return
	}
	if (capDef.Name == "remote_control.restart" || capDef.Name == "remote_control.wake") && caller.IsPeer() && s.rc != nil && !s.rc.AllowPeerRestart() {
		auditAction := "peer.rc_restart_denied"
		if capDef.Name == "remote_control.wake" {
			auditAction = "peer.rc_wake_denied"
		}
		_ = s.store.AppendAudit(actor, auditAction, req.Capability, map[string]any{
			"error": remotecontrol.ErrPeerRestartDenied.Error(),
		})
		writeJSON(w, http.StatusForbidden, map[string]any{"error": remotecontrol.ErrPeerRestartDenied.Error()})
		return
	}

	// 4. Context parsing and policy pre-checks
	ctxMap := map[string]any{}
	if trimmedCtx := bytes.TrimSpace(req.Context); len(trimmedCtx) > 0 && string(trimmedCtx) != "null" {
		if err := json.Unmarshal(trimmedCtx, &ctxMap); err != nil || ctxMap == nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "context must be a JSON object"})
			return
		}
	}

	if capDef.Handler == "agy" {
		rawWS := strFromMapAny(ctxMap, "workspace", "path")
		if rawWS == "" {
			_ = s.store.AppendAudit(actor, "task.rejected_workspace", req.Capability, map[string]any{
				"error": policy.ErrWorkspaceRequired.Error(),
			})
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "workspace is required for agy capabilities"})
			return
		}
		resolvedWS, err := s.policy.ValidateWorkspace(caller, rawWS)
		if err != nil {
			_ = s.store.AppendAudit(actor, "task.rejected_path", req.Capability, map[string]any{
				"workspace": rawWS,
				"error":     err.Error(),
			})
			status := http.StatusForbidden
			if errors.Is(err, policy.ErrInvalidPath) || errors.Is(err, policy.ErrWorkspaceNotDir) || errors.Is(err, policy.ErrWorkspaceRequired) {
				status = http.StatusBadRequest
			}
			writeJSON(w, status, map[string]any{"error": err.Error()})
			return
		}
		if convID := strFromMapAny(ctxMap, "conversation_id", "conversation"); convID != "" {
			if err := policy.ValidateConversationIDFormat(convID); err != nil {
				_ = s.store.AppendAudit(actor, "task.rejected_conversation", req.Capability, map[string]any{
					"conversation_id": convID,
					"error":           err.Error(),
				})
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			if caller.IsPeer() {
				sess, err := s.store.GetSession(convID)
				var sessOwner, sessWS string
				sessExists := err == nil && sess != nil
				if sessExists {
					sessOwner = sess.OwnerPrincipal
					sessWS = sess.Workspace
				}
				if err := s.policy.AuthorizeConversation(caller, convID, resolvedWS, sessOwner, sessWS, sessExists); err != nil {
					_ = s.store.AppendAudit(actor, "task.rejected_conversation", req.Capability, map[string]any{
						"conversation_id": convID,
						"workspace":       resolvedWS,
					})
					writeJSON(w, http.StatusForbidden, map[string]any{"error": "conversation_id not authorized for caller"})
					return
				}
			}
		}
		if mVal, ok := ctxMap["mode"]; ok {
			if mStr, ok := mVal.(string); ok {
				if _, err := worker.ResolveAgyMode(capDef, mStr); err != nil {
					_ = s.store.AppendAudit(actor, "task.rejected_mode", req.Capability, map[string]any{
						"requested_mode": mStr,
						"error":          err.Error(),
					})
					writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
					return
				}
			}
		}
	} else if capDef.Handler == "openhands" {
		if err := s.precheckOpenHandsSubmit(w, r, req, actor, caller, capDef, ctxMap); err != nil {
			return
		}
	} else {
		for _, k := range []string{"path", "workspace"} {
			if v, ok := ctxMap[k]; ok {
				if str, ok := v.(string); ok && strings.TrimSpace(str) != "" {
					if _, err := s.policy.ValidatePathForCaller(caller, str); err != nil {
						_ = s.store.AppendAudit(actor, "task.rejected_path", req.Capability, map[string]any{
							"field": k,
							"path":  str,
							"error": err.Error(),
						})
						writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
						return
					}
				}
			}
		}
		if capDef.Name == "task.status" && caller.IsPeer() {
			if targetID := strFromMapAny(ctxMap, "task_id"); targetID != "" {
				targetTask, err := s.store.GetTask(targetID)
				if err != nil || !s.canAccessTask(r.Context(), targetTask) {
					_ = s.store.AppendAudit(actor, "peer.task_access_denied", targetID, map[string]any{
						"capability": "task.status",
					})
					writeJSON(w, http.StatusNotFound, map[string]any{"error": "task not found"})
					return
				}
			}
		}
	}

	// 5. Principal-scoped idempotency check
	if strings.TrimSpace(req.IdempotencyKey) != "" {
		if existing, err := s.store.GetTaskByIdempotencyKey(ownerPrincipal, req.IdempotencyKey); err == nil {
			if !s.canAccessTask(r.Context(), existing) {
				writeJSON(w, http.StatusConflict, map[string]any{"error": "idempotency conflict"})
				return
			}
			_ = s.store.AppendAudit(actor, "task.idempotent_replay", existing.TaskID, map[string]any{
				"idempotency_key": req.IdempotencyKey,
			})
			writeJSON(w, http.StatusConflict, map[string]any{
				"duplicate": true,
				"task":      existing,
			})
			return
		}
	}

	// 6. Create task
	maxHops := s.policy.EffectiveMaxHops(req.MaxHops)
	traceID := req.TraceID
	if traceID == "" {
		traceID = newID("trc")
	}
	sender := strings.TrimSpace(req.SenderNode)
	if sender == "" {
		sender = s.bundle.Node.NodeID
	}
	if recipient == "" {
		recipient = s.bundle.Node.NodeID
	}
	hopChain := append(append([]string{}, req.HopChain...), s.bundle.Node.NodeID)

	requiresApproval := s.policy.RequiresApproval(req.Capability, capDef.RequiresApproval)
	autoApproved := !caller.IsPeer() && requiresApproval && req.AutoApprove
	initialStatus := "queued"
	if requiresApproval && !autoApproved {
		initialStatus = "awaiting_approval"
	}

	if len(chainConvs) > 0 || chainDepth > 0 {
		if len(chainConvs) > 0 {
			ctxMap["_chain_conversations"] = chainConvs
		}
		if chainDepth > 0 {
			ctxMap["_chain_depth"] = chainDepth
		}
		if updatedCtx, err := json.Marshal(ctxMap); err == nil {
			req.Context = updatedCtx
		}
	}

	task := &state.Task{
		TaskID:         newID("tsk"),
		IdempotencyKey: req.IdempotencyKey,
		TraceID:        traceID,
		HopChain:       hopChain,
		MaxHops:        maxHops,
		OriginNode:     originNode,
		OwnerPrincipal: ownerPrincipal,
		SenderNode:     sender,
		RecipientNode:  recipient,
		Capability:     req.Capability,
		Description:    req.Description,
		Context:        req.Context,
		Constraints:    req.Constraints,
		Priority:       req.Priority,
		Status:         initialStatus,
		ReplyTo:        req.ReplyTo,
	}

	if err := s.store.CreateTask(task); err != nil {
		if errors.Is(err, state.ErrConflict) && req.IdempotencyKey != "" {
			if existing, gErr := s.store.GetTaskByIdempotencyKey(ownerPrincipal, req.IdempotencyKey); gErr == nil && s.canAccessTask(r.Context(), existing) {
				writeJSON(w, http.StatusConflict, map[string]any{
					"duplicate": true,
					"task":      existing,
				})
				return
			}
			writeJSON(w, http.StatusConflict, map[string]any{"error": "idempotency conflict"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	_ = s.store.AppendAudit(actor, "task.submit", task.TaskID, map[string]any{
		"capability":        task.Capability,
		"origin_node":       task.OriginNode,
		"sender_node":       task.SenderNode,
		"owner_principal":   task.OwnerPrincipal,
		"requires_approval": requiresApproval,
		"auto_approved":     autoApproved,
		"idempotency_key":   task.IdempotencyKey,
	})

	if requiresApproval && !autoApproved {
		app := state.Approval{
			ApprovalID: newID("apr"),
			TaskID:     task.TaskID,
			Reason:     "capability requires explicit approval: " + task.Capability,
			Decision:   "pending",
		}
		_ = s.store.CreateApproval(app)
		_ = s.store.AppendTaskEvent(task.TaskID, "awaiting_approval", map[string]any{
			"approval_id": app.ApprovalID,
			"reason":      app.Reason,
		})
		updated, _ := s.store.GetTask(task.TaskID)
		writeJSON(w, http.StatusAccepted, map[string]any{
			"task":     updated,
			"approval": app,
		})
		return
	}

	var autoApproval *state.Approval
	if autoApproved {
		reason := strings.TrimSpace(req.ApprovalReason)
		if reason == "" {
			reason = "auto-approved on local submit"
		}
		app := state.Approval{
			ApprovalID: newID("apr"),
			TaskID:     task.TaskID,
			Reason:     reason,
			Decision:   "approved",
			DecidedAt:  time.Now().UTC().Format(time.RFC3339),
		}
		_ = s.store.CreateApproval(app)
		_ = s.store.AppendAudit(actor, "task.approval_approved", task.TaskID, map[string]any{
			"reason":        reason,
			"auto_approved": true,
			"approval_id":   app.ApprovalID,
		})
		_ = s.store.AppendTaskEvent(task.TaskID, "approval_granted", map[string]any{
			"reason":        reason,
			"auto_approved": true,
			"approval_id":   app.ApprovalID,
		})
		autoApproval = &app
	}

	_ = s.workers.Dispatch(task, capDef)
	updated, err := s.store.GetTask(task.TaskID)
	if err != nil {
		updated = task
	}
	respBody := map[string]any{"task": updated}
	if autoApproval != nil {
		respBody["approval"] = autoApproval
	}
	writeJSON(w, http.StatusCreated, respBody)
}

func (s *Server) handleOutboundDelegation(w http.ResponseWriter, r *http.Request, req submitTaskRequest, actor string, caller policy.Principal, originNode, ownerPrincipal string) {
	if s.peerClient == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "peer client not configured"})
		return
	}
	p, ok := s.peerClient.GetPeer(req.RecipientNode)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unknown recipient_node: " + req.RecipientNode})
		return
	}
	if !p.Enabled {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "recipient_node is disabled: " + req.RecipientNode})
		return
	}

	// Principal-scoped idempotency check
	if strings.TrimSpace(req.IdempotencyKey) != "" {
		if existing, err := s.store.GetTaskByIdempotencyKey(ownerPrincipal, req.IdempotencyKey); err == nil {
			if !s.policy.CanAccessTask(caller, taskAuthInfo(existing)) {
				writeJSON(w, http.StatusConflict, map[string]any{"error": "idempotency conflict"})
				return
			}
			writeJSON(w, http.StatusConflict, map[string]any{
				"duplicate": true,
				"task":      existing,
			})
			return
		}
	}

	traceID := req.TraceID
	if traceID == "" {
		traceID = newID("trc")
	}
	idemKey := req.IdempotencyKey
	if idemKey == "" {
		idemKey = newID("idem")
	}
	maxHops := s.policy.EffectiveMaxHops(req.MaxHops)
	hopChain := append(append([]string{}, req.HopChain...), s.bundle.Node.NodeID)

	// Never forward AutoApprove or ApprovalReason across mTLS peer boundaries.
	outbound := submitTaskRequest{
		IdempotencyKey: idemKey,
		TraceID:        traceID,
		HopChain:       hopChain,
		MaxHops:        maxHops,
		SenderNode:     s.bundle.Node.NodeID,
		RecipientNode:  req.RecipientNode,
		Capability:     req.Capability,
		Description:    req.Description,
		Context:        req.Context,
		Constraints:    req.Constraints,
		Priority:       req.Priority,
		ReplyTo:        req.ReplyTo,
	}

	remoteTask, wasDup, usedURL, err := s.peerClient.SubmitTask(r.Context(), req.RecipientNode, outbound)
	if err != nil {
		_ = s.store.AppendAudit(actor, "task.delegate_failed", req.RecipientNode, map[string]any{
			"capability": req.Capability,
			"error":      err.Error(),
		})
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "delegate to " + req.RecipientNode + " failed: " + err.Error()})
		return
	}

	mirrorSender := strings.TrimSpace(req.SenderNode)
	if mirrorSender == "" {
		mirrorSender = s.bundle.Node.NodeID
	}

	// Mirror remote task locally in SQLite so status/cancel/audit track it under owning principal
	mirror := &state.Task{
		TaskID:         remoteTask.TaskID,
		IdempotencyKey: idemKey,
		TraceID:        traceID,
		HopChain:       remoteTask.HopChain,
		MaxHops:        maxHops,
		OriginNode:     originNode,
		OwnerPrincipal: ownerPrincipal,
		SenderNode:     mirrorSender,
		RecipientNode:  req.RecipientNode,
		Capability:     req.Capability,
		Description:    req.Description,
		Context:        req.Context,
		Constraints:    req.Constraints,
		Priority:       req.Priority,
		Status:         remoteTask.Status,
		Result:         remoteTask.Result,
		ErrorText:      remoteTask.ErrorText,
		ReplyTo:        req.ReplyTo,
		ConversationID: remoteTask.ConversationID,
	}
	if err := s.store.CreateTask(mirror); err != nil && errors.Is(err, state.ErrConflict) {
		_ = s.store.UpdateTaskRemoteState(remoteTask.TaskID, remoteTask.Status, remoteTask.Result, remoteTask.ErrorText)
		if remoteTask.ConversationID != "" {
			_ = s.store.UpdateTaskWorker(remoteTask.TaskID, remoteTask.WorkerPID, remoteTask.ConversationID)
		}
	}
	_ = s.store.AppendTaskEvent(remoteTask.TaskID, "delegated", map[string]any{
		"recipient_node": req.RecipientNode,
		"peer_url":       usedURL,
		"duplicate":      wasDup,
		"remote_status":  remoteTask.Status,
	})
	_ = s.store.AppendAudit(actor, "task.delegated", remoteTask.TaskID, map[string]any{
		"recipient_node": req.RecipientNode,
		"capability":     req.Capability,
		"peer_url":       usedURL,
		"duplicate":      wasDup,
	})

	if !isTerminalTaskStatus(remoteTask.Status) {
		s.startRemoteTaskWatcher(remoteTask.TaskID, req.RecipientNode)
	}

	status := http.StatusCreated
	if remoteTask.Status == "awaiting_approval" {
		status = http.StatusAccepted
	}
	writeJSON(w, status, map[string]any{
		"task":      remoteTask,
		"delegated": true,
		"peer_url":  usedURL,
		"duplicate": wasDup,
	})
}

func (s *Server) handleTaskList(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	limit := 50
	if q := r.URL.Query().Get("limit"); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n > 0 {
			limit = n
		}
	}
	tasks, err := s.store.ListTasks(status, limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tasks": tasks})
}

func (s *Server) handleTaskGet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	task, err := s.store.GetTask(id)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "task not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !s.canAccessTask(r.Context(), task) {
		_ = s.store.AppendAudit(actorFromCtx(r.Context()), "peer.task_access_denied", id, map[string]any{
			"method": r.Method,
			"path":   r.URL.Path,
		})
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "task not found"})
		return
	}

	// If this is a delegated remote task and we're serving a local request, sync remote status.
	if peerCNFromCtx(r.Context()) == "" && task.RecipientNode != "" && task.RecipientNode != s.bundle.Node.NodeID && s.peerClient != nil {
		if remoteResp, usedURL, err := s.peerClient.GetTask(r.Context(), task.RecipientNode, id); err == nil {
			if rawTask, ok := remoteResp["task"]; ok {
				if b, err := json.Marshal(rawTask); err == nil {
					var rt state.Task
					if json.Unmarshal(b, &rt) == nil {
						remoteRes := string(rt.Result)
						if remoteRes == "" {
							remoteRes = "{}"
						}
						localRes := string(task.Result)
						if localRes == "" {
							localRes = "{}"
						}
						if rt.Status != task.Status || remoteRes != localRes || rt.ErrorText != task.ErrorText {
							_ = s.store.UpdateTaskRemoteState(id, rt.Status, rt.Result, rt.ErrorText)
						}
						if rt.ConversationID != "" && (rt.ConversationID != task.ConversationID || rt.WorkerPID != task.WorkerPID) {
							_ = s.store.UpdateTaskWorker(id, rt.WorkerPID, rt.ConversationID)
						}
						if !isTerminalTaskStatus(rt.Status) {
							s.startRemoteTaskWatcher(id, task.RecipientNode)
						}
					}
				}
			}
			remoteResp["synced_from"] = usedURL
			writeJSON(w, http.StatusOK, remoteResp)
			return
		}
	}

	events, _ := s.store.ListTaskEvents(id, 500)
	resp := map[string]any{
		"task":   task,
		"events": events,
	}
	if app, err := s.store.GetApprovalByTask(id); err == nil {
		resp["approval"] = app
	}
	writeJSON(w, http.StatusOK, resp)
}

type approveRequest struct {
	Decision string `json:"decision"` // approved | denied
	Reason   string `json:"reason,omitempty"`
}

func (s *Server) handleTaskApprove(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req approveRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json: " + err.Error()})
		return
	}
	decision := strings.ToLower(strings.TrimSpace(req.Decision))
	if decision != "approved" && decision != "denied" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "decision must be 'approved' or 'denied'"})
		return
	}

	task, err := s.store.GetTask(id)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "task not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if task.Status != "awaiting_approval" {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "task is not awaiting_approval", "status": task.Status})
		return
	}

	if err := s.store.DecideApproval(id, decision, req.Reason); err != nil && !errors.Is(err, state.ErrNotFound) {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	_ = s.store.AppendAudit("local", "task.approval_"+decision, id, map[string]any{"reason": req.Reason})

	if decision == "denied" {
		reason := req.Reason
		if reason == "" {
			reason = "approval denied"
		}
		_ = s.store.AppendTaskEvent(id, "approval_denied", map[string]any{"reason": reason})
		_ = s.store.UpdateTaskStatus(id, "cancelled", reason)
		updated, _ := s.store.GetTask(id)
		writeJSON(w, http.StatusOK, map[string]any{"task": updated})
		return
	}

	capDef, ok := s.registry.Get(task.Capability)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "capability no longer registered"})
		return
	}
	_ = s.store.AppendTaskEvent(id, "approval_granted", map[string]any{"reason": req.Reason})
	_ = s.workers.Dispatch(task, capDef)
	updated, _ := s.store.GetTask(id)
	writeJSON(w, http.StatusOK, map[string]any{"task": updated})
}

func (s *Server) handleTaskCancel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	actor := actorFromCtx(r.Context())

	task, err := s.store.GetTask(id)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "task not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !s.canAccessTask(r.Context(), task) {
		_ = s.store.AppendAudit(actor, "peer.task_access_denied", id, map[string]any{
			"method": r.Method,
			"path":   r.URL.Path,
		})
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "task not found"})
		return
	}

	// Forward cancel to remote peer if this is a delegated task
	if peerCNFromCtx(r.Context()) == "" && task.RecipientNode != "" && task.RecipientNode != s.bundle.Node.NodeID && s.peerClient != nil {
		remoteResp, usedURL, err := s.peerClient.CancelTask(r.Context(), task.RecipientNode, id)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "remote cancel failed: " + err.Error()})
			return
		}
		_ = s.store.UpdateTaskStatus(id, "cancelled", "cancelled remotely")
		_ = s.store.AppendAudit(actor, "task.cancel_remote", id, map[string]any{
			"recipient_node": task.RecipientNode,
			"peer_url":       usedURL,
		})
		writeJSON(w, http.StatusOK, remoteResp)
		return
	}

	cancelled, err := s.workers.Cancel(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	_ = s.store.AppendAudit(actor, "task.cancel", id, map[string]any{"cancelled": cancelled})
	updated, _ := s.store.GetTask(id)
	writeJSON(w, http.StatusOK, map[string]any{
		"cancelled": cancelled,
		"task":      updated,
	})
}

func (s *Server) handleTaskContext(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	actor := actorFromCtx(r.Context())

	var payload map[string]any
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10)).Decode(&payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json: " + err.Error()})
		return
	}
	task, err := s.store.GetTask(id)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "task not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !s.canAccessTask(r.Context(), task) {
		_ = s.store.AppendAudit(actor, "peer.task_access_denied", id, map[string]any{
			"method": r.Method,
			"path":   r.URL.Path,
		})
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "task not found"})
		return
	}

	// Forward context to remote peer if delegated
	if peerCNFromCtx(r.Context()) == "" && task.RecipientNode != "" && task.RecipientNode != s.bundle.Node.NodeID && s.peerClient != nil {
		remoteResp, usedURL, err := s.peerClient.SendContext(r.Context(), task.RecipientNode, id, payload)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "remote context failed: " + err.Error()})
			return
		}
		_ = s.store.AppendTaskEvent(id, "context_forwarded", map[string]any{"peer_url": usedURL})
		writeJSON(w, http.StatusOK, remoteResp)
		return
	}

	_ = s.store.AppendTaskEvent(id, "context_received", map[string]any{
		"actor":   actor,
		"payload": payload,
	})
	_ = s.store.AppendAudit(actor, "task.context", id, map[string]any{"keys": len(payload)})
	if task.Status == "waiting_context" {
		_ = s.store.UpdateTaskStatus(id, "queued", "")
	}
	updated, _ := s.store.GetTask(id)
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "accepted",
		"task":   updated,
	})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	var sinceID int64
	if q := r.URL.Query().Get("since_id"); q != "" {
		if n, err := strconv.ParseInt(q, 10, 64); err == nil && n >= 0 {
			sinceID = n
		}
	}
	limit := 100
	if q := r.URL.Query().Get("limit"); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n > 0 {
			limit = n
		}
	}
	var (
		events []state.TaskEvent
		err    error
	)
	if caller := s.callerFromCtx(r.Context()); caller.IsPeer() {
		events, err = s.store.ListEventsSinceForOwner(caller.CanonicalID(), sinceID, limit)
	} else {
		events, err = s.store.ListEventsSince(sinceID, limit)
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":  s.bundle.Node.NodeID,
		"since_id": sinceID,
		"events":   events,
	})
}

func isTerminalTaskStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed", "failed", "cancelled", "timed_out":
		return true
	default:
		return false
	}
}

// validateOpenHandsAutomationID rejects empty or path-unsafe automation ids.
func validateOpenHandsAutomationID(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("context.automation_id is required for openhands.automation")
	}
	if strings.ContainsRune(id, 0) || strings.Contains(id, "..") || strings.ContainsAny(id, "/\\\n\r ?#&%") {
		return fmt.Errorf("invalid automation_id %q", id)
	}
	if len(id) > 200 {
		return errors.New("automation_id too long")
	}
	return nil
}

// precheckOpenHandsSubmit runs synchronous policy pre-checks for openhands
// submissions so invalid workspaces, denied paths, or unauthorized peer
// conversation_ids are rejected with 400/403 before any approval or queueing.
func (s *Server) precheckOpenHandsSubmit(w http.ResponseWriter, r *http.Request, req submitTaskRequest, actor string, caller policy.Principal, capDef registry.CapabilityStatus, ctxMap map[string]any) error {
	mode := strings.TrimSpace(capDef.Mode)
	if mode == "" {
		mode = strings.TrimPrefix(strings.TrimSpace(capDef.Name), "openhands.")
	}

	if mode == "automation" {
		automationID := strFromMapAny(ctxMap, "automation_id")
		if err := validateOpenHandsAutomationID(automationID); err != nil {
			_ = s.store.AppendAudit(actor, "task.rejected_automation", req.Capability, map[string]any{
				"error": err.Error(),
			})
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return err
		}
		return nil
	}

	rawWS := strFromMapAny(ctxMap, "workspace", "path")
	if strings.TrimSpace(rawWS) == "" {
		_ = s.store.AppendAudit(actor, "task.rejected_workspace", req.Capability, map[string]any{
			"error": policy.ErrWorkspaceRequired.Error(),
		})
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "workspace is required for openhands capabilities"})
		return policy.ErrWorkspaceRequired
	}
	resolvedWS, err := s.policy.ValidateWorkspace(caller, rawWS)
	if err != nil {
		_ = s.store.AppendAudit(actor, "task.rejected_path", req.Capability, map[string]any{
			"workspace": rawWS,
			"error":     err.Error(),
		})
		status := http.StatusForbidden
		if errors.Is(err, policy.ErrInvalidPath) || errors.Is(err, policy.ErrWorkspaceNotDir) || errors.Is(err, policy.ErrWorkspaceRequired) {
			status = http.StatusBadRequest
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return err
	}
	if convID := strFromMapAny(ctxMap, "conversation_id", "conversation"); convID != "" {
		if err := policy.ValidateConversationIDFormat(convID); err != nil {
			_ = s.store.AppendAudit(actor, "task.rejected_conversation", req.Capability, map[string]any{
				"conversation_id": convID,
				"error":           err.Error(),
			})
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return err
		}
		if caller.IsPeer() {
			sess, err := s.store.GetSession(convID)
			var sessOwner, sessWS string
			sessExists := err == nil && sess != nil
			if sessExists {
				sessOwner = sess.OwnerPrincipal
				sessWS = sess.Workspace
			}
			if err := s.policy.AuthorizeConversation(caller, convID, resolvedWS, sessOwner, sessWS, sessExists); err != nil {
				_ = s.store.AppendAudit(actor, "task.rejected_conversation", req.Capability, map[string]any{
					"conversation_id": convID,
					"workspace":       resolvedWS,
				})
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "conversation_id not authorized for caller"})
				return err
			}
		}
	}
	return nil
}

func (s *Server) startRemoteTaskWatcher(taskID, recipientNode string) {
	pc := s.peerClient
	if pc == nil || strings.TrimSpace(taskID) == "" || strings.TrimSpace(recipientNode) == "" {
		return
	}
	s.watchMu.Lock()
	if s.watchedTasks == nil {
		s.watchedTasks = make(map[string]struct{})
	}
	if _, exists := s.watchedTasks[taskID]; exists {
		s.watchMu.Unlock()
		return
	}
	s.watchedTasks[taskID] = struct{}{}
	s.watchMu.Unlock()

	go func() {
		defer func() {
			s.watchMu.Lock()
			delete(s.watchedTasks, taskID)
			s.watchMu.Unlock()
		}()

		deadline := time.Now().Add(30 * time.Minute)
		var (
			lastStatus        string
			lastConvID        string
			lastResultLen     int
			lastErrorText     string
			lastRemoteEventID int64
			consecErr         int
		)

		waitInterval := 250 * time.Millisecond
		for time.Now().Before(deadline) {
			timer := time.NewTimer(waitInterval)
			select {
			case <-s.store.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			waitInterval = 700 * time.Millisecond

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			remoteResp, _, err := pc.GetTask(ctx, recipientNode, taskID)
			cancel()
			if err != nil {
				consecErr++
				if consecErr >= 15 || strings.Contains(err.Error(), "HTTP 404") {
					return
				}
				continue
			}
			consecErr = 0

			if rawEvents, ok := remoteResp["events"]; ok && rawEvents != nil {
				if eb, err := json.Marshal(rawEvents); err == nil {
					var evs []state.TaskEvent
					if json.Unmarshal(eb, &evs) == nil {
						sort.Slice(evs, func(i, j int) bool { return evs[i].ID < evs[j].ID })
						for i := range evs {
							ev := evs[i]
							if ev.ID > lastRemoteEventID {
								lastRemoteEventID = ev.ID
								evCopy := ev
								s.store.Publish(state.StreamNotification{
									Kind:   "task_event",
									TaskID: taskID,
									NodeID: recipientNode,
									Event:  &evCopy,
								})
							}
						}
					}
				}
			}

			var rt state.Task
			if rawTask, ok := remoteResp["task"]; ok && rawTask != nil {
				if tb, err := json.Marshal(rawTask); err == nil && json.Unmarshal(tb, &rt) == nil {
					if rt.ConversationID != "" && rt.ConversationID != lastConvID {
						lastConvID = rt.ConversationID
						_ = s.store.UpdateTaskWorker(taskID, rt.WorkerPID, rt.ConversationID)
					}
					if rt.Status != lastStatus || len(rt.Result) != lastResultLen || rt.ErrorText != lastErrorText {
						lastStatus = rt.Status
						lastResultLen = len(rt.Result)
						lastErrorText = rt.ErrorText
						_ = s.store.UpdateTaskRemoteState(taskID, rt.Status, rt.Result, rt.ErrorText)
					}
					if isTerminalTaskStatus(rt.Status) {
						return
					}
				}
			}
		}
	}()
}

func writeSSE(w io.Writer, flusher http.Flusher, eventName string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventName, b); err != nil {
		return err
	}
	flusher.Flush()
	return nil
}

// handleEventStream serves local-only real-time Server-Sent Events (SSE) for tasks and streaming worker output.
// Strictly registered on localMux (never peerMux).
func (s *Server) handleEventStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "streaming unsupported"})
		return
	}

	var sinceID int64
	if q := strings.TrimSpace(r.URL.Query().Get("since_id")); q != "" {
		if n, err := strconv.ParseInt(q, 10, 64); err == nil && n >= 0 {
			sinceID = n
		}
	}
	taskFilter := strings.TrimSpace(r.URL.Query().Get("task_id"))

	// Subscribe BEFORE replaying since_id so no live events are missed across the boundary.
	ch, unsub := s.store.Subscribe()
	defer unsub()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	if err := writeSSE(w, flusher, "hello", map[string]any{
		"node_id": s.bundle.Node.NodeID,
		"time":    time.Now().UTC().Format(time.RFC3339Nano),
	}); err != nil {
		return
	}

	lastLocalEventID := sinceID
	if sinceID > 0 {
		if events, err := s.store.ListEventsSince(sinceID, 200); err == nil {
			for i := range events {
				ev := events[i]
				if ev.ID > lastLocalEventID {
					lastLocalEventID = ev.ID
				}
				if taskFilter != "" && ev.TaskID != taskFilter {
					continue
				}
				n := state.StreamNotification{
					Kind:   "task_event",
					TaskID: ev.TaskID,
					Event:  &ev,
				}
				if err := writeSSE(w, flusher, n.Kind, n); err != nil {
					return
				}
			}
		}
	}

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepalive.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case n, ok := <-ch:
			if !ok {
				return
			}
			if taskFilter != "" && n.TaskID != taskFilter {
				continue
			}
			if n.NodeID == "" && n.Kind == "task_event" && n.Event != nil && n.Event.ID > 0 {
				if n.Event.ID <= lastLocalEventID {
					continue
				}
				lastLocalEventID = n.Event.ID
			}
			if err := writeSSE(w, flusher, n.Kind, n); err != nil {
				return
			}
		}
	}
}

func (s *Server) handlePeers(w http.ResponseWriter, r *http.Request) {
	out := make([]map[string]any, 0, len(s.bundle.Peers.Peers))
	for _, p := range s.bundle.Peers.Peers {
		effURLs := p.EffectiveURLs()
		primaryURL := p.PrimaryURL
		fallbackURL := p.FallbackURL
		if primaryURL == "" && len(effURLs) > 0 {
			primaryURL = effURLs[0]
		}
		if fallbackURL == "" && len(effURLs) > 1 {
			fallbackURL = effURLs[1]
		}
		entry := map[string]any{
			"node_id":         p.NodeID,
			"primary_url":     primaryURL,
			"fallback_url":    fallbackURL,
			"urls":            effURLs,
			"tls_server_name": p.TLSServerName,
			"enabled":         p.Enabled,
			"status":          "disabled",
		}
		if p.Enabled && s.peerClient != nil {
			dial := s.peerClient.DialTimeoutForPeer(p.NodeID)
			nURLs := len(effURLs)
			if nURLs < 1 {
				nURLs = 1
			}
			probeBudget := time.Duration(nURLs)*dial + 2*time.Second
			if probeBudget < 5*time.Second {
				probeBudget = 5 * time.Second
			}
			if probeBudget > 12*time.Second {
				probeBudget = 12 * time.Second
			}
			probeCtx, cancel := context.WithTimeout(r.Context(), probeBudget)
			health, usedURL, err := s.peerClient.Health(probeCtx, p.NodeID)
			cancel()
			if err != nil {
				entry["status"] = "unreachable"
				entry["error"] = err.Error()
				if s.mem != nil {
					s.mem.NotifyPeerOffline(p.NodeID)
				}
			} else {
				entry["status"] = "online"
				entry["active_url"] = usedURL
				entry["health"] = health
				if s.mem != nil {
					s.mem.NotifyPeerOnline(p.NodeID)
				}
				_ = s.store.UpsertPeer(state.Peer{
					NodeID:      p.NodeID,
					PrimaryURL:  primaryURL,
					FallbackURL: fallbackURL,
					LastSeen:    time.Now().UTC().Format(time.RFC3339),
					Status:      "online",
				})
			}
		}
		out = append(out, entry)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id": s.bundle.Node.NodeID,
		"peers":   out,
	})
}

func (s *Server) handlePeerCapabilities(w http.ResponseWriter, r *http.Request) {
	peerID := r.PathValue("id")
	if s.peerClient == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "peer client not configured"})
		return
	}
	caps, usedURL, err := s.peerClient.Capabilities(r.Context(), peerID)
	if err != nil {
		if errors.Is(err, peer.ErrPeerNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
			return
		}
		if errors.Is(err, peer.ErrPeerDisabled) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	caps["peer_url"] = usedURL
	writeJSON(w, http.StatusOK, caps)
}

func (s *Server) handleRemoteControlStatus(w http.ResponseWriter, r *http.Request) {
	if s.rc == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "remote-control watchdog not initialized"})
		return
	}
	st := s.rc.ProbeNow(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":        s.bundle.Node.NodeID,
		"remote_control": st,
	})
}

func (s *Server) handleRemoteControlRestart(w http.ResponseWriter, r *http.Request) {
	if s.rc == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "remote-control watchdog not initialized"})
		return
	}
	actor := actorFromCtx(r.Context())
	if peerCN := peerCNFromCtx(r.Context()); peerCN != "" && !s.rc.AllowPeerRestart() {
		_ = s.store.AppendAudit(actor, "peer.rc_restart_denied", s.bundle.Node.NodeID, map[string]any{
			"reason": "allow_peer_restart is false",
		})
		writeJSON(w, http.StatusForbidden, map[string]any{"error": remotecontrol.ErrPeerRestartDenied.Error()})
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json: " + err.Error()})
		return
	}
	st, err := s.rc.RestartNow(r.Context(), actor, req.Reason)
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, remotecontrol.ErrNotInstalled):
			status = http.StatusServiceUnavailable
		case errors.Is(err, remotecontrol.ErrCooldownActive):
			status = http.StatusTooManyRequests
		case errors.Is(err, remotecontrol.ErrPeerRestartDenied):
			status = http.StatusForbidden
		}
		writeJSON(w, status, map[string]any{
			"error":          err.Error(),
			"node_id":        s.bundle.Node.NodeID,
			"remote_control": st,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":        s.bundle.Node.NodeID,
		"remote_control": st,
	})
}

type wakeWebhookPayload struct {
	Status           string `json:"status"`
	Action           string `json:"action,omitempty"`
	NodeID           string `json:"node_id"`
	Health           string `json:"health"`
	Standby          bool   `json:"standby"`
	UnitState        string `json:"unit_state"`
	ActiveSince      string `json:"active_since,omitempty"`
	IdleStopEnabled  bool   `json:"idle_stop_enabled,omitempty"`
	IdleStopAfterSec int    `json:"idle_stop_after_sec,omitempty"`
	IdleForSec       int    `json:"idle_for_sec,omitempty"`
	IdleStopETA      string `json:"idle_stop_eta,omitempty"`
	IdleVetoReason   string `json:"idle_veto_reason,omitempty"`
	Error            string `json:"error,omitempty"`
}

func buildWakePayload(nodeID, action string, st remotecontrol.Status, safeErr string) wakeWebhookPayload {
	status := "unknown"
	switch {
	case st.Standby && st.Unit.ActiveState != "active":
		status = "standby"
	case st.Health == "auth_required":
		status = "auth_required"
	case st.Unit.ActiveState == "active":
		status = "awake"
	case st.Unit.ActiveState == "activating":
		status = "waking"
	case st.Health == "not_installed":
		status = "not_installed"
	case st.Unit.ActiveState != "":
		status = st.Unit.ActiveState
	}
	return wakeWebhookPayload{
		Status:           status,
		Action:           action,
		NodeID:           nodeID,
		Health:           st.Health,
		Standby:          st.Standby,
		UnitState:        st.Unit.ActiveState,
		ActiveSince:      st.Unit.ActiveSince,
		IdleStopEnabled:  st.IdleStopEnabled,
		IdleStopAfterSec: st.IdleStopAfterSec,
		IdleForSec:       st.IdleForSec,
		IdleStopETA:      st.IdleStopETA,
		IdleVetoReason:   st.IdleVetoReason,
		Error:            safeErr,
	}
}

func prefersHTML(r *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "json") {
		return false
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(accept, "text/html")
}

func writeWakeHTML(w http.ResponseWriter, code int, p wakeWebhookPayload) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)

	badgeColor := "#6b7280"
	label := strings.ToUpper(p.Status)
	btnLabel := "Wake Remote Control"
	switch p.Status {
	case "awake":
		badgeColor = "#16a34a"
		label = "AWAKE"
		btnLabel = "Keep Awake / Refresh"
	case "standby":
		badgeColor = "#2563eb"
		label = "STANDBY"
	case "waking":
		badgeColor = "#d97706"
		label = "WAKING"
	case "auth_required":
		badgeColor = "#dc2626"
		label = "AUTH REQUIRED"
	}

	var details strings.Builder
	details.WriteString("<div class=\"meta\">Unit: <strong>" + html.EscapeString(p.UnitState) + "</strong>")
	if p.Action != "" && p.Action != "status" {
		details.WriteString(" &middot; Action: <strong>" + html.EscapeString(p.Action) + "</strong>")
	}
	details.WriteString("</div>")
	if p.IdleStopEnabled {
		if p.IdleStopETA != "" {
			details.WriteString("<div class=\"meta\">Auto-standby ETA: <code>" + html.EscapeString(p.IdleStopETA) + "</code></div>")
		} else if p.IdleVetoReason != "" {
			details.WriteString("<div class=\"meta\">Active guard: <code>" + html.EscapeString(p.IdleVetoReason) + "</code></div>")
		} else if p.Standby {
			details.WriteString("<div class=\"meta\">Daemon is sleeping in standby to save memory.</div>")
		}
	}
	if p.Error != "" {
		details.WriteString("<div class=\"err\">" + html.EscapeString(p.Error) + "</div>")
	}

	page := fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>%s Remote Control</title>
<style>
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif;padding:16px;box-sizing:border-box}
.card{width:100%%;max-width:360px;background:#1e293b;border:1px solid #334155;border-radius:14px;padding:20px;box-shadow:0 12px 30px rgba(0,0,0,.35)}
.hdr{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:14px}
.node{font-size:1.1rem;font-weight:700}
.pill{padding:4px 10px;border-radius:999px;font-size:.78rem;font-weight:700;color:#fff;background:%s}
.meta{font-size:.9rem;color:#cbd5e1;margin:8px 0}
.err{margin-top:10px;padding:8px 10px;border-radius:8px;background:#450a0a;color:#fecaca;font-size:.85rem}
button{margin-top:16px;width:100%%;padding:12px 14px;border:0;border-radius:10px;background:#2563eb;color:#fff;font-size:1rem;font-weight:600;cursor:pointer}
button:active{opacity:.9}
</style>
</head>
<body>
<div class="card">
<div class="hdr"><span class="node">%s</span><span class="pill">%s</span></div>
%s
<form method="POST"><button type="submit">%s</button></form>
</div>
</body>
</html>`,
		html.EscapeString(p.NodeID),
		badgeColor,
		html.EscapeString(p.NodeID),
		html.EscapeString(label),
		details.String(),
		html.EscapeString(btnLabel),
	)
	_, _ = io.WriteString(w, page)
}

func (s *Server) handleRemoteControlWakeStatus(w http.ResponseWriter, r *http.Request) {
	if s.rc == nil {
		if prefersHTML(r) {
			writeWakeHTML(w, http.StatusServiceUnavailable, wakeWebhookPayload{
				Status: "unavailable",
				Action: "status",
				NodeID: s.bundle.Node.NodeID,
				Error:  "remote-control watchdog not initialized",
			})
			return
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "remote-control watchdog not initialized"})
		return
	}
	st := s.rc.ProbeNow(r.Context())
	payload := buildWakePayload(s.bundle.Node.NodeID, "status", st, "")
	if prefersHTML(r) {
		writeWakeHTML(w, http.StatusOK, payload)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleRemoteControlWake(w http.ResponseWriter, r *http.Request) {
	if s.rc == nil {
		if prefersHTML(r) {
			writeWakeHTML(w, http.StatusServiceUnavailable, wakeWebhookPayload{
				Status: "unavailable",
				Action: "error",
				NodeID: s.bundle.Node.NodeID,
				Error:  "remote-control watchdog not initialized",
			})
			return
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "remote-control watchdog not initialized"})
		return
	}
	actor := actorFromCtx(r.Context())
	if peerCN := peerCNFromCtx(r.Context()); peerCN != "" && !s.rc.AllowPeerRestart() {
		_ = s.store.AppendAudit(actor, "peer.rc_wake_denied", s.bundle.Node.NodeID, map[string]any{
			"reason": "allow_peer_restart is false",
		})
		writeJSON(w, http.StatusForbidden, map[string]any{"error": remotecontrol.ErrPeerRestartDenied.Error()})
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if r.Body != nil && strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
			return
		}
	}
	res, err := s.rc.WakeNow(r.Context(), actor, req.Reason)
	if err != nil {
		code := http.StatusInternalServerError
		safeErr := "remote-control wake failed"
		switch {
		case errors.Is(err, remotecontrol.ErrNotInstalled):
			code = http.StatusServiceUnavailable
			safeErr = "remote-control daemon not installed"
		case res.Status.Health == "auth_required":
			code = http.StatusServiceUnavailable
			safeErr = "remote-control authentication required on host"
		}
		payload := buildWakePayload(s.bundle.Node.NodeID, res.Action, res.Status, safeErr)
		if prefersHTML(r) {
			writeWakeHTML(w, code, payload)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, code, payload)
		return
	}
	payload := buildWakePayload(s.bundle.Node.NodeID, res.Action, res.Status, "")
	if prefersHTML(r) {
		writeWakeHTML(w, http.StatusOK, payload)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleRemoteControlStandby(w http.ResponseWriter, r *http.Request) {
	if s.rc == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "remote-control watchdog not initialized"})
		return
	}
	actor := actorFromCtx(r.Context())
	var req struct {
		Reason string `json:"reason"`
	}
	if r.Body != nil && strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json: " + err.Error()})
			return
		}
	}
	st, err := s.rc.StandbyNow(r.Context(), actor, req.Reason)
	if err != nil {
		code := http.StatusInternalServerError
		switch {
		case errors.Is(err, remotecontrol.ErrNotInstalled):
			code = http.StatusServiceUnavailable
		case errors.Is(err, remotecontrol.ErrBusy):
			code = http.StatusConflict
		}
		writeJSON(w, code, map[string]any{
			"error":          err.Error(),
			"node_id":        s.bundle.Node.NodeID,
			"remote_control": st,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":        s.bundle.Node.NodeID,
		"remote_control": st,
	})
}

func (s *Server) handlePeerRemoteControlStatus(w http.ResponseWriter, r *http.Request) {
	peerID := r.PathValue("id")
	if peerID == s.bundle.Node.NodeID {
		s.handleRemoteControlStatus(w, r)
		return
	}
	if s.peerClient == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "peer client not configured"})
		return
	}
	resp, usedURL, err := s.peerClient.RemoteControlStatus(r.Context(), peerID)
	if err != nil {
		writePeerProxyError(w, err)
		return
	}
	resp["peer_url"] = usedURL
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handlePeerRemoteControlRestart(w http.ResponseWriter, r *http.Request) {
	peerID := r.PathValue("id")
	if peerID == s.bundle.Node.NodeID {
		s.handleRemoteControlRestart(w, r)
		return
	}
	if s.peerClient == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "peer client not configured"})
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json: " + err.Error()})
		return
	}
	resp, usedURL, err := s.peerClient.RemoteControlRestart(r.Context(), peerID, req.Reason)
	if err != nil {
		writePeerProxyError(w, err)
		return
	}
	resp["peer_url"] = usedURL
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handlePeerRemoteControlWake(w http.ResponseWriter, r *http.Request) {
	peerID := r.PathValue("id")
	if peerID == s.bundle.Node.NodeID {
		s.handleRemoteControlWake(w, r)
		return
	}
	if s.peerClient == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "peer client not configured"})
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json: " + err.Error()})
			return
		}
	}
	resp, usedURL, err := s.peerClient.RemoteControlWake(r.Context(), peerID, req.Reason)
	if err != nil {
		writePeerProxyError(w, err)
		return
	}
	resp["peer_url"] = usedURL
	writeJSON(w, http.StatusOK, resp)
}

func writePeerProxyError(w http.ResponseWriter, err error) {
	if errors.Is(err, peer.ErrPeerNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	if errors.Is(err, peer.ErrPeerDisabled) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
		return
	}
	var httpErr *peer.HTTPStatusError
	if errors.As(err, &httpErr) && httpErr.StatusCode >= 400 && httpErr.StatusCode < 600 {
		writeJSON(w, httpErr.StatusCode, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
}

func (s *Server) handleStopAll(w http.ResponseWriter, r *http.Request) {
	n, err := s.workers.StopAll()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	_ = s.store.AppendAudit("local", "system.stop_all", s.bundle.Node.NodeID, map[string]any{"stopped_count": n})
	writeJSON(w, http.StatusOK, map[string]any{
		"stopped_count": n,
		"status":        "stopped",
	})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if q := r.URL.Query().Get("limit"); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n > 0 {
			limit = n
		}
	}
	entries, err := s.store.ListAudit(limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"audit": entries})
}
