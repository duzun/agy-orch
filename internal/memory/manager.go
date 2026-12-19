package memory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/duzun/agy-orch/internal/config"
)

// SyncRequest is the bidirectional CRDT sync payload sent over mTLS POST /v1/memory/sync.
type SyncRequest struct {
	OriginNode string `json:"origin_node"`
	SinceNs    int64  `json:"since_ns"`
	Delta      Delta  `json:"delta"`
}

// SyncResponse is returned by POST /v1/memory/sync in a single bidirectional round-trip.
type SyncResponse struct {
	OriginNode string      `json:"origin_node"`
	MaxNs      int64       `json:"max_ns"`
	Delta      Delta       `json:"delta"`
	Merged     MergeResult `json:"merged"`
}

// PeerSyncResult describes the outcome of synchronizing with one peer.
type PeerSyncResult struct {
	PeerNode  string      `json:"peer_node"`
	Status    string      `json:"status"` // "ok" | "error"
	ActiveURL string      `json:"active_url,omitempty"`
	Pushed    int         `json:"pushed"`
	Pulled    int         `json:"pulled"`
	Merged    MergeResult `json:"merged,omitempty"`
	Error     string      `json:"error,omitempty"`
}

// PeerSyncTransport abstracts mTLS peer memory sync RPC (implemented by peer.Client).
type PeerSyncTransport interface {
	SyncMemory(ctx context.Context, peerID string, req SyncRequest) (SyncResponse, string, error)
}

// AuditFunc optionally records audit events in the orchestrator store.
type AuditFunc func(actor, action, target string, details any)

// Manager coordinates debounced Markdown exports, debounced peer pushes,
// peer online-transition sync, periodic anti-entropy, SQLite backups, and optional git backups.
type Manager struct {
	store     *Store
	cfg       config.MemoryConfig
	transport PeerSyncTransport
	peerIDs   []string
	audit     AuditFunc

	exportCh chan struct{}
	pushCh   chan struct{}

	mu           sync.Mutex
	peerOnline   map[string]bool
	peerSyncing  map[string]bool
	peerSyncDone map[string]chan struct{}
	runCtx       context.Context
	doneCh       chan struct{}
}

// NewManager constructs a Manager around an opened Store.
func NewManager(store *Store, cfg config.MemoryConfig, transport PeerSyncTransport, enabledPeerIDs []string, audit AuditFunc) *Manager {
	peersCopy := make([]string, 0, len(enabledPeerIDs))
	seen := make(map[string]bool, len(enabledPeerIDs))
	for _, id := range enabledPeerIDs {
		s := strings.TrimSpace(id)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		peersCopy = append(peersCopy, s)
	}
	return &Manager{
		store:        store,
		cfg:          cfg,
		transport:    transport,
		peerIDs:      peersCopy,
		audit:        audit,
		exportCh:     make(chan struct{}, 1),
		pushCh:       make(chan struct{}, 1),
		peerOnline:   make(map[string]bool, len(peersCopy)),
		peerSyncing:  make(map[string]bool, len(peersCopy)),
		peerSyncDone: make(map[string]chan struct{}, len(peersCopy)),
	}
}

// Store returns the underlying SQLite memory store.
func (m *Manager) Store() *Store {
	return m.store
}

// Config returns the normalized MemoryConfig.
func (m *Manager) Config() config.MemoryConfig {
	return m.cfg
}

// Start runs the initial Markdown export and starts debounced export/push,
// periodic anti-entropy sync, periodic SQLite backup, and optional git backup loops.
func (m *Manager) Start(ctx context.Context) {
	m.mu.Lock()
	m.runCtx = ctx
	done := make(chan struct{})
	m.doneCh = done
	m.mu.Unlock()

	defer close(done)

	if strings.TrimSpace(m.cfg.ExportDir) != "" {
		if err := m.store.ExportMarkdown(ctx, m.cfg.ExportDir); err != nil {
			log.Printf("memory: initial markdown export warning: %v", err)
		}
	}

	debounce := m.cfg.ExportDebounceDuration()
	syncInterval := m.cfg.SyncIntervalDuration()
	backupInterval := m.cfg.BackupIntervalDuration()

	syncTicker := time.NewTicker(syncInterval)
	defer syncTicker.Stop()

	backupTicker := time.NewTicker(backupInterval)
	defer backupTicker.Stop()

	var gitCh <-chan time.Time
	var gitTicker *time.Ticker
	if m.cfg.GitBackup.Enabled {
		gitTicker = time.NewTicker(m.cfg.GitBackup.IntervalDuration())
		defer gitTicker.Stop()
		gitCh = gitTicker.C
	}

	var exportTimer *time.Timer
	var exportTimerC <-chan time.Time
	var pushTimer *time.Timer
	var pushTimerC <-chan time.Time

	stopTimer := func(t *time.Timer) {
		if t != nil {
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
		}
	}
	defer func() {
		stopTimer(exportTimer)
		stopTimer(pushTimer)
	}()

	for {
		select {
		case <-ctx.Done():
			// Flush a pending export synchronously with a short bounded context before exit.
			if exportTimerC != nil && strings.TrimSpace(m.cfg.ExportDir) != "" {
				flushCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				_ = m.store.ExportMarkdown(flushCtx, m.cfg.ExportDir)
				cancel()
			}
			return

		case <-m.exportCh:
			if exportTimer == nil {
				exportTimer = time.NewTimer(debounce)
				exportTimerC = exportTimer.C
			} else {
				stopTimer(exportTimer)
				exportTimer.Reset(debounce)
				exportTimerC = exportTimer.C
			}

		case <-exportTimerC:
			exportTimerC = nil
			if strings.TrimSpace(m.cfg.ExportDir) != "" {
				if err := m.store.ExportMarkdown(ctx, m.cfg.ExportDir); err != nil && ctx.Err() == nil {
					log.Printf("memory: debounced markdown export failed: %v", err)
				}
			}

		case <-m.pushCh:
			if pushTimer == nil {
				pushTimer = time.NewTimer(debounce)
				pushTimerC = pushTimer.C
			} else {
				stopTimer(pushTimer)
				pushTimer.Reset(debounce)
				pushTimerC = pushTimer.C
			}

		case <-pushTimerC:
			pushTimerC = nil
			m.pushToOnlinePeers(ctx)

		case <-syncTicker.C:
			_ = m.SyncAllPeers(ctx)

		case <-backupTicker.C:
			if strings.TrimSpace(m.cfg.BackupDir) != "" {
				if path, err := m.store.BackupSQLite(ctx, m.cfg.BackupDir, m.cfg.BackupKeep); err != nil && ctx.Err() == nil {
					log.Printf("memory: sqlite backup failed: %v", err)
				} else if err == nil && m.audit != nil {
					m.audit("system", "memory.backup", path, map[string]any{"keep": m.cfg.BackupKeep})
				}
			}

		case <-gitCh:
			if m.cfg.GitBackup.Enabled && strings.TrimSpace(m.cfg.ExportDir) != "" {
				if err := m.store.ExportMarkdown(ctx, m.cfg.ExportDir); err != nil && ctx.Err() == nil {
					log.Printf("memory: pre-git markdown export failed: %v", err)
					continue
				}
				err := SyncGitBackup(ctx, m.cfg.ExportDir, GitBackupConfig{
					Enabled:  m.cfg.GitBackup.Enabled,
					Remote:   m.cfg.GitBackup.Remote,
					Branch:   m.cfg.GitBackup.Branch,
					AutoPush: m.cfg.GitBackup.AutoPush,
				})
				if err != nil && ctx.Err() == nil {
					log.Printf("memory: git backup failed: %v", err)
				}
			}
		}
	}
}

// Wait blocks until Start has exited (no-op if Start was never called).
func (m *Manager) Wait() {
	m.mu.Lock()
	done := m.doneCh
	m.mu.Unlock()
	if done != nil {
		<-done
	}
}

// ScheduleExport triggers a debounced Markdown export.
func (m *Manager) ScheduleExport() {
	if m == nil {
		return
	}
	select {
	case m.exportCh <- struct{}{}:
	default:
	}
}

// SchedulePush triggers a debounced best-effort push to currently online peers.
func (m *Manager) SchedulePush() {
	if m == nil || m.transport == nil || len(m.peerIDs) == 0 {
		return
	}
	select {
	case m.pushCh <- struct{}{}:
	default:
	}
}

// NotifyLocalWrite schedules both a debounced Markdown export and a debounced peer push.
func (m *Manager) NotifyLocalWrite() {
	m.ScheduleExport()
	m.SchedulePush()
}

// NotifyPeerOnline records that peerID is online; on an offline/unknown -> online
// transition, triggers an asynchronous bidirectional sync with that peer.
func (m *Manager) NotifyPeerOnline(peerID string) {
	if m == nil || m.transport == nil {
		return
	}
	peerID = strings.TrimSpace(peerID)
	if peerID == "" {
		return
	}
	m.mu.Lock()
	wasOnline := m.peerOnline[peerID]
	m.peerOnline[peerID] = true
	baseCtx := m.runCtx
	m.mu.Unlock()

	if !wasOnline {
		go func() {
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			syncCtx, cancel := context.WithTimeout(baseCtx, 15*time.Second)
			defer cancel()
			_ = m.SyncPeer(syncCtx, peerID)
		}()
	}
}

// NotifyPeerOffline marks peerID offline so the next online transition triggers catch-up sync.
func (m *Manager) NotifyPeerOffline(peerID string) {
	if m == nil {
		return
	}
	peerID = strings.TrimSpace(peerID)
	if peerID == "" {
		return
	}
	m.mu.Lock()
	m.peerOnline[peerID] = false
	m.mu.Unlock()
}

func (m *Manager) pushToOnlinePeers(ctx context.Context) {
	if m.transport == nil || len(m.peerIDs) == 0 {
		return
	}
	m.mu.Lock()
	targets := make([]string, 0, len(m.peerIDs))
	anyKnown := false
	for _, id := range m.peerIDs {
		if online, known := m.peerOnline[id]; known {
			anyKnown = true
			if online {
				targets = append(targets, id)
			}
		}
	}
	// If no peer has been probed yet, attempt best-effort push to all configured peers.
	if !anyKnown {
		targets = append(targets, m.peerIDs...)
	}
	m.mu.Unlock()

	for _, peerID := range targets {
		if ctx.Err() != nil {
			return
		}
		syncCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		_ = m.SyncPeer(syncCtx, peerID)
		cancel()
	}
}

// HandleIncomingSync processes a peer's POST /v1/memory/sync request in a single
// bidirectional round-trip: applies incoming delta, exports local delta since req.SinceNs,
// updates sync_peers cursors, and schedules Markdown export if anything changed.
func (m *Manager) HandleIncomingSync(ctx context.Context, peerCN string, req SyncRequest) (SyncResponse, error) {
	peerNode := strings.TrimSpace(peerCN)
	if peerNode == "" {
		peerNode = strings.TrimSpace(req.OriginNode)
	}

	merged, err := m.store.ApplyDelta(ctx, req.Delta)
	if err != nil {
		return SyncResponse{}, err
	}

	outDelta, err := m.store.ExportDelta(ctx, req.SinceNs)
	if err != nil {
		return SyncResponse{}, err
	}

	if peerNode != "" {
		prev, gErr := m.store.GetSyncPeer(ctx, peerNode)
		if gErr != nil && !errors.Is(gErr, ErrNotFound) {
			return SyncResponse{}, gErr
		}
		nextPulled := max(prev.LastPulledNs, max(req.Delta.MaxNs, merged.MaxNs))
		nextPushed := max(prev.LastPushedNs, outDelta.MaxNs)
		_ = m.store.UpsertSyncPeer(ctx, SyncPeer{
			PeerNode:     peerNode,
			LastPulledNs: nextPulled,
			LastPushedNs: nextPushed,
			LastSyncAt:   m.store.now().Unix(),
			LastError:    "",
		})
		m.mu.Lock()
		m.peerOnline[peerNode] = true
		m.mu.Unlock()
	}

	if merged.EntitiesApplied > 0 || merged.MemoriesApplied > 0 || merged.RelationsApplied > 0 {
		m.ScheduleExport()
	}

	return SyncResponse{
		OriginNode: m.store.NodeID(),
		MaxNs:      outDelta.MaxNs,
		Delta:      outDelta,
		Merged:     merged,
	}, nil
}

// SyncPeer runs a full bidirectional single-round-trip CRDT sync with peerID.
func (m *Manager) SyncPeer(ctx context.Context, peerID string) PeerSyncResult {
	peerID = strings.TrimSpace(peerID)
	if peerID == "" {
		return PeerSyncResult{Status: "error", Error: "peer_id is required"}
	}
	if m.transport == nil {
		return PeerSyncResult{PeerNode: peerID, Status: "error", Error: "peer sync transport not configured"}
	}

	// Serialize concurrent sync attempts to the same peer so explicit sync
	// triggers wait for any in-flight background push and then recompute their
	// own delta instead of silently returning a no-op "ok".
	m.mu.Lock()
	for m.peerSyncing[peerID] {
		waitCh := m.peerSyncDone[peerID]
		m.mu.Unlock()
		select {
		case <-waitCh:
		case <-ctx.Done():
			return PeerSyncResult{
				PeerNode: peerID,
				Status:   "error",
				Error:    "sync in progress and caller context ended: " + ctx.Err().Error(),
			}
		}
		m.mu.Lock()
	}
	doneCh := make(chan struct{})
	m.peerSyncing[peerID] = true
	if m.peerSyncDone == nil {
		m.peerSyncDone = make(map[string]chan struct{})
	}
	m.peerSyncDone[peerID] = doneCh
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.peerSyncing, peerID)
		delete(m.peerSyncDone, peerID)
		m.mu.Unlock()
		close(doneCh)
	}()

	cursor, err := m.store.GetSyncPeer(ctx, peerID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return PeerSyncResult{PeerNode: peerID, Status: "error", Error: err.Error()}
	}

	outDelta, err := m.store.ExportDelta(ctx, cursor.LastPushedNs)
	if err != nil {
		return PeerSyncResult{PeerNode: peerID, Status: "error", Error: err.Error()}
	}
	pushedCount := len(outDelta.Entities) + len(outDelta.Memories) + len(outDelta.Relations)

	req := SyncRequest{
		OriginNode: m.store.NodeID(),
		SinceNs:    cursor.LastPulledNs,
		Delta:      outDelta,
	}
	resp, usedURL, err := m.transport.SyncMemory(ctx, peerID, req)
	if err != nil {
		cursor.PeerNode = peerID
		cursor.LastSyncAt = m.store.now().Unix()
		cursor.LastError = err.Error()
		_ = m.store.UpsertSyncPeer(ctx, cursor)
		m.NotifyPeerOffline(peerID)
		return PeerSyncResult{
			PeerNode:  peerID,
			Status:    "error",
			ActiveURL: usedURL,
			Error:     err.Error(),
		}
	}

	merged, err := m.store.ApplyDelta(ctx, resp.Delta)
	if err != nil {
		cursor.PeerNode = peerID
		cursor.LastSyncAt = m.store.now().Unix()
		cursor.LastError = err.Error()
		_ = m.store.UpsertSyncPeer(ctx, cursor)
		return PeerSyncResult{
			PeerNode:  peerID,
			Status:    "error",
			ActiveURL: usedURL,
			Error:     err.Error(),
		}
	}

	pulledCount := len(resp.Delta.Entities) + len(resp.Delta.Memories) + len(resp.Delta.Relations)
	nextPushed := max(cursor.LastPushedNs, outDelta.MaxNs)
	nextPulled := max(cursor.LastPulledNs, max(resp.MaxNs, max(resp.Delta.MaxNs, merged.MaxNs)))
	_ = m.store.UpsertSyncPeer(ctx, SyncPeer{
		PeerNode:     peerID,
		LastPulledNs: nextPulled,
		LastPushedNs: nextPushed,
		LastSyncAt:   m.store.now().Unix(),
		LastError:    "",
	})
	m.mu.Lock()
	m.peerOnline[peerID] = true
	m.mu.Unlock()

	if merged.EntitiesApplied > 0 || merged.MemoriesApplied > 0 || merged.RelationsApplied > 0 {
		m.ScheduleExport()
	}

	return PeerSyncResult{
		PeerNode:  peerID,
		Status:    "ok",
		ActiveURL: usedURL,
		Pushed:    pushedCount,
		Pulled:    pulledCount,
		Merged:    merged,
	}
}

// SyncAllPeers runs bidirectional sync against every configured enabled peer.
func (m *Manager) SyncAllPeers(ctx context.Context) []PeerSyncResult {
	results := make([]PeerSyncResult, 0, len(m.peerIDs))
	for _, peerID := range m.peerIDs {
		if ctx.Err() != nil {
			break
		}
		results = append(results, m.SyncPeer(ctx, peerID))
	}
	return results
}

// FindEntityByNameOrID looks up an active entity by exact ID or case-insensitive name.
func (s *Store) FindEntityByNameOrID(ctx context.Context, nameOrID string) (Entity, error) {
	q := strings.TrimSpace(nameOrID)
	if q == "" {
		return Entity{}, ErrNotFound
	}
	var e Entity
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, type, updated_at_ns, origin_node, deleted_at_ns
		FROM entities
		WHERE deleted_at_ns = 0 AND (id = ? OR LOWER(name) = LOWER(?))
		ORDER BY CASE WHEN id = ? THEN 0 ELSE 1 END, updated_at_ns DESC
		LIMIT 1
	`, q, q, q).Scan(&e.ID, &e.Name, &e.Type, &e.UpdatedAtNs, &e.OriginNode, &e.DeletedAtNs)
	if errors.Is(err, sql.ErrNoRows) {
		return Entity{}, ErrNotFound
	}
	return e, err
}

// ResolveOrCreateEntity matches an active entity by ID or name, or creates a new one.
func (s *Store) ResolveOrCreateEntity(ctx context.Context, nameOrID, entityType string) (Entity, error) {
	q := strings.TrimSpace(nameOrID)
	if q == "" {
		return Entity{}, fmt.Errorf("%w: entity name or id is required", ErrInvalid)
	}
	existing, err := s.FindEntityByNameOrID(ctx, q)
	if err == nil {
		// If caller supplied a new non-empty type and existing has none, enrich it.
		if existing.Type == "" && strings.TrimSpace(entityType) != "" {
			existing.Type = strings.TrimSpace(entityType)
			return s.UpsertEntity(ctx, existing)
		}
		return existing, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return Entity{}, err
	}
	return s.UpsertEntity(ctx, Entity{
		Name: q,
		Type: strings.TrimSpace(entityType),
	})
}
