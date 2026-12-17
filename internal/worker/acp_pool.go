package worker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/duzun/agy-orch/internal/policy"
)

type acpWarmSession struct {
	conversationID string
	workspace      string
	mode           string
	model          string
	lastUsed       time.Time
	lastDBMtime    time.Time
	inFlight       bool
	closed         bool
	turnSem        chan struct{}
}

type acpPool struct {
	agyBin           string
	conversationsDir string
	killGrace        time.Duration
	idleTTL          time.Duration
	maxWarm          int
	clientOpts       acpClientOptions

	mu          sync.Mutex
	client      *acpClient
	sessions    map[string]*acpWarmSession
	reaperStop  chan struct{}
	reaperDone  chan struct{}
	reaperAlive bool
}

func newACPPool(agyBin, summariesDB string, killGrace, idleTTL time.Duration, maxWarm int) *acpPool {
	return newACPPoolWithOptions(agyBin, summariesDB, killGrace, idleTTL, maxWarm, acpClientOptions{
		env:                          SanitizedWorkerEnv(),
		includeDefaultCustomizations: false,
	})
}

func newACPPoolWithOptions(agyBin, summariesDB string, killGrace, idleTTL time.Duration, maxWarm int, opts acpClientOptions) *acpPool {
	if idleTTL <= 0 {
		idleTTL = 25 * time.Second
	}
	if maxWarm <= 0 {
		maxWarm = 8
	}
	if killGrace <= 0 {
		killGrace = 2 * time.Second
	}
	convDir := ""
	if strings.TrimSpace(summariesDB) != "" {
		convDir = filepath.Join(filepath.Dir(summariesDB), "conversations")
	}
	return &acpPool{
		agyBin:           agyBin,
		conversationsDir: convDir,
		killGrace:        killGrace,
		idleTTL:          idleTTL,
		maxWarm:          maxWarm,
		clientOpts:       opts,
		sessions:         make(map[string]*acpWarmSession),
	}
}

func (p *acpPool) SetIdleTTL(d time.Duration) {
	if d <= 0 {
		return
	}
	p.mu.Lock()
	p.idleTTL = d
	p.mu.Unlock()
}

func (p *acpPool) SetKillGrace(d time.Duration) {
	if d <= 0 {
		return
	}
	p.mu.Lock()
	p.killGrace = d
	p.mu.Unlock()
}

func (p *acpPool) SetConversationsDir(dir string) {
	p.mu.Lock()
	p.conversationsDir = dir
	p.mu.Unlock()
}

func (p *acpPool) WarmCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.sessions)
}

// convDBMtime returns the newest modification timestamp between <convID>.db and
// <convID>.db-wal so human replies written via SQLite WAL (before checkpointing)
// are detected reliably.
func (p *acpPool) convDBMtime(convID string) time.Time {
	if err := policy.ValidateConversationIDFormat(convID); err != nil {
		return time.Time{}
	}
	p.mu.Lock()
	dir := p.conversationsDir
	p.mu.Unlock()
	if dir == "" {
		return time.Time{}
	}
	var newest time.Time
	for _, suffix := range []string{".db", ".db-wal"} {
		info, err := os.Stat(filepath.Join(dir, convID+suffix))
		if err == nil && info.ModTime().After(newest) {
			newest = info.ModTime()
		}
	}
	return newest
}

func (p *acpPool) ensureClientLocked(ctx context.Context) (*acpClient, error) {
	if p.client != nil && p.client.IsAlive() {
		return p.client, nil
	}
	// Previous client died or hasn't been started yet; clear stale warm entries.
	for cid, s := range p.sessions {
		s.closed = true
		delete(p.sessions, cid)
	}
	c, err := startACPClientWithOptions(ctx, p.agyBin, p.killGrace, p.clientOpts)
	if err != nil {
		return nil, err
	}
	p.client = c
	p.startReaperLocked()
	return c, nil
}

func (p *acpPool) startReaperLocked() {
	if p.reaperAlive {
		return
	}
	p.reaperStop = make(chan struct{})
	p.reaperDone = make(chan struct{})
	p.reaperAlive = true
	stopCh := p.reaperStop
	doneCh := p.reaperDone
	go p.reaperLoop(stopCh, doneCh)
}

func (p *acpPool) reaperLoop(stopCh, doneCh chan struct{}) {
	defer close(doneCh)
	for {
		p.mu.Lock()
		interval := p.idleTTL / 2
		p.mu.Unlock()
		if interval < 20*time.Millisecond {
			interval = 20 * time.Millisecond
		}
		if interval > 5*time.Second {
			interval = 5 * time.Second
		}
		select {
		case <-stopCh:
			return
		case <-time.After(interval):
			p.reapIdleOnce()
		}
	}
}

func (p *acpPool) reapIdleOnce() {
	now := time.Now()
	var toClose []string
	var client *acpClient

	p.mu.Lock()
	client = p.client
	ttl := p.idleTTL
	for cid, sess := range p.sessions {
		if !sess.inFlight && !sess.lastUsed.IsZero() && now.Sub(sess.lastUsed) >= ttl {
			sess.closed = true
			delete(p.sessions, cid)
			toClose = append(toClose, cid)
		}
	}
	p.mu.Unlock()

	if client == nil || !client.IsAlive() {
		return
	}
	for _, cid := range toClose {
		client.ClearSessionHandlers(cid)
		_ = client.CloseSession(context.Background(), cid)
	}
}

func (p *acpPool) evictOneIdleLocked() (string, *acpClient) {
	var oldestID string
	var oldestTime time.Time
	for cid, sess := range p.sessions {
		if sess.inFlight {
			continue
		}
		if oldestID == "" || sess.lastUsed.Before(oldestTime) {
			oldestID = cid
			oldestTime = sess.lastUsed
		}
	}
	if oldestID == "" {
		return "", nil
	}
	p.sessions[oldestID].closed = true
	delete(p.sessions, oldestID)
	return oldestID, p.client
}

// Acquire returns a ready-to-use warm ACP session (holding its per-conversation
// turn semaphore). Callers MUST call Release or Evict when finished.
func (p *acpPool) Acquire(ctx context.Context, convID, workspace string) (client *acpClient, sess *acpWarmSession, reloaded bool, reloadReason string, err error) {
	convID = strings.TrimSpace(convID)
	workspace = strings.TrimSpace(workspace)

	for {
		p.mu.Lock()
		c, cErr := p.ensureClientLocked(ctx)
		if cErr != nil {
			p.mu.Unlock()
			return nil, nil, false, "", cErr
		}

		// Case 1: Brand new conversation (no conversation_id provided)
		if convID == "" {
			var evictID string
			var evictClient *acpClient
			if len(p.sessions) >= p.maxWarm {
				evictID, evictClient = p.evictOneIdleLocked()
			}
			p.mu.Unlock()

			if evictID != "" && evictClient != nil {
				evictClient.ClearSessionHandlers(evictID)
				_ = evictClient.CloseSession(context.Background(), evictID)
			}

			newID, newErr := c.NewSession(ctx, workspace)
			if newErr != nil {
				return nil, nil, false, "", newErr
			}

			s := &acpWarmSession{
				conversationID: newID,
				workspace:      workspace,
				inFlight:       true,
				lastUsed:       time.Now(),
				lastDBMtime:    p.convDBMtime(newID),
				turnSem:        make(chan struct{}, 1),
			}
			s.turnSem <- struct{}{}

			p.mu.Lock()
			p.sessions[newID] = s
			p.mu.Unlock()
			return c, s, false, "", nil
		}

		// Case 2: Existing conversation_id already tracked in warm pool
		if existing, ok := p.sessions[convID]; ok {
			p.mu.Unlock()

			// Wait for any in-flight turn on this same conversation (cancellable!)
			select {
			case existing.turnSem <- struct{}{}:
			case <-ctx.Done():
				return nil, nil, false, "", ctx.Err()
			}

			p.mu.Lock()
			if existing.closed || p.sessions[convID] != existing || p.client != c || !c.IsAlive() {
				p.mu.Unlock()
				<-existing.turnSem
				continue
			}
			existing.inFlight = true
			prevMtime := existing.lastDBMtime
			prevWorkspace := existing.workspace
			p.mu.Unlock()

			// Check if conversations/<id>.db (or .db-wal) was modified externally (e.g. Web UI reply)
			// or if workspace changed; if so, close & resume to avoid stale trajectory drift.
			curMtime := p.convDBMtime(convID)
			needReload := false
			reason := ""
			if (!prevMtime.IsZero() && curMtime.After(prevMtime)) || (prevMtime.IsZero() && !curMtime.IsZero()) {
				needReload = true
				reason = "external_db_modified"
			} else if workspace != "" && prevWorkspace != "" && workspace != prevWorkspace {
				needReload = true
				reason = "workspace_changed"
			}

			if needReload {
				c.ClearSessionHandlers(convID)
				_ = c.CloseSession(context.Background(), convID)
				if resErr := c.ResumeSession(ctx, convID, workspace); resErr != nil {
					p.mu.Lock()
					existing.closed = true
					existing.inFlight = false
					if p.sessions[convID] == existing {
						delete(p.sessions, convID)
					}
					p.mu.Unlock()
					<-existing.turnSem
					return nil, nil, false, "", resErr
				}
				reloadedMtime := p.convDBMtime(convID)
				p.mu.Lock()
				if workspace != "" {
					existing.workspace = workspace
				}
				existing.mode = ""
				existing.model = ""
				existing.lastDBMtime = reloadedMtime
				p.mu.Unlock()
				return c, existing, true, reason, nil
			}

			return c, existing, false, "", nil
		}

		// Case 3: Existing conversation_id not currently warm -> reserve slot and session/resume
		var evictID string
		var evictClient *acpClient
		if len(p.sessions) >= p.maxWarm {
			evictID, evictClient = p.evictOneIdleLocked()
		}

		s := &acpWarmSession{
			conversationID: convID,
			workspace:      workspace,
			inFlight:       true,
			lastUsed:       time.Now(),
			turnSem:        make(chan struct{}, 1),
		}
		s.turnSem <- struct{}{}
		p.sessions[convID] = s
		p.mu.Unlock()

		if evictID != "" && evictClient != nil {
			evictClient.ClearSessionHandlers(evictID)
			_ = evictClient.CloseSession(context.Background(), evictID)
		}

		if resErr := c.ResumeSession(ctx, convID, workspace); resErr != nil {
			p.mu.Lock()
			s.closed = true
			s.inFlight = false
			if p.sessions[convID] == s {
				delete(p.sessions, convID)
			}
			p.mu.Unlock()
			<-s.turnSem
			return nil, nil, false, "", resErr
		}

		resumedMtime := p.convDBMtime(convID)
		p.mu.Lock()
		s.lastDBMtime = resumedMtime
		p.mu.Unlock()
		return c, s, false, "", nil
	}
}

func (p *acpPool) Release(sess *acpWarmSession) {
	if sess == nil {
		return
	}
	curMtime := p.convDBMtime(sess.conversationID)
	p.mu.Lock()
	sess.lastDBMtime = curMtime
	sess.lastUsed = time.Now()
	sess.inFlight = false
	p.mu.Unlock()
	select {
	case <-sess.turnSem:
	default:
	}
}

func (p *acpPool) Evict(sess *acpWarmSession, closeRemote bool) {
	if sess == nil {
		return
	}
	p.mu.Lock()
	sess.closed = true
	sess.inFlight = false
	if p.sessions[sess.conversationID] == sess {
		delete(p.sessions, sess.conversationID)
	}
	c := p.client
	p.mu.Unlock()

	if closeRemote && c != nil && c.IsAlive() {
		c.ClearSessionHandlers(sess.conversationID)
		_ = c.CloseSession(context.Background(), sess.conversationID)
	}
	select {
	case <-sess.turnSem:
	default:
	}
}

func (p *acpPool) CancelSession(convID string) error {
	if strings.TrimSpace(convID) == "" {
		return nil
	}
	p.mu.Lock()
	c := p.client
	p.mu.Unlock()
	if c == nil || !c.IsAlive() {
		return nil
	}
	return c.Cancel(convID)
}

func (p *acpPool) Close() error {
	p.mu.Lock()
	reaperStop := p.reaperStop
	reaperDone := p.reaperDone
	reaperAlive := p.reaperAlive
	p.reaperAlive = false

	c := p.client
	p.client = nil

	cids := make([]string, 0, len(p.sessions))
	for cid, sess := range p.sessions {
		sess.closed = true
		delete(p.sessions, cid)
		cids = append(cids, cid)
	}
	p.mu.Unlock()

	if reaperAlive && reaperStop != nil {
		close(reaperStop)
		if reaperDone != nil {
			<-reaperDone
		}
	}

	if c != nil {
		for _, cid := range cids {
			c.ClearSessionHandlers(cid)
			_ = c.CloseSession(context.Background(), cid)
		}
		return c.Close()
	}
	return nil
}
