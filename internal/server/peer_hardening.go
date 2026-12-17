package server

import (
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/duzun/agy-orch/internal/config"
)

const (
	maxTrackedPeerIPs   = 4096
	peerFailWindow      = time.Minute
	peerBlockCooldown   = time.Minute
	peerAuditSampleWait = time.Minute
)

type ipFailState struct {
	windowStart time.Time
	fails       int
	blockedTill time.Time
	lastAudit   time.Time
}

type peerRejectLimiter struct {
	maxAuthFails int
	allowedNets  []*net.IPNet
	nodeID       string
	audit        func(actor, action, target string, details any)
	nowFn        func() time.Time

	mu      sync.Mutex
	entries map[string]*ipFailState
}

func newPeerRejectLimiter(cfg config.PeerSecurityConfig, nodeID string, audit func(actor, action, target string, details any)) *peerRejectLimiter {
	norm, err := cfg.Normalized()
	if err != nil {
		norm = config.DefaultPeerSecurityConfig()
	}
	var nets []*net.IPNet
	for _, raw := range norm.AllowedCIDRs {
		if _, ipNet, err := net.ParseCIDR(raw); err == nil && ipNet != nil {
			nets = append(nets, ipNet)
		}
	}
	return &peerRejectLimiter{
		maxAuthFails: norm.MaxAuthFailsPerMin,
		allowedNets:  nets,
		nodeID:       nodeID,
		audit:        audit,
		nowFn:        time.Now,
		entries:      make(map[string]*ipFailState),
	}
}

func (l *peerRejectLimiter) isIPAllowed(ip net.IP) bool {
	if len(l.allowedNets) == 0 {
		return true
	}
	if ip == nil {
		return false
	}
	for _, n := range l.allowedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (l *peerRejectLimiter) isIPBlocked(ip string) bool {
	if ip == "" {
		return false
	}
	now := l.nowFn()
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.entries[ip]
	if !ok {
		return false
	}
	if now.Before(st.blockedTill) {
		return true
	}
	return false
}

func (l *peerRejectLimiter) evictLocked(now time.Time) {
	if len(l.entries) < maxTrackedPeerIPs {
		return
	}
	for k, v := range l.entries {
		if now.Sub(v.windowStart) > 2*peerFailWindow && now.After(v.blockedTill) {
			delete(l.entries, k)
		}
	}
	if len(l.entries) >= maxTrackedPeerIPs {
		// Bounded cap: drop oldest arbitrary entries to guarantee O(1) memory ceiling.
		dropped := 0
		for k := range l.entries {
			delete(l.entries, k)
			dropped++
			if dropped >= maxTrackedPeerIPs/4 {
				break
			}
		}
	}
}

func (l *peerRejectLimiter) getOrCreateLocked(ip string, now time.Time) *ipFailState {
	st, ok := l.entries[ip]
	if !ok {
		l.evictLocked(now)
		st = &ipFailState{windowStart: now}
		l.entries[ip] = st
	}
	return st
}

// recordFailure tracks a failed TLS handshake or peer rejection for remoteIP, enforces per-IP
// cooldown once maxAuthFailsPerMin is exceeded, and emits a rate-limited audit entry.
func (l *peerRejectLimiter) recordFailure(remoteIP, action, reason string) (blockedNow bool) {
	if remoteIP == "" {
		remoteIP = "unknown"
	}
	now := l.nowFn()
	var shouldAudit bool
	var failCount int

	l.mu.Lock()
	st := l.getOrCreateLocked(remoteIP, now)
	if now.Sub(st.windowStart) >= peerFailWindow {
		st.windowStart = now
		st.fails = 0
	}
	st.fails++
	failCount = st.fails
	if st.fails >= l.maxAuthFails && !now.Before(st.blockedTill) {
		st.blockedTill = now.Add(peerBlockCooldown)
		blockedNow = true
	}
	if st.lastAudit.IsZero() || now.Sub(st.lastAudit) >= peerAuditSampleWait || blockedNow {
		st.lastAudit = now
		shouldAudit = true
	}
	l.mu.Unlock()

	if shouldAudit && l.audit != nil {
		l.audit("peer", action, remoteIP, map[string]any{
			"node_id":     l.nodeID,
			"reason":      reason,
			"fails_1m":    failCount,
			"rate_capped": blockedNow,
		})
	}
	return blockedNow
}

func (l *peerRejectLimiter) recordSampledAudit(remoteIP, action, reason string) {
	if remoteIP == "" {
		remoteIP = "unknown"
	}
	now := l.nowFn()
	var shouldAudit bool
	l.mu.Lock()
	st := l.getOrCreateLocked(remoteIP, now)
	if st.lastAudit.IsZero() || now.Sub(st.lastAudit) >= peerAuditSampleWait {
		st.lastAudit = now
		shouldAudit = true
	}
	l.mu.Unlock()
	if shouldAudit && l.audit != nil {
		l.audit("peer", action, remoteIP, map[string]any{
			"node_id": l.nodeID,
			"reason":  reason,
		})
	}
}

type hardenedListener struct {
	net.Listener
	limiter       *peerRejectLimiter
	sem           chan struct{}
	activeConns   atomic.Int64
	rejectedConns atomic.Int64
}

func newHardenedListener(inner net.Listener, cfg config.PeerSecurityConfig, nodeID string, audit func(actor, action, target string, details any)) *hardenedListener {
	norm, err := cfg.Normalized()
	if err != nil {
		norm = config.DefaultPeerSecurityConfig()
	}
	return &hardenedListener{
		Listener: inner,
		limiter:  newPeerRejectLimiter(norm, nodeID, audit),
		sem:      make(chan struct{}, norm.MaxConcurrentConns),
	}
}

func (h *hardenedListener) Accept() (net.Conn, error) {
	for {
		conn, err := h.Listener.Accept()
		if err != nil {
			return nil, err
		}
		remoteIPStr, remoteIP := parseRemoteIP(conn.RemoteAddr())
		if !h.limiter.isIPAllowed(remoteIP) {
			h.rejectedConns.Add(1)
			_ = conn.Close()
			h.limiter.recordSampledAudit(remoteIPStr, "peer.cidr_rejected", "source IP outside peer_security.allowed_cidrs")
			continue
		}
		if h.limiter.isIPBlocked(remoteIPStr) {
			h.rejectedConns.Add(1)
			_ = conn.Close()
			continue
		}
		select {
		case h.sem <- struct{}{}:
			h.activeConns.Add(1)
			return &trackedPeerConn{Conn: conn, parent: h}, nil
		default:
			h.rejectedConns.Add(1)
			_ = conn.Close()
			h.limiter.recordSampledAudit(remoteIPStr, "peer.conn_limit_rejected", "max_concurrent_conns reached")
			continue
		}
	}
}

func (h *hardenedListener) stats() (active, rejected int64) {
	return h.activeConns.Load(), h.rejectedConns.Load()
}

type trackedPeerConn struct {
	net.Conn
	parent *hardenedListener
	once   sync.Once
}

func (c *trackedPeerConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		c.parent.activeConns.Add(-1)
		<-c.parent.sem
	})
	return err
}

func parseRemoteIP(addr net.Addr) (string, net.IP) {
	if addr == nil {
		return "", nil
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	ip := net.ParseIP(host)
	if ip != nil {
		return ip.String(), ip
	}
	return host, nil
}

// tlsErrorLogBridge parses Go http.Server TLS handshake error messages to feed failed remote IPs
// into peerRejectLimiter and emit sampled audit logs without flooding stderr.
type tlsErrorLogBridge struct {
	limiter *peerRejectLimiter
	onRej   func()
}

func (b *tlsErrorLogBridge) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	const prefix = "http: TLS handshake error from "
	if idx := strings.Index(msg, prefix); idx >= 0 {
		rest := msg[idx+len(prefix):]
		// Format: "<ip>:<port>: <reason>" or "[<ipv6>]:<port>: <reason>"
		sep := strings.Index(rest, ": ")
		remoteAddr := rest
		reason := "tls handshake failed"
		if sep > 0 {
			remoteAddr = rest[:sep]
			reason = strings.TrimSpace(rest[sep+2:])
		}
		ipStr, _ := parseRemoteIP(&rawAddr{s: remoteAddr})
		if b.onRej != nil {
			b.onRej()
		}
		blocked := b.limiter.recordFailure(ipStr, "peer.tls_rejected", reason)
		if blocked {
			log.Printf("orchd peer listener rate-limited %s for %s (%s)", ipStr, peerBlockCooldown, reason)
		}
		return len(p), nil
	}
	if msg != "" {
		log.Printf("orchd peer server: %s", msg)
	}
	return len(p), nil
}

type rawAddr struct{ s string }

func (r *rawAddr) Network() string { return "tcp" }
func (r *rawAddr) String() string  { return r.s }

func newPeerErrorLogger(h *hardenedListener) *log.Logger {
	return log.New(&tlsErrorLogBridge{
		limiter: h.limiter,
		onRej: func() {
			h.rejectedConns.Add(1)
		},
	}, "", 0)
}

func formatListenerSummary(st PeerListenerStatus) string {
	if st.LastError != "" {
		return fmt.Sprintf("%s: %s (%s)", st.Addr, st.State, st.LastError)
	}
	return fmt.Sprintf("%s: %s", st.Addr, st.State)
}
