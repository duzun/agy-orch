package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync"
	"syscall"
	"time"

	"github.com/duzun/agy-orch/internal/config"
)

// PeerListenerStatus describes the live binding status of one configured peer_listen address.
type PeerListenerStatus struct {
	Addr          string `json:"addr"`
	State         string `json:"state"` // "bound", "pending", "error"
	LastError     string `json:"last_error,omitempty"`
	BoundSince    string `json:"bound_since,omitempty"`
	LastAttemptAt string `json:"last_attempt_at,omitempty"`
	ActiveConns   int64  `json:"active_conns,omitempty"`
	RejectedConns int64  `json:"rejected_conns,omitempty"`
}

type peerListenerSlot struct {
	addr     string
	ipStr    string
	status   PeerListenerStatus
	srv      *http.Server
	hardened *hardenedListener
}

// PeerListenerManager dynamically binds, monitors, and rebinds mTLS peer_listen addresses
// without crashing the local orchd daemon when optional network interfaces (e.g. WireGuard)
// are absent or bounce.
type PeerListenerManager struct {
	tlsCfg   *tls.Config
	handler  http.Handler
	nodeID   string
	audit    func(actor, action, target string, details any)
	interval time.Duration
	secCfg   config.PeerSecurityConfig

	listenFn   func(network, address string) (net.Listener, error)
	localIPsFn func() (map[string]bool, error)
	nowFn      func() time.Time

	mu     sync.Mutex
	slots  []*peerListenerSlot
	closed bool
	wg     sync.WaitGroup
}

func NewPeerListenerManager(
	addrs []string,
	tlsCfg *tls.Config,
	handler http.Handler,
	nodeID string,
	audit func(actor, action, target string, details any),
) *PeerListenerManager {
	slots := make([]*peerListenerSlot, 0, len(addrs))
	for _, addr := range addrs {
		ipStr := ""
		if host, _, err := net.SplitHostPort(addr); err == nil {
			if ip := net.ParseIP(host); ip != nil {
				ipStr = ip.String()
			}
		}
		slots = append(slots, &peerListenerSlot{
			addr:  addr,
			ipStr: ipStr,
			status: PeerListenerStatus{
				Addr:  addr,
				State: "pending",
			},
		})
	}
	return &PeerListenerManager{
		tlsCfg:     tlsCfg,
		handler:    handler,
		nodeID:     nodeID,
		audit:      audit,
		interval:   5 * time.Second,
		secCfg:     config.DefaultPeerSecurityConfig(),
		listenFn:   net.Listen,
		localIPsFn: enumerateLocalIPs,
		nowFn:      time.Now,
		slots:      slots,
	}
}

func (m *PeerListenerManager) SetSecurityConfig(cfg config.PeerSecurityConfig) {
	norm, err := cfg.Normalized()
	if err != nil {
		return
	}
	m.mu.Lock()
	m.secCfg = norm
	m.mu.Unlock()
}

func (m *PeerListenerManager) SetReconcileInterval(d time.Duration) {
	if d <= 0 {
		return
	}
	m.mu.Lock()
	m.interval = d
	m.mu.Unlock()
}

func enumerateLocalIPs() (map[string]bool, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	ips := make(map[string]bool)
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			switch v := a.(type) {
			case *net.IPNet:
				if v.IP != nil {
					ips[v.IP.String()] = true
				}
			case *net.IPAddr:
				if v.IP != nil {
					ips[v.IP.String()] = true
				}
			}
		}
	}
	return ips, nil
}

// Start runs an immediate reconciliation pass and then continuously reconciles peer listeners
// until ctx is cancelled.
func (m *PeerListenerManager) Start(ctx context.Context) {
	m.Reconcile(ctx)
	m.mu.Lock()
	interval := m.interval
	m.mu.Unlock()
	if interval <= 0 {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.Reconcile(ctx)
		}
	}
}

// Reconcile checks local interface IPs and binds newly available peer_listen addresses or
// cleanly releases listeners whose interface IP has vanished.
func (m *PeerListenerManager) Reconcile(ctx context.Context) {
	if ctx != nil && ctx.Err() != nil {
		return
	}
	var localIPs map[string]bool
	if m.localIPsFn != nil {
		if ips, err := m.localIPsFn(); err == nil {
			localIPs = ips
		}
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	now := m.nowFn().UTC()
	nowStr := now.Format(time.RFC3339)

	type toShutdown struct {
		addr string
		srv  *http.Server
	}
	type auditEvt struct {
		action  string
		target  string
		details map[string]any
	}
	var dropServers []toShutdown
	var audits []auditEvt

	for _, slot := range m.slots {
		ipPresent := true
		if localIPs != nil && slot.ipStr != "" {
			ipPresent = localIPs[slot.ipStr]
		}

		// Case 1: Currently bound
		if slot.srv != nil {
			if !ipPresent {
				dropServers = append(dropServers, toShutdown{addr: slot.addr, srv: slot.srv})
				slot.srv = nil
				slot.hardened = nil
				prevState := slot.status.State
				slot.status.State = "pending"
				slot.status.BoundSince = ""
				slot.status.LastAttemptAt = nowStr
				slot.status.LastError = "interface IP not currently assigned"
				if prevState != "pending" {
					log.Printf("orchd peer listener %s unbound (interface IP vanished); waiting to rebind", slot.addr)
					audits = append(audits, auditEvt{
						action: "peer_listener.unbound",
						target: slot.addr,
						details: map[string]any{
							"node_id": m.nodeID,
							"reason":  "interface_ip_absent",
						},
					})
				}
			}
			continue
		}

		// Case 2: Not bound, and IP is absent
		if !ipPresent {
			prevState := slot.status.State
			prevErr := slot.status.LastError
			slot.status.State = "pending"
			slot.status.LastAttemptAt = nowStr
			slot.status.LastError = "interface IP not currently assigned"
			if prevState != "pending" || prevErr == "" {
				log.Printf("orchd peer listener %s pending (interface IP not currently assigned); local API stays active", slot.addr)
				audits = append(audits, auditEvt{
					action: "peer_listener.pending",
					target: slot.addr,
					details: map[string]any{
						"node_id": m.nodeID,
						"error":   slot.status.LastError,
					},
				})
			}
			continue
		}

		// Case 3: Not bound, IP is present -> attempt bind
		slot.status.LastAttemptAt = nowStr
		ln, err := m.listenFn("tcp", slot.addr)
		if err != nil {
			newState := "error"
			if errors.Is(err, syscall.EADDRNOTAVAIL) {
				newState = "pending"
			}
			errStr := err.Error()
			changed := slot.status.State != newState || slot.status.LastError != errStr
			slot.status.State = newState
			slot.status.LastError = errStr
			if changed {
				log.Printf("orchd peer listener %s %s: %v", slot.addr, newState, err)
				audits = append(audits, auditEvt{
					action: "peer_listener." + newState,
					target: slot.addr,
					details: map[string]any{
						"node_id": m.nodeID,
						"error":   errStr,
					},
				})
			}
			continue
		}

		hl := newHardenedListener(ln, m.secCfg, m.nodeID, m.audit)
		serveLn := net.Listener(hl)
		if m.tlsCfg != nil {
			serveLn = tls.NewListener(hl, m.tlsCfg)
		}
		handshakeTimeout := time.Duration(m.secCfg.HandshakeTimeoutSec) * time.Second
		if handshakeTimeout <= 0 {
			handshakeTimeout = 5 * time.Second
		}
		ps := &http.Server{
			Addr:              slot.addr,
			Handler:           m.handler,
			ReadHeaderTimeout: handshakeTimeout,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    32 << 10,
			ErrorLog:          newPeerErrorLogger(hl),
		}
		slot.srv = ps
		slot.hardened = hl
		slot.status.State = "bound"
		slot.status.LastError = ""
		slot.status.BoundSince = nowStr

		log.Printf("orchd mTLS peer listener bound on https://%s (node=%s)", slot.addr, m.nodeID)
		audits = append(audits, auditEvt{
			action: "peer_listener.bound",
			target: slot.addr,
			details: map[string]any{
				"node_id": m.nodeID,
			},
		})

		m.wg.Add(1)
		go func(s *peerListenerSlot, httpSrv *http.Server, l net.Listener) {
			defer m.wg.Done()
			err := httpSrv.Serve(l)
			if err == nil || errors.Is(err, http.ErrServerClosed) {
				return
			}
			m.mu.Lock()
			if !m.closed && s.srv == httpSrv {
				s.srv = nil
				s.hardened = nil
				s.status.State = "error"
				s.status.BoundSince = ""
				s.status.LastError = err.Error()
				log.Printf("orchd peer listener %s exited unexpectedly: %v", s.addr, err)
			}
			m.mu.Unlock()
		}(slot, ps, serveLn)
	}
	m.mu.Unlock()

	for _, d := range dropServers {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = d.srv.Shutdown(shutCtx)
		cancel()
	}
	if m.audit != nil {
		for _, ev := range audits {
			m.audit("system", ev.action, ev.target, ev.details)
		}
	}
}

// Snapshot returns a thread-safe copy of all configured peer listener statuses.
func (m *PeerListenerManager) Snapshot() []PeerListenerStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]PeerListenerStatus, len(m.slots))
	for i, s := range m.slots {
		st := s.status
		if s.hardened != nil {
			st.ActiveConns, st.RejectedConns = s.hardened.stats()
		}
		out[i] = st
	}
	return out
}

// Shutdown stops reconciliation and gracefully closes all active peer listeners.
func (m *PeerListenerManager) Shutdown(ctx context.Context) error {
	m.mu.Lock()
	m.closed = true
	var servers []*http.Server
	for _, slot := range m.slots {
		if slot.srv != nil {
			servers = append(servers, slot.srv)
			slot.srv = nil
			slot.hardened = nil
			slot.status.State = "pending"
			slot.status.BoundSince = ""
		}
	}
	m.mu.Unlock()

	var firstErr error
	for _, s := range servers {
		if err := s.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("shutdown peer listener %s: %w", s.Addr, err)
		}
	}
	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		if firstErr == nil {
			firstErr = ctx.Err()
		}
	}
	return firstErr
}
