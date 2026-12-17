package peer

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/duzun/agy-orch/internal/config"
	"github.com/duzun/agy-orch/internal/memory"
	"github.com/duzun/agy-orch/internal/state"
)

var (
	ErrPeerNotFound = errors.New("peer not configured")
	ErrPeerDisabled = errors.New("peer disabled")
)

type HTTPStatusError struct {
	StatusCode int
	Message    string
}

func (e *HTTPStatusError) Error() string {
	return e.Message
}

// certReloader watches ca.crt, <nodeID>.crt, and <nodeID>.key by mtime/size and reloads
// them automatically on disk updates without requiring a daemon restart.
type certReloader struct {
	caPath   string
	certPath string
	keyPath  string

	mu       sync.RWMutex
	loaded   bool
	caMod    time.Time
	caSize   int64
	certMod  time.Time
	certSize int64
	keyMod   time.Time
	keySize  int64
	gen      uint64
	cert     tls.Certificate
	caPool   *x509.CertPool
}

func newCertReloader(secretsDir, nodeID string) *certReloader {
	return &certReloader{
		caPath:   filepath.Join(secretsDir, "ca.crt"),
		certPath: filepath.Join(secretsDir, nodeID+".crt"),
		keyPath:  filepath.Join(secretsDir, nodeID+".key"),
	}
}

func (r *certReloader) load() (tls.Certificate, *x509.CertPool, uint64, error) {
	caInfo, caErr := os.Stat(r.caPath)
	certInfo, certErr := os.Stat(r.certPath)
	keyInfo, keyErr := os.Stat(r.keyPath)

	r.mu.RLock()
	if r.loaded && caErr == nil && certErr == nil && keyErr == nil &&
		caInfo.ModTime().Equal(r.caMod) && caInfo.Size() == r.caSize &&
		certInfo.ModTime().Equal(r.certMod) && certInfo.Size() == r.certSize &&
		keyInfo.ModTime().Equal(r.keyMod) && keyInfo.Size() == r.keySize {
		c, p, g := r.cert, r.caPool, r.gen
		r.mu.RUnlock()
		return c, p, g, nil
	}
	r.mu.RUnlock()

	r.mu.Lock()
	defer r.mu.Unlock()

	if caErr != nil || certErr != nil || keyErr != nil {
		if r.loaded {
			// Preserve last-known-good keypair during transient atomic replace windows.
			return r.cert, r.caPool, r.gen, nil
		}
		if caErr != nil {
			return tls.Certificate{}, nil, 0, fmt.Errorf("stat ca.crt: %w", caErr)
		}
		if certErr != nil {
			return tls.Certificate{}, nil, 0, fmt.Errorf("stat %s: %w", r.certPath, certErr)
		}
		return tls.Certificate{}, nil, 0, fmt.Errorf("stat %s: %w", r.keyPath, keyErr)
	}

	if r.loaded &&
		caInfo.ModTime().Equal(r.caMod) && caInfo.Size() == r.caSize &&
		certInfo.ModTime().Equal(r.certMod) && certInfo.Size() == r.certSize &&
		keyInfo.ModTime().Equal(r.keyMod) && keyInfo.Size() == r.keySize {
		return r.cert, r.caPool, r.gen, nil
	}

	caPool, err := loadCAPoolFile(r.caPath)
	if err != nil {
		if r.loaded {
			return r.cert, r.caPool, r.gen, nil
		}
		return tls.Certificate{}, nil, 0, err
	}
	cert, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		if r.loaded {
			return r.cert, r.caPool, r.gen, nil
		}
		return tls.Certificate{}, nil, 0, fmt.Errorf("load keypair %s/%s: %w", r.certPath, r.keyPath, err)
	}

	r.cert = cert
	r.caPool = caPool
	r.caMod, r.caSize = caInfo.ModTime(), caInfo.Size()
	r.certMod, r.certSize = certInfo.ModTime(), certInfo.Size()
	r.keyMod, r.keySize = keyInfo.ModTime(), keyInfo.Size()
	r.loaded = true
	r.gen++
	return r.cert, r.caPool, r.gen, nil
}

type stickyRoute struct {
	url       string
	expiresAt time.Time
}

type cachedHTTPClient struct {
	client *http.Client
	tr     *http.Transport
	gen    uint64
}

type Client struct {
	nodeID      string
	secretsDir  string
	peers       map[string]config.PeerDef
	dialTimeout time.Duration
	reqTimeout  time.Duration
	stickyTTL   time.Duration
	nowFn       func() time.Time
	reloader    *certReloader

	mu      sync.Mutex
	sticky  map[string]stickyRoute
	clients map[string]cachedHTTPClient
}

func NewClient(nodeID, secretsDir string, peers []config.PeerDef) *Client {
	pm := make(map[string]config.PeerDef, len(peers))
	for _, p := range peers {
		pm[p.NodeID] = p
	}
	return &Client{
		nodeID:      nodeID,
		secretsDir:  secretsDir,
		peers:       pm,
		dialTimeout: 1500 * time.Millisecond,
		reqTimeout:  30 * time.Second,
		stickyTTL:   60 * time.Second,
		nowFn:       time.Now,
		reloader:    newCertReloader(secretsDir, nodeID),
		sticky:      make(map[string]stickyRoute),
		clients:     make(map[string]cachedHTTPClient),
	}
}

func (c *Client) SetDialTimeout(d time.Duration) {
	if d > 0 {
		c.dialTimeout = d
	}
}

func (c *Client) SetStickyTTL(d time.Duration) {
	if d >= 0 {
		c.mu.Lock()
		c.stickyTTL = d
		c.mu.Unlock()
	}
}

func (c *Client) DialTimeoutForPeer(peerID string) time.Duration {
	if p, ok := c.peers[peerID]; ok && p.DialTimeoutMS > 0 {
		return time.Duration(p.DialTimeoutMS) * time.Millisecond
	}
	return c.dialTimeout
}

func (c *Client) GetPeer(nodeID string) (config.PeerDef, bool) {
	p, ok := c.peers[nodeID]
	return p, ok
}

func (c *Client) ListPeers() []config.PeerDef {
	out := make([]config.PeerDef, 0, len(c.peers))
	for _, p := range c.peers {
		out = append(out, p)
	}
	return out
}

// NewServerTLSConfig builds a TLS 1.3 mTLS config requiring client certs signed by ca.crt
// with automatic mtime-based hot-reload for both server keypair and ClientCAs.
func NewServerTLSConfig(secretsDir, nodeID string) (*tls.Config, error) {
	reloader := newCertReloader(secretsDir, nodeID)
	cert, caPool, _, err := reloader.load()
	if err != nil {
		return nil, err
	}
	base := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		curCert, curPool, _, lErr := reloader.load()
		if lErr != nil {
			return nil, lErr
		}
		return &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{curCert},
			ClientCAs:    curPool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		}, nil
	}
	return base, nil
}

// NewClientTLSConfig builds a TLS 1.3 mTLS client config presenting <nodeID>.crt/.key and trusting ca.crt.
func NewClientTLSConfig(secretsDir, nodeID string) (*tls.Config, error) {
	return NewPeerClientTLSConfig(secretsDir, nodeID, "", "")
}

// NewPeerClientTLSConfig builds a TLS 1.3 mTLS client config with optional explicit SNI/SAN
// serverName (for dialing raw/dynamic public IPs or NAT port-forwards without InsecureSkipVerify),
// optional strict server CN pinning to targetNodeID, and live mtime-based client cert hot-reload.
func NewPeerClientTLSConfig(secretsDir, localNodeID, targetNodeID, serverName string) (*tls.Config, error) {
	reloader := newCertReloader(secretsDir, localNodeID)
	return buildClientTLSConfig(reloader, targetNodeID, serverName)
}

func buildClientTLSConfig(reloader *certReloader, targetNodeID, serverName string) (*tls.Config, error) {
	cert, caPool, _, err := reloader.load()
	if err != nil {
		return nil, err
	}
	targetNodeID = strings.TrimSpace(targetNodeID)
	serverName = strings.TrimSpace(serverName)
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      caPool,
		ServerName:   serverName,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			curCert, _, _, lErr := reloader.load()
			if lErr != nil {
				return nil, lErr
			}
			return &curCert, nil
		},
	}
	if targetNodeID != "" {
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("peer presented no server certificate")
			}
			cn := strings.TrimSpace(cs.PeerCertificates[0].Subject.CommonName)
			if cn != targetNodeID {
				return fmt.Errorf("peer certificate CN %q does not match expected node %q", cn, targetNodeID)
			}
			return nil
		}
	}
	return cfg, nil
}

func loadCAPoolFile(caPath string) (*x509.CertPool, error) {
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read ca.crt: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("failed to parse ca.crt")
	}
	return pool, nil
}

func (c *Client) httpClientForPeer(p config.PeerDef) (*http.Client, error) {
	_, _, gen, err := c.reloader.load()
	if err != nil {
		return nil, err
	}
	dialTimeout := c.DialTimeoutForPeer(p.NodeID)
	cacheKey := fmt.Sprintf("%s|%s|%d", p.NodeID, strings.TrimSpace(p.TLSServerName), dialTimeout)

	c.mu.Lock()
	if cached, ok := c.clients[cacheKey]; ok && cached.gen == gen {
		c.mu.Unlock()
		return cached.client, nil
	}
	prev, hadPrev := c.clients[cacheKey]
	c.mu.Unlock()

	tlsCfg, err := buildClientTLSConfig(c.reloader, p.NodeID, p.TLSServerName)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		TLSClientConfig: tlsCfg,
		DialContext: (&net.Dialer{
			Timeout:   dialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: c.reqTimeout,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       60 * time.Second,
	}
	hc := &http.Client{
		Transport: tr,
		Timeout:   c.reqTimeout,
	}

	c.mu.Lock()
	c.clients[cacheKey] = cachedHTTPClient{client: hc, tr: tr, gen: gen}
	c.mu.Unlock()
	if hadPrev && prev.tr != nil {
		prev.tr.CloseIdleConnections()
	}
	return hc, nil
}

func (c *Client) candidateURLs(peerID string, baseURLs []string, preferPriorityOrder bool) []string {
	if preferPriorityOrder || len(baseURLs) <= 1 {
		return baseURLs
	}
	c.mu.Lock()
	sr, ok := c.sticky[peerID]
	now := c.nowFn()
	if ok && now.After(sr.expiresAt) {
		delete(c.sticky, peerID)
		ok = false
	}
	c.mu.Unlock()
	if !ok || sr.url == "" {
		return baseURLs
	}
	found := false
	for _, u := range baseURLs {
		if u == sr.url {
			found = true
			break
		}
	}
	if !found || baseURLs[0] == sr.url {
		return baseURLs
	}
	ordered := make([]string, 0, len(baseURLs))
	ordered = append(ordered, sr.url)
	for _, u := range baseURLs {
		if u != sr.url {
			ordered = append(ordered, u)
		}
	}
	return ordered
}

func (c *Client) setStickyURL(peerID, activeURL string) {
	c.mu.Lock()
	if c.stickyTTL > 0 && activeURL != "" {
		c.sticky[peerID] = stickyRoute{
			url:       activeURL,
			expiresAt: c.nowFn().Add(c.stickyTTL),
		}
	}
	c.mu.Unlock()
}

func (c *Client) clearStickyURL(peerID, failedURL string) {
	c.mu.Lock()
	if sr, ok := c.sticky[peerID]; ok && (failedURL == "" || sr.url == failedURL) {
		delete(c.sticky, peerID)
	}
	c.mu.Unlock()
}

func (c *Client) doWithFailover(ctx context.Context, peerID, method, path string, payload any, preferPriorityOrder bool) (int, []byte, string, error) {
	p, ok := c.peers[peerID]
	if !ok {
		return 0, nil, "", fmt.Errorf("%w: %s", ErrPeerNotFound, peerID)
	}
	if !p.Enabled {
		return 0, nil, "", fmt.Errorf("%w: %s", ErrPeerDisabled, peerID)
	}

	rawURLs := p.EffectiveURLs()
	if len(rawURLs) == 0 {
		return 0, nil, "", fmt.Errorf("peer %s has no configured URLs", peerID)
	}
	validURLs := make([]string, 0, len(rawURLs))
	for _, u := range rawURLs {
		clean, err := config.ValidatePeerURL(u)
		if err != nil {
			return 0, nil, "", fmt.Errorf("peer %s: %w", peerID, err)
		}
		validURLs = append(validURLs, clean)
	}

	var rawBody []byte
	if payload != nil {
		var err error
		rawBody, err = json.Marshal(payload)
		if err != nil {
			return 0, nil, "", err
		}
	}

	hc, err := c.httpClientForPeer(p)
	if err != nil {
		return 0, nil, "", err
	}

	orderedURLs := c.candidateURLs(peerID, validURLs, preferPriorityOrder)

	var lastErr error
	for _, base := range orderedURLs {
		if ctx.Err() != nil {
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			break
		}
		var reader io.Reader
		if rawBody != nil {
			reader = bytes.NewReader(rawBody)
		}
		req, err := http.NewRequestWithContext(ctx, method, base+path, reader)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Accept", "application/json")
		if rawBody != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := hc.Do(req)
		if err != nil {
			c.clearStickyURL(peerID, base)
			lastErr = fmt.Errorf("%s: %w", base, err)
			continue
		}
		data, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			c.clearStickyURL(peerID, base)
			lastErr = fmt.Errorf("%s: %w", base, readErr)
			continue
		}
		c.setStickyURL(peerID, base)
		return resp.StatusCode, bytes.TrimSpace(data), base, nil
	}
	return 0, nil, "", lastErr
}

// Health probes the peer in strict priority order (WireGuard -> LAN -> Internet) so traffic
// automatically fails back to higher-priority routes as soon as they become reachable again.
func (c *Client) Health(ctx context.Context, peerID string) (map[string]any, string, error) {
	status, data, usedURL, err := c.doWithFailover(ctx, peerID, "GET", "/v1/health", nil, true)
	if err != nil {
		return nil, usedURL, err
	}
	if status >= 400 {
		return nil, usedURL, fmt.Errorf("peer health HTTP %d: %s", status, string(data))
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, usedURL, err
	}
	return out, usedURL, nil
}

func (c *Client) Capabilities(ctx context.Context, peerID string) (map[string]any, string, error) {
	status, data, usedURL, err := c.doWithFailover(ctx, peerID, "GET", "/v1/capabilities", nil, false)
	if err != nil {
		return nil, usedURL, err
	}
	if status >= 400 {
		return nil, usedURL, fmt.Errorf("peer capabilities HTTP %d: %s", status, string(data))
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, usedURL, err
	}
	return out, usedURL, nil
}

// SubmitTask forwards a task to peerID. HTTP 409 with {"duplicate": true, "task": ...}
// is treated as idempotent success.
func (c *Client) SubmitTask(ctx context.Context, peerID string, payload any) (*state.Task, bool, string, error) {
	status, data, usedURL, err := c.doWithFailover(ctx, peerID, "POST", "/v1/tasks", payload, false)
	if err != nil {
		return nil, false, usedURL, err
	}
	var resp struct {
		Duplicate bool        `json:"duplicate"`
		Task      *state.Task `json:"task"`
		Error     string      `json:"error"`
	}
	_ = json.Unmarshal(data, &resp)

	if status == http.StatusConflict && resp.Duplicate && resp.Task != nil {
		return resp.Task, true, usedURL, nil
	}
	if status >= 400 {
		msg := resp.Error
		if msg == "" {
			msg = string(data)
		}
		return nil, false, usedURL, fmt.Errorf("peer submit HTTP %d: %s", status, msg)
	}
	if resp.Task == nil {
		return nil, false, usedURL, fmt.Errorf("peer submit missing task in response: %s", string(data))
	}
	return resp.Task, false, usedURL, nil
}

func (c *Client) GetTask(ctx context.Context, peerID, taskID string) (map[string]any, string, error) {
	status, data, usedURL, err := c.doWithFailover(ctx, peerID, "GET", "/v1/tasks/"+url.PathEscape(taskID), nil, false)
	if err != nil {
		return nil, usedURL, err
	}
	if status >= 400 {
		return nil, usedURL, fmt.Errorf("peer get task HTTP %d: %s", status, string(data))
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, usedURL, err
	}
	return out, usedURL, nil
}

func (c *Client) CancelTask(ctx context.Context, peerID, taskID string) (map[string]any, string, error) {
	status, data, usedURL, err := c.doWithFailover(ctx, peerID, "POST", "/v1/tasks/"+url.PathEscape(taskID)+"/cancel", map[string]any{}, false)
	if err != nil {
		return nil, usedURL, err
	}
	if status >= 400 {
		return nil, usedURL, fmt.Errorf("peer cancel task HTTP %d: %s", status, string(data))
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, usedURL, err
	}
	return out, usedURL, nil
}

func (c *Client) SendContext(ctx context.Context, peerID, taskID string, payload any) (map[string]any, string, error) {
	status, data, usedURL, err := c.doWithFailover(ctx, peerID, "POST", "/v1/tasks/"+url.PathEscape(taskID)+"/context", payload, false)
	if err != nil {
		return nil, usedURL, err
	}
	if status >= 400 {
		return nil, usedURL, fmt.Errorf("peer context HTTP %d: %s", status, string(data))
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, usedURL, err
	}
	return out, usedURL, nil
}

func (c *Client) ListEventsSince(ctx context.Context, peerID string, sinceID int64, limit int) (map[string]any, string, error) {
	path := fmt.Sprintf("/v1/events?since_id=%d&limit=%d", sinceID, limit)
	status, data, usedURL, err := c.doWithFailover(ctx, peerID, "GET", path, nil, false)
	if err != nil {
		return nil, usedURL, err
	}
	if status >= 400 {
		return nil, usedURL, fmt.Errorf("peer events HTTP %d: %s", status, string(data))
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, usedURL, err
	}
	return out, usedURL, nil
}

func (c *Client) RemoteControlStatus(ctx context.Context, peerID string) (map[string]any, string, error) {
	status, data, usedURL, err := c.doWithFailover(ctx, peerID, "GET", "/v1/remote-control", nil, false)
	if err != nil {
		return nil, usedURL, err
	}
	if status >= 400 {
		return nil, usedURL, &HTTPStatusError{
			StatusCode: status,
			Message:    fmt.Sprintf("peer remote-control HTTP %d: %s", status, string(data)),
		}
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, usedURL, err
	}
	return out, usedURL, nil
}

func (c *Client) RemoteControlRestart(ctx context.Context, peerID, reason string) (map[string]any, string, error) {
	payload := map[string]any{}
	if strings.TrimSpace(reason) != "" {
		payload["reason"] = strings.TrimSpace(reason)
	}
	status, data, usedURL, err := c.doWithFailover(ctx, peerID, "POST", "/v1/remote-control/restart", payload, false)
	if err != nil {
		return nil, usedURL, err
	}
	if status >= 400 {
		return nil, usedURL, &HTTPStatusError{
			StatusCode: status,
			Message:    fmt.Sprintf("peer remote-control restart HTTP %d: %s", status, string(data)),
		}
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, usedURL, err
	}
	return out, usedURL, nil
}

// RemoteControlWake idempotently wakes a peer's Remote Control daemon out of standby over mTLS.
func (c *Client) RemoteControlWake(ctx context.Context, peerID, reason string) (map[string]any, string, error) {
	payload := map[string]any{}
	if strings.TrimSpace(reason) != "" {
		payload["reason"] = strings.TrimSpace(reason)
	}
	status, data, usedURL, err := c.doWithFailover(ctx, peerID, "POST", "/v1/remote-control/wake", payload, false)
	if err != nil {
		return nil, usedURL, err
	}
	if status >= 400 {
		return nil, usedURL, &HTTPStatusError{
			StatusCode: status,
			Message:    fmt.Sprintf("peer remote-control wake HTTP %d: %s", status, string(data)),
		}
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, usedURL, err
	}
	return out, usedURL, nil
}

// SyncMemory performs a single bidirectional CRDT delta sync round-trip with a peer over mTLS.
func (c *Client) SyncMemory(ctx context.Context, peerID string, req memory.SyncRequest) (memory.SyncResponse, string, error) {
	status, data, usedURL, err := c.doWithFailover(ctx, peerID, "POST", "/v1/memory/sync", req, false)
	if err != nil {
		return memory.SyncResponse{}, usedURL, err
	}
	if status >= 400 {
		return memory.SyncResponse{}, usedURL, &HTTPStatusError{
			StatusCode: status,
			Message:    fmt.Sprintf("peer memory sync HTTP %d: %s", status, string(data)),
		}
	}
	var out memory.SyncResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return memory.SyncResponse{}, usedURL, err
	}
	return out, usedURL, nil
}
