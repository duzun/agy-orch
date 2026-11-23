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
	"time"

	"agy-orch/internal/config"
	"agy-orch/internal/state"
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

type Client struct {
	nodeID      string
	secretsDir  string
	peers       map[string]config.PeerDef
	dialTimeout time.Duration
	reqTimeout  time.Duration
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
		dialTimeout: 2500 * time.Millisecond,
		reqTimeout:  30 * time.Second,
	}
}

func (c *Client) SetDialTimeout(d time.Duration) {
	if d > 0 {
		c.dialTimeout = d
	}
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

// NewServerTLSConfig builds a TLS 1.3 mTLS config requiring client certs signed by ca.crt.
func NewServerTLSConfig(secretsDir, nodeID string) (*tls.Config, error) {
	caPool, err := loadCAPool(secretsDir)
	if err != nil {
		return nil, err
	}
	cert, err := loadNodeCert(secretsDir, nodeID)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}, nil
}

// NewClientTLSConfig builds a TLS 1.3 mTLS client config presenting <nodeID>.crt/.key and trusting ca.crt.
func NewClientTLSConfig(secretsDir, nodeID string) (*tls.Config, error) {
	caPool, err := loadCAPool(secretsDir)
	if err != nil {
		return nil, err
	}
	cert, err := loadNodeCert(secretsDir, nodeID)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      caPool,
	}, nil
}

func loadCAPool(secretsDir string) (*x509.CertPool, error) {
	caPEM, err := os.ReadFile(filepath.Join(secretsDir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("read ca.crt: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("failed to parse ca.crt")
	}
	return pool, nil
}

func loadNodeCert(secretsDir, nodeID string) (tls.Certificate, error) {
	certPath := filepath.Join(secretsDir, nodeID+".crt")
	keyPath := filepath.Join(secretsDir, nodeID+".key")
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("load keypair %s/%s: %w", certPath, keyPath, err)
	}
	return cert, nil
}

func (c *Client) httpClient() (*http.Client, error) {
	tlsCfg, err := NewClientTLSConfig(c.secretsDir, c.nodeID)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		TLSClientConfig: tlsCfg,
		DialContext: (&net.Dialer{
			Timeout:   c.dialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   c.dialTimeout,
		ResponseHeaderTimeout: c.reqTimeout,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   c.reqTimeout,
	}, nil
}

func (c *Client) doWithFailover(ctx context.Context, peerID, method, path string, payload any) (int, []byte, string, error) {
	p, ok := c.peers[peerID]
	if !ok {
		return 0, nil, "", fmt.Errorf("%w: %s", ErrPeerNotFound, peerID)
	}
	if !p.Enabled {
		return 0, nil, "", fmt.Errorf("%w: %s", ErrPeerDisabled, peerID)
	}

	var rawBody []byte
	if payload != nil {
		var err error
		rawBody, err = json.Marshal(payload)
		if err != nil {
			return 0, nil, "", err
		}
	}

	hc, err := c.httpClient()
	if err != nil {
		return 0, nil, "", err
	}

	urls := make([]string, 0, 2)
	if strings.TrimSpace(p.PrimaryURL) != "" {
		urls = append(urls, strings.TrimRight(strings.TrimSpace(p.PrimaryURL), "/"))
	}
	if strings.TrimSpace(p.FallbackURL) != "" {
		urls = append(urls, strings.TrimRight(strings.TrimSpace(p.FallbackURL), "/"))
	}
	if len(urls) == 0 {
		return 0, nil, "", fmt.Errorf("peer %s has no primary_url or fallback_url", peerID)
	}

	var lastErr error
	for _, base := range urls {
		var reader io.Reader
		if rawBody != nil {
			reader = bytes.NewReader(rawBody)
		}
		req, err := http.NewRequestWithContext(ctx, method, base+path, reader)
		if err != nil {
			lastErr = err
			continue
		}
		if rawBody != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := hc.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", base, err)
			continue
		}
		data, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			lastErr = fmt.Errorf("%s: %w", base, readErr)
			continue
		}
		return resp.StatusCode, bytes.TrimSpace(data), base, nil
	}
	return 0, nil, "", lastErr
}

func (c *Client) Health(ctx context.Context, peerID string) (map[string]any, string, error) {
	status, data, usedURL, err := c.doWithFailover(ctx, peerID, "GET", "/v1/health", nil)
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
	status, data, usedURL, err := c.doWithFailover(ctx, peerID, "GET", "/v1/capabilities", nil)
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
	status, data, usedURL, err := c.doWithFailover(ctx, peerID, "POST", "/v1/tasks", payload)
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
	status, data, usedURL, err := c.doWithFailover(ctx, peerID, "GET", "/v1/tasks/"+url.PathEscape(taskID), nil)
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
	status, data, usedURL, err := c.doWithFailover(ctx, peerID, "POST", "/v1/tasks/"+url.PathEscape(taskID)+"/cancel", map[string]any{})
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
	status, data, usedURL, err := c.doWithFailover(ctx, peerID, "POST", "/v1/tasks/"+url.PathEscape(taskID)+"/context", payload)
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
	status, data, usedURL, err := c.doWithFailover(ctx, peerID, "GET", path, nil)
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
	status, data, usedURL, err := c.doWithFailover(ctx, peerID, "GET", "/v1/remote-control", nil)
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
	status, data, usedURL, err := c.doWithFailover(ctx, peerID, "POST", "/v1/remote-control/restart", payload)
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
