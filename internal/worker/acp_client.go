package worker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type acpRPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *acpRPCError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("acp rpc error %d: %s", e.Code, e.Message)
}

type acpRPCMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *acpRPCError    `json:"error,omitempty"`
}

type acpRPCResponse struct {
	Result json.RawMessage
	Err    error
}

type acpPermissionLocation struct {
	Path string `json:"path"`
	Line int    `json:"line,omitempty"`
}

type acpPermissionToolCall struct {
	ToolCallID string                  `json:"toolCallId,omitempty"`
	Title      string                  `json:"title,omitempty"`
	Kind       string                  `json:"kind,omitempty"`
	Locations  []acpPermissionLocation `json:"locations,omitempty"`
	RawInput   json.RawMessage         `json:"rawInput,omitempty"`
}

type acpPermissionOption struct {
	OptionID string `json:"optionId"`
	Name     string `json:"name,omitempty"`
	Kind     string `json:"kind,omitempty"`
}

type acpPermissionRequest struct {
	SessionID string                `json:"sessionId"`
	ToolCall  acpPermissionToolCall `json:"toolCall"`
	Options   []acpPermissionOption `json:"options,omitempty"`
}

type acpPermissionOutcome struct {
	Outcome  string `json:"outcome"`            // "selected" | "cancelled"
	OptionID string `json:"optionId,omitempty"` // required when outcome == "selected"
}

type acpPermissionResponse struct {
	Outcome acpPermissionOutcome `json:"outcome"`
}

type acpUpdateHandler func(params json.RawMessage)
type acpPermissionHandler func(req acpPermissionRequest) acpPermissionResponse

type acpPromptResult struct {
	StopReason string
	Raw        json.RawMessage
}

type acpClient struct {
	bin       string
	killGrace time.Duration

	cmd      *exec.Cmd
	pgid     int
	stdin    io.WriteCloser
	writeMu  sync.Mutex
	nextID   atomic.Int64
	waitDone chan struct{}
	deadCh   chan struct{}
	deadOnce sync.Once

	pendingMu sync.Mutex
	pending   map[int64]chan acpRPCResponse
	closed    bool

	handlerMu      sync.RWMutex
	updateHandlers map[string]acpUpdateHandler
	permHandlers   map[string]acpPermissionHandler

	stderrMu  sync.Mutex
	stderrBuf bytes.Buffer

	initResult json.RawMessage
}

type acpClientOptions struct {
	env                          []string
	includeDefaultCustomizations bool
}

func startACPClient(ctx context.Context, agyBin string, killGrace time.Duration) (*acpClient, error) {
	return startACPClientWithOptions(ctx, agyBin, killGrace, acpClientOptions{
		env:                          SanitizedWorkerEnv(),
		includeDefaultCustomizations: false,
	})
}

func startACPClientWithOptions(ctx context.Context, agyBin string, killGrace time.Duration, opts acpClientOptions) (*acpClient, error) {
	if killGrace <= 0 {
		killGrace = 2 * time.Second
	}
	args := []string{"acp", "--stdio", "--process-per-session", "--sandbox"}
	if !opts.includeDefaultCustomizations {
		args = append(args, "--include-default-customizations=false")
	}
	cmd := exec.Command(agyBin, args...)
	if len(opts.env) > 0 {
		cmd.Env = append([]string(nil), opts.env...)
	} else {
		cmd.Env = SanitizedWorkerEnv()
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("acp stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		stdin.Close()
		return nil, fmt.Errorf("acp stdout pipe: %w", err)
	}

	c := &acpClient{
		bin:            agyBin,
		killGrace:      killGrace,
		cmd:            cmd,
		stdin:          stdin,
		waitDone:       make(chan struct{}),
		deadCh:         make(chan struct{}),
		pending:        make(map[int64]chan acpRPCResponse),
		updateHandlers: make(map[string]acpUpdateHandler),
		permHandlers:   make(map[string]acpPermissionHandler),
	}
	cmd.Stderr = &acpCappedStderr{c: c, limit: 64 * 1024}

	if err := cmd.Start(); err != nil {
		stdin.Close()
		return nil, fmt.Errorf("start agy acp: %w", err)
	}
	c.pgid = cmd.Process.Pid

	go c.readLoop(stdout)
	go func() {
		_ = cmd.Wait()
		close(c.waitDone)
		c.markDead(errors.New("acp process exited"))
	}()

	initCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	initParams := map[string]any{
		"protocolVersion":    1,
		"clientCapabilities": map[string]any{},
		"clientInfo": map[string]any{
			"name":    "agy-orch",
			"version": "0.3.0",
		},
	}
	res, err := c.call(initCtx, "initialize", initParams)
	if err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("acp initialize: %w (stderr: %s)", err, strings.TrimSpace(c.StderrText()))
	}
	c.initResult = res
	return c, nil
}

type acpCappedStderr struct {
	c     *acpClient
	limit int
}

func (w *acpCappedStderr) Write(p []byte) (int, error) {
	w.c.stderrMu.Lock()
	defer w.c.stderrMu.Unlock()
	if w.c.stderrBuf.Len()+len(p) > w.limit {
		// Keep the trailing half so recent errors remain visible
		keep := w.limit / 2
		b := w.c.stderrBuf.Bytes()
		if len(b) > keep {
			tail := make([]byte, keep)
			copy(tail, b[len(b)-keep:])
			w.c.stderrBuf.Reset()
			w.c.stderrBuf.Write(tail)
		}
	}
	rem := w.limit - w.c.stderrBuf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = w.c.stderrBuf.Write(p[len(p)-rem:])
		} else {
			_, _ = w.c.stderrBuf.Write(p)
		}
	}
	return len(p), nil
}

func (c *acpClient) StderrText() string {
	c.stderrMu.Lock()
	defer c.stderrMu.Unlock()
	return c.stderrBuf.String()
}

func (c *acpClient) PID() int {
	return c.pgid
}

func (c *acpClient) IsAlive() bool {
	select {
	case <-c.deadCh:
		return false
	default:
		return true
	}
}

func (c *acpClient) markDead(cause error) {
	c.deadOnce.Do(func() {
		close(c.deadCh)
	})
	c.pendingMu.Lock()
	c.closed = true
	for id, ch := range c.pending {
		delete(c.pending, id)
		select {
		case ch <- acpRPCResponse{Err: cause}:
		default:
		}
	}
	c.pendingMu.Unlock()
}

func (c *acpClient) readLoop(r io.Reader) {
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 && trimmed[0] == '{' {
				c.handleIncoming(trimmed)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				c.markDead(errors.New("acp stdout EOF"))
			} else {
				c.markDead(fmt.Errorf("acp stdout read: %w", err))
			}
			return
		}
	}
}

func (c *acpClient) handleIncoming(raw []byte) {
	var msg acpRPCMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return
	}

	hasID := len(msg.ID) > 0 && string(bytes.TrimSpace(msg.ID)) != "null"

	// 1. Response to an outbound request
	if msg.Method == "" && hasID {
		var id int64
		if err := json.Unmarshal(msg.ID, &id); err != nil {
			return
		}
		c.pendingMu.Lock()
		ch, ok := c.pending[id]
		if ok {
			delete(c.pending, id)
		}
		c.pendingMu.Unlock()
		if ok {
			var respErr error
			if msg.Error != nil {
				respErr = msg.Error
			}
			ch <- acpRPCResponse{Result: msg.Result, Err: respErr}
		}
		return
	}

	// 2. Notification from server (e.g. session/update)
	if msg.Method != "" && !hasID {
		if msg.Method == "session/update" {
			var envelope struct {
				SessionID string `json:"sessionId"`
			}
			if json.Unmarshal(msg.Params, &envelope) == nil && envelope.SessionID != "" {
				c.handlerMu.RLock()
				h := c.updateHandlers[envelope.SessionID]
				c.handlerMu.RUnlock()
				if h != nil {
					cp := make([]byte, len(msg.Params))
					copy(cp, msg.Params)
					h(cp)
				}
			}
		}
		return
	}

	// 3. Server -> Client request (e.g. session/request_permission)
	if msg.Method != "" && hasID {
		idCopy := make([]byte, len(msg.ID))
		copy(idCopy, msg.ID)
		paramsCopy := make([]byte, len(msg.Params))
		copy(paramsCopy, msg.Params)
		go c.handleServerRequest(idCopy, msg.Method, paramsCopy)
	}
}

func (c *acpClient) handleServerRequest(id json.RawMessage, method string, params json.RawMessage) {
	if method == "session/request_permission" {
		var req acpPermissionRequest
		if err := json.Unmarshal(params, &req); err != nil {
			_ = c.writeJSON(map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"error":   map[string]any{"code": -32602, "message": "invalid permission params: " + err.Error()},
			})
			return
		}
		c.handlerMu.RLock()
		h := c.permHandlers[req.SessionID]
		c.handlerMu.RUnlock()

		resp := acpPermissionResponse{
			Outcome: acpPermissionOutcome{Outcome: "cancelled"},
		}
		if h != nil {
			resp = h(req)
		}
		_ = c.writeJSON(map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"result":  resp,
		})
		return
	}

	_ = c.writeJSON(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": -32601, "message": "unsupported client method: " + method},
	})
}

func (c *acpClient) SetSessionHandlers(sessionID string, onUpdate acpUpdateHandler, onPerm acpPermissionHandler) {
	c.handlerMu.Lock()
	if onUpdate != nil {
		c.updateHandlers[sessionID] = onUpdate
	} else {
		delete(c.updateHandlers, sessionID)
	}
	if onPerm != nil {
		c.permHandlers[sessionID] = onPerm
	} else {
		delete(c.permHandlers, sessionID)
	}
	c.handlerMu.Unlock()
}

func (c *acpClient) ClearSessionHandlers(sessionID string) {
	c.handlerMu.Lock()
	delete(c.updateHandlers, sessionID)
	delete(c.permHandlers, sessionID)
	c.handlerMu.Unlock()
}

func (c *acpClient) writeJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if !c.IsAlive() {
		return errors.New("acp client closed")
	}
	_, err = c.stdin.Write(b)
	return err
}

func (c *acpClient) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id := c.nextID.Add(1)
	ch := make(chan acpRPCResponse, 1)

	c.pendingMu.Lock()
	if c.closed {
		c.pendingMu.Unlock()
		return nil, errors.New("acp client closed")
	}
	c.pending[id] = ch
	c.pendingMu.Unlock()

	req := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	}
	if err := c.writeJSON(req); err != nil {
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
		return nil, err
	}

	select {
	case resp := <-ch:
		return resp.Result, resp.Err
	case <-ctx.Done():
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
		return nil, ctx.Err()
	case <-c.deadCh:
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
		return nil, errors.New("acp process exited during " + method)
	}
}

func (c *acpClient) notify(method string, params any) error {
	return c.writeJSON(map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
		"params":  params,
	})
}

func isRPCMethodNotFound(err error) bool {
	var rpcErr *acpRPCError
	if errors.As(err, &rpcErr) {
		return rpcErr.Code == -32601
	}
	return false
}

func (c *acpClient) NewSession(ctx context.Context, cwd string) (string, error) {
	params := map[string]any{
		"cwd":        cwd,
		"mcpServers": []any{},
	}
	res, err := c.call(ctx, "session/new", params)
	if err != nil {
		return "", err
	}
	var out struct {
		SessionID string `json:"sessionId"`
	}
	if err := json.Unmarshal(res, &out); err != nil {
		return "", fmt.Errorf("parse session/new result: %w", err)
	}
	if strings.TrimSpace(out.SessionID) == "" {
		return "", errors.New("session/new returned empty sessionId")
	}
	return out.SessionID, nil
}

func (c *acpClient) ResumeSession(ctx context.Context, sessionID, cwd string) error {
	params := map[string]any{
		"sessionId":  sessionID,
		"cwd":        cwd,
		"mcpServers": []any{},
	}
	_, err := c.call(ctx, "session/resume", params)
	if err != nil && isRPCMethodNotFound(err) {
		_, err = c.call(ctx, "session/load", params)
	}
	return err
}

func (c *acpClient) SetMode(ctx context.Context, sessionID, mode string) error {
	if strings.TrimSpace(mode) == "" {
		return nil
	}
	_, err := c.call(ctx, "session/set_mode", map[string]any{
		"sessionId": sessionID,
		"modeId":    mode,
	})
	if err != nil && isRPCMethodNotFound(err) {
		_, err = c.call(ctx, "session/set_config_option", map[string]any{
			"sessionId": sessionID,
			"configId":  "mode",
			"value":     mode,
		})
	}
	return err
}

func (c *acpClient) SetModel(ctx context.Context, sessionID, model string) error {
	if strings.TrimSpace(model) == "" {
		return nil
	}
	_, err := c.call(ctx, "session/set_model", map[string]any{
		"sessionId": sessionID,
		"modelId":   model,
	})
	if err != nil && isRPCMethodNotFound(err) {
		_, err = c.call(ctx, "session/set_config_option", map[string]any{
			"sessionId": sessionID,
			"configId":  "model",
			"value":     model,
		})
	}
	return err
}

func (c *acpClient) Prompt(ctx context.Context, sessionID, promptText string) (acpPromptResult, error) {
	id := c.nextID.Add(1)
	ch := make(chan acpRPCResponse, 1)

	c.pendingMu.Lock()
	if c.closed {
		c.pendingMu.Unlock()
		return acpPromptResult{}, errors.New("acp client closed")
	}
	c.pending[id] = ch
	c.pendingMu.Unlock()

	req := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "session/prompt",
		"params": map[string]any{
			"sessionId": sessionID,
			"prompt": []map[string]any{
				{
					"type": "text",
					"text": promptText,
				},
			},
		},
	}
	if err := c.writeJSON(req); err != nil {
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
		return acpPromptResult{}, err
	}

	select {
	case resp := <-ch:
		if resp.Err != nil {
			return acpPromptResult{}, resp.Err
		}
		var parsed struct {
			StopReason string `json:"stopReason"`
		}
		_ = json.Unmarshal(resp.Result, &parsed)
		return acpPromptResult{StopReason: parsed.StopReason, Raw: resp.Result}, nil
	case <-ctx.Done():
		// Politely cancel the active ACP turn and briefly await acknowledgement
		_ = c.Cancel(sessionID)
		select {
		case <-ch:
		case <-c.deadCh:
		case <-time.After(2 * time.Second):
		}
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
		return acpPromptResult{}, ctx.Err()
	case <-c.deadCh:
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
		return acpPromptResult{}, errors.New("acp process exited during session/prompt")
	}
}

func (c *acpClient) Cancel(sessionID string) error {
	if strings.TrimSpace(sessionID) == "" {
		return nil
	}
	return c.notify("session/cancel", map[string]any{
		"sessionId": sessionID,
	})
}

func (c *acpClient) CloseSession(ctx context.Context, sessionID string) error {
	if strings.TrimSpace(sessionID) == "" || !c.IsAlive() {
		return nil
	}
	closeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err := c.call(closeCtx, "session/close", map[string]any{
		"sessionId": sessionID,
	})
	return err
}

func (c *acpClient) Close() error {
	c.writeMu.Lock()
	if c.stdin != nil {
		_ = c.stdin.Close()
	}
	c.writeMu.Unlock()

	// Give the process a brief moment to exit cleanly on EOF before signalling its process group
	select {
	case <-c.waitDone:
		c.markDead(errors.New("acp client closed"))
		return nil
	case <-time.After(250 * time.Millisecond):
	}

	if c.pgid > 0 {
		_ = syscall.Kill(-c.pgid, syscall.SIGTERM)
		select {
		case <-c.waitDone:
		case <-time.After(c.killGrace):
			_ = syscall.Kill(-c.pgid, syscall.SIGKILL)
			select {
			case <-c.waitDone:
			case <-time.After(1 * time.Second):
			}
		}
	}
	c.markDead(errors.New("acp client closed"))
	return nil
}
