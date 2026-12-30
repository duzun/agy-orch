package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/duzun/agy-orch/internal/config"
	"github.com/duzun/agy-orch/internal/state"
)

const (
	StateWaitingForToken = "waiting_for_token"
	StatePolling         = "polling"
	StateError           = "error"

	defaultTokenPollInterval = 10 * time.Second
	defaultErrorBackoff      = 2 * time.Second
	maxPhotoBytes            = 15 * 1024 * 1024
	maxBotAPIRespBytes       = 4 << 20
	botAPICallTimeout        = 30 * time.Second
	maxTrackedApprovalMsgs   = 256
)

// Snapshot exposes non-secret operational health for /v1/health.
// It intentionally excludes tokens, file paths, and allowed user IDs.
type Snapshot struct {
	Enabled           bool   `json:"enabled"`
	State             string `json:"state"`
	BotUsername       string `json:"bot_username"`
	AllowedUsersCount int    `json:"allowed_users_count"`
}

// Option customizes a Bridge (primarily for deterministic testing).
type Option func(*Bridge)

// WithTokenPollInterval overrides how often a missing/empty bot_token_file is rechecked.
func WithTokenPollInterval(d time.Duration) Option {
	return func(b *Bridge) {
		if d > 0 {
			b.tokenPollInterval = d
		}
	}
}

// WithErrorBackoff overrides the retry delay after a getUpdates or getMe failure.
func WithErrorBackoff(d time.Duration) Option {
	return func(b *Bridge) {
		if d > 0 {
			b.errorBackoff = d
		}
	}
}

// WithHTTPClient overrides the HTTP client used for Telegram Bot API and Whisper requests.
func WithHTTPClient(c *http.Client) Option {
	return func(b *Bridge) {
		if c != nil {
			b.httpClient = c
		}
	}
}

// WithLogger overrides the logger used by the bridge.
func WithLogger(l *log.Logger) Option {
	return func(b *Bridge) {
		if l != nil {
			b.logger = l
		}
	}
}

// WithApprovalNotifyDelay overrides the grace window before pushing an
// awaiting_approval card to Telegram (0 disables the delay and pushes immediately).
func WithApprovalNotifyDelay(d time.Duration) Option {
	return func(b *Bridge) {
		if d < 0 {
			d = 0
		}
		b.approvalNotifyDelay = d
	}
}

type taskOrigin struct {
	ChatID    int64
	MessageID int64
}

type sentApprovalMsg struct {
	ChatID    int64
	MessageID int64
	PlainText string
}

// Bridge connects Telegram Bot API long-polling and store event notifications
// to orchd's in-process HTTP handler.
type Bridge struct {
	cfg          config.TelegramConfig
	nodeID       string
	apiHandler   http.Handler
	localToken   string
	store        *state.Store
	httpClient   *http.Client
	logger       *log.Logger
	allowedUsers map[int64]bool

	tokenPollInterval   time.Duration
	errorBackoff        time.Duration
	approvalNotifyDelay time.Duration
	idemSeq             atomic.Uint64

	stateMu     sync.RWMutex
	state       string
	botUsername string

	trackMu                sync.Mutex
	notifiedApprovals      map[string]struct{}
	notifiedTerminals      map[string]struct{}
	pendingApprovalTimers  map[string]context.CancelFunc
	approvalMsgs           map[string][]sentApprovalMsg
	approvalMsgsOrder      []string
	resolvedApprovals      map[string]string
	resolvedApprovalsOrder []string
	callbackHandling       map[string]struct{}
	originsByTaskID        map[string]taskOrigin
	originsByIdemKey       map[string]taskOrigin

	runWg sync.WaitGroup
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// NewBridge constructs a Telegram Bridge executing local orchd operations
// in-process against apiHandler with localToken.
func NewBridge(
	cfg config.TelegramConfig,
	nodeID string,
	apiHandler http.Handler,
	localToken string,
	store *state.Store,
	opts ...Option,
) *Bridge {
	if norm, err := cfg.Normalized(); err == nil {
		cfg = norm
	} else {
		if strings.TrimSpace(cfg.APIBaseURL) == "" {
			cfg.APIBaseURL = "https://api.telegram.org"
		}
		if cfg.PollTimeoutSec <= 0 {
			cfg.PollTimeoutSec = 25
		}
	}
	allowed := make(map[int64]bool, len(cfg.AllowedUserIDs))
	for _, uid := range cfg.AllowedUserIDs {
		if uid > 0 {
			allowed[uid] = true
		}
	}
	transport := &http.Transport{
		Proxy: func(r *http.Request) (*url.URL, error) {
			if isLoopbackHost(r.URL.Hostname()) {
				return nil, nil
			}
			return http.ProxyFromEnvironment(r)
		},
	}
	b := &Bridge{
		cfg:                   cfg,
		nodeID:                strings.TrimSpace(nodeID),
		apiHandler:            apiHandler,
		localToken:            localToken,
		store:                 store,
		httpClient:            &http.Client{Transport: transport},
		logger:                log.Default(),
		allowedUsers:          allowed,
		tokenPollInterval:     defaultTokenPollInterval,
		errorBackoff:          defaultErrorBackoff,
		approvalNotifyDelay:   cfg.ApprovalNotifyDelay(),
		state:                 StateWaitingForToken,
		notifiedApprovals:     make(map[string]struct{}),
		notifiedTerminals:     make(map[string]struct{}),
		pendingApprovalTimers: make(map[string]context.CancelFunc),
		approvalMsgs:          make(map[string][]sentApprovalMsg),
		resolvedApprovals:     make(map[string]string),
		callbackHandling:      make(map[string]struct{}),
		originsByTaskID:       make(map[string]taskOrigin),
		originsByIdemKey:      make(map[string]taskOrigin),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(b)
		}
	}
	return b
}

// Snapshot returns a non-secret operational summary for /v1/health.
func (b *Bridge) Snapshot() Snapshot {
	b.stateMu.RLock()
	st := b.state
	user := b.botUsername
	b.stateMu.RUnlock()
	return Snapshot{
		Enabled:           b.cfg.Enabled,
		State:             st,
		BotUsername:       user,
		AllowedUsersCount: len(b.allowedUsers),
	}
}

func (b *Bridge) setState(state, username string) {
	b.stateMu.Lock()
	b.state = state
	if username != "" {
		b.botUsername = username
	}
	b.stateMu.Unlock()
}

func (b *Bridge) logf(format string, args ...any) {
	if b.logger != nil {
		b.logger.Printf(format, args...)
	}
}

// Wait blocks until Start returns. Safe to call even if Start was not invoked.
func (b *Bridge) Wait() {
	b.runWg.Wait()
}

// Start runs hot token-file detection, verifies the bot via getMe, registers
// slash commands, subscribes to store notifications, and long-polls getUpdates
// until ctx is cancelled.
func (b *Bridge) Start(ctx context.Context) {
	if !b.cfg.Enabled || len(b.allowedUsers) == 0 {
		return
	}
	b.runWg.Add(1)
	defer b.runWg.Done()

	token, ok := b.waitForActiveToken(ctx)
	if !ok {
		return
	}

	var subCh <-chan state.StreamNotification
	var unsub func()
	if b.store != nil {
		subCh, unsub = b.store.Subscribe()
		defer unsub()
	}

	b.pushInitialPendingApprovals(ctx, token)

	var subWg sync.WaitGroup
	if subCh != nil {
		subWg.Add(1)
		go func() {
			defer subWg.Done()
			b.runStoreSubscriber(ctx, token, subCh)
		}()
	}

	b.runUpdateLoop(ctx, token)
	subWg.Wait()
}

func (b *Bridge) waitForActiveToken(ctx context.Context) (string, bool) {
	loggedWaiting := false
	for {
		if ctx.Err() != nil {
			return "", false
		}
		tok, err := readSecretFile(b.cfg.BotTokenFile)
		if err != nil {
			b.setState(StateWaitingForToken, "")
			if !loggedWaiting {
				b.logf("telegram: waiting for non-empty bot_token_file %s", b.cfg.BotTokenFile)
				loggedWaiting = true
			}
			if !sleepWithContext(ctx, b.tokenPollInterval) {
				return "", false
			}
			continue
		}

		me, err := b.getMe(ctx, tok)
		if err != nil {
			if ctx.Err() != nil {
				return "", false
			}
			b.setState(StateError, "")
			b.logf("telegram: getMe failed: %v", redactError(err, tok))
			if !sleepWithContext(ctx, b.errorBackoff) {
				return "", false
			}
			continue
		}

		if err := b.setMyCommands(ctx, tok); err != nil && ctx.Err() == nil {
			b.logf("telegram: setMyCommands warning: %v", redactError(err, tok))
		}
		b.setState(StatePolling, me.Username)
		b.logf("telegram: bridge active (@%s, allowed_users=%d)", me.Username, len(b.allowedUsers))
		return tok, true
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// --- Telegram Bot API wire types ---

type tgAPIResponse struct {
	OK          bool            `json:"ok"`
	Result      json.RawMessage `json:"result,omitempty"`
	Description string          `json:"description,omitempty"`
	ErrorCode   int             `json:"error_code,omitempty"`
}

type tgUser struct {
	ID       int64  `json:"id"`
	IsBot    bool   `json:"is_bot"`
	Username string `json:"username"`
}

type tgChat struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
}

type tgPhotoSize struct {
	FileID   string `json:"file_id"`
	FileSize int64  `json:"file_size"`
	Width    int    `json:"width"`
	Height   int    `json:"height"`
}

type tgDocument struct {
	FileID   string `json:"file_id"`
	FileName string `json:"file_name,omitempty"`
	MimeType string `json:"mime_type,omitempty"`
	FileSize int64  `json:"file_size,omitempty"`
}

type tgVoice struct {
	FileID   string `json:"file_id"`
	MimeType string `json:"mime_type,omitempty"`
	FileSize int64  `json:"file_size,omitempty"`
	Duration int    `json:"duration,omitempty"`
}

type tgAudio struct {
	FileID   string `json:"file_id"`
	FileName string `json:"file_name,omitempty"`
	MimeType string `json:"mime_type,omitempty"`
	FileSize int64  `json:"file_size,omitempty"`
	Duration int    `json:"duration,omitempty"`
}

type tgMessage struct {
	MessageID int64         `json:"message_id"`
	From      *tgUser       `json:"from,omitempty"`
	Chat      tgChat        `json:"chat"`
	Text      string        `json:"text,omitempty"`
	Caption   string        `json:"caption,omitempty"`
	Photo     []tgPhotoSize `json:"photo,omitempty"`
	Document  *tgDocument   `json:"document,omitempty"`
	Voice     *tgVoice      `json:"voice,omitempty"`
	Audio     *tgAudio      `json:"audio,omitempty"`
}

type tgCallbackQuery struct {
	ID      string     `json:"id"`
	From    tgUser     `json:"from"`
	Message *tgMessage `json:"message,omitempty"`
	Data    string     `json:"data,omitempty"`
}

type tgUpdate struct {
	UpdateID      int64            `json:"update_id"`
	Message       *tgMessage       `json:"message,omitempty"`
	CallbackQuery *tgCallbackQuery `json:"callback_query,omitempty"`
}

type tgFile struct {
	FileID   string `json:"file_id"`
	FileSize int64  `json:"file_size,omitempty"`
	FilePath string `json:"file_path,omitempty"`
}

type tgBotCommand struct {
	Command     string `json:"command"`
	Description string `json:"description"`
}

type tgInlineKeyboardButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data"`
}

type tgInlineKeyboardMarkup struct {
	InlineKeyboard [][]tgInlineKeyboardButton `json:"inline_keyboard"`
}

type botAPIError struct {
	Method      string
	StatusCode  int
	Description string
}

func (e *botAPIError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("telegram %s: HTTP %d: %s", e.Method, e.StatusCode, e.Description)
	}
	return fmt.Sprintf("telegram %s: HTTP %d", e.Method, e.StatusCode)
}

// --- Strict Fail-Closed Auth Gates ---

func (b *Bridge) isAuthorizedMessage(msg *tgMessage) bool {
	if msg == nil || msg.From == nil {
		return false
	}
	if msg.Chat.Type != "private" {
		return false
	}
	if msg.From.ID <= 0 || msg.From.ID != msg.Chat.ID {
		return false
	}
	return b.allowedUsers[msg.From.ID]
}

func (b *Bridge) isAuthorizedCallback(cb *tgCallbackQuery) bool {
	if cb == nil || cb.From.ID <= 0 {
		return false
	}
	if !b.allowedUsers[cb.From.ID] {
		return false
	}
	if cb.Message != nil {
		if cb.Message.Chat.Type != "private" || cb.Message.Chat.ID != cb.From.ID {
			return false
		}
	}
	return true
}

// --- Telegram HTTP client methods ---

func (b *Bridge) callBotAPI(ctx context.Context, token, method string, payload any, out any, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = botAPICallTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var bodyReader io.Reader
	if payload != nil {
		buf, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("encode %s request: %w", method, err)
		}
		bodyReader = bytes.NewReader(buf)
	}

	endpoint := fmt.Sprintf("%s/bot%s/%s", strings.TrimRight(b.cfg.APIBaseURL, "/"), token, method)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bodyReader)
	if err != nil {
		return redactError(err, token)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")

	resp, err := b.httpClient.Do(req)
	if err != nil {
		return redactError(err, token)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBotAPIRespBytes))
	if err != nil {
		return redactError(err, token)
	}

	var env tgAPIResponse
	_ = json.Unmarshal(raw, &env)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || !env.OK {
		desc := RedactSecrets(strings.TrimSpace(env.Description), token)
		if desc == "" {
			desc = extractSafeAPIMessage(raw, token)
		}
		code := resp.StatusCode
		if env.ErrorCode > 0 && (code < 200 || code >= 300) {
			code = env.ErrorCode
		}
		return &botAPIError{
			Method:      method,
			StatusCode:  code,
			Description: desc,
		}
	}
	if out != nil && len(env.Result) > 0 {
		if err := json.Unmarshal(env.Result, out); err != nil {
			return fmt.Errorf("decode %s result: %w", method, redactError(err, token))
		}
	}
	return nil
}

func (b *Bridge) getMe(ctx context.Context, token string) (tgUser, error) {
	var u tgUser
	err := b.callBotAPI(ctx, token, "getMe", map[string]any{}, &u, botAPICallTimeout)
	return u, err
}

func (b *Bridge) setMyCommands(ctx context.Context, token string) error {
	cmds := []tgBotCommand{
		{Command: "status", Description: "Node, remote-control, and peer health"},
		{Command: "tasks", Description: "List recent tasks and pending approvals"},
		{Command: "boss", Description: "Submit a task prompt to default_route"},
		{Command: "approve", Description: "Approve a pending task (/approve <task_id>)"},
		{Command: "deny", Description: "Deny a pending task (/deny <task_id> [reason])"},
		{Command: "cancel", Description: "Cancel a task (/cancel <task_id>)"},
		{Command: "wake", Description: "Wake remote control (/wake [node_id])"},
		{Command: "stop_all", Description: "Emergency stop all active workers"},
		{Command: "help", Description: "Show command guide and configured routes"},
	}
	return b.callBotAPI(ctx, token, "setMyCommands", map[string]any{"commands": cmds}, nil, botAPICallTimeout)
}

func (b *Bridge) getUpdates(ctx context.Context, token string, offset int64) ([]tgUpdate, error) {
	pollSec := b.cfg.PollTimeoutSec
	if pollSec <= 0 {
		pollSec = 25
	}
	payload := map[string]any{
		"offset":          offset,
		"timeout":         pollSec,
		"allowed_updates": []string{"message", "callback_query"},
	}
	var updates []tgUpdate
	timeout := time.Duration(pollSec+10) * time.Second
	err := b.callBotAPI(ctx, token, "getUpdates", payload, &updates, timeout)
	return updates, err
}

func (b *Bridge) sendHTMLWithFallback(
	ctx context.Context,
	token string,
	chatID int64,
	replyToMsgID int64,
	htmlText string,
	plainFallback string,
	markup *tgInlineKeyboardMarkup,
) error {
	_, err := b.sendHTMLWithFallbackID(ctx, token, chatID, replyToMsgID, htmlText, plainFallback, markup)
	return err
}

func (b *Bridge) sendHTMLWithFallbackID(
	ctx context.Context,
	token string,
	chatID int64,
	replyToMsgID int64,
	htmlText string,
	plainFallback string,
	markup *tgInlineKeyboardMarkup,
) (int64, error) {
	payload := map[string]any{
		"chat_id":                  chatID,
		"text":                     htmlText,
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	}
	if replyToMsgID > 0 {
		payload["reply_to_message_id"] = replyToMsgID
	}
	if markup != nil {
		payload["reply_markup"] = markup
	}
	var sent tgMessage
	err := b.callBotAPI(ctx, token, "sendMessage", payload, &sent, botAPICallTimeout)
	if err == nil {
		return sent.MessageID, nil
	}
	var apiErr *botAPIError
	if plainFallback != "" && errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusBadRequest {
		fb := map[string]any{
			"chat_id":                  chatID,
			"text":                     plainFallback,
			"disable_web_page_preview": true,
		}
		if replyToMsgID > 0 {
			fb["reply_to_message_id"] = replyToMsgID
		}
		if markup != nil {
			fb["reply_markup"] = markup
		}
		var sentFB tgMessage
		if fbErr := b.callBotAPI(ctx, token, "sendMessage", fb, &sentFB, botAPICallTimeout); fbErr != nil {
			return 0, fbErr
		}
		return sentFB.MessageID, nil
	}
	return 0, err
}

func (b *Bridge) sendPlain(ctx context.Context, token string, chatID, replyToMsgID int64, text string) error {
	payload := map[string]any{
		"chat_id":                  chatID,
		"text":                     TruncateRunes(text, MaxTelegramMessageRunes),
		"disable_web_page_preview": true,
	}
	if replyToMsgID > 0 {
		payload["reply_to_message_id"] = replyToMsgID
	}
	return b.callBotAPI(ctx, token, "sendMessage", payload, nil, botAPICallTimeout)
}

func (b *Bridge) answerCallbackQuery(ctx context.Context, token, callbackID, text string) {
	payload := map[string]any{
		"callback_query_id": callbackID,
	}
	if strings.TrimSpace(text) != "" {
		payload["text"] = TruncateRunes(strings.TrimSpace(text), 180)
	}
	if err := b.callBotAPI(ctx, token, "answerCallbackQuery", payload, nil, botAPICallTimeout); err != nil && ctx.Err() == nil {
		b.logf("telegram: answerCallbackQuery failed: %v", redactError(err, token))
	}
}

func (b *Bridge) editCallbackMessage(ctx context.Context, token string, chatID, messageID int64, newText string) {
	payload := map[string]any{
		"chat_id":                  chatID,
		"message_id":               messageID,
		"text":                     TruncateRunes(newText, MaxTelegramMessageRunes),
		"disable_web_page_preview": true,
		"reply_markup":             tgInlineKeyboardMarkup{InlineKeyboard: [][]tgInlineKeyboardButton{}},
	}
	if err := b.callBotAPI(ctx, token, "editMessageText", payload, nil, botAPICallTimeout); err != nil && ctx.Err() == nil {
		b.logf("telegram: editMessageText failed: %v", redactError(err, token))
	}
}

func (b *Bridge) downloadTelegramFile(ctx context.Context, token, fileID string, maxBytes int64) (tgFile, []byte, error) {
	var f tgFile
	if err := b.callBotAPI(ctx, token, "getFile", map[string]any{"file_id": fileID}, &f, botAPICallTimeout); err != nil {
		return tgFile{}, nil, err
	}
	if f.FileSize > maxBytes {
		return tgFile{}, nil, fmt.Errorf("file size %d exceeds limit (%d bytes)", f.FileSize, maxBytes)
	}
	relPath, err := cleanRemoteFilePath(f.FilePath)
	if err != nil {
		return tgFile{}, nil, err
	}

	reqCtx, cancel := context.WithTimeout(ctx, botAPICallTimeout)
	defer cancel()

	dlURL := fmt.Sprintf("%s/file/bot%s/%s", strings.TrimRight(b.cfg.APIBaseURL, "/"), token, relPath)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, dlURL, nil)
	if err != nil {
		return tgFile{}, nil, redactError(err, token)
	}
	resp, err := b.httpClient.Do(req)
	if err != nil {
		return tgFile{}, nil, redactError(err, token)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return tgFile{}, nil, fmt.Errorf("file download HTTP %d: %s", resp.StatusCode, extractSafeAPIMessage(body, token))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return tgFile{}, nil, redactError(err, token)
	}
	if int64(len(data)) > maxBytes {
		return tgFile{}, nil, fmt.Errorf("downloaded file exceeds limit (%d bytes)", maxBytes)
	}
	return f, data, nil
}

func cleanRemoteFilePath(raw string) (string, error) {
	s := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	s = strings.TrimLeft(s, "/")
	if s == "" {
		return "", errors.New("telegram getFile returned empty file_path")
	}
	parts := strings.Split(s, "/")
	cleanParts := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if p == ".." || strings.ContainsRune(p, 0) {
			return "", errors.New("invalid telegram file_path")
		}
		cleanParts = append(cleanParts, url.PathEscape(p))
	}
	if len(cleanParts) == 0 {
		return "", errors.New("telegram getFile returned empty file_path")
	}
	return strings.Join(cleanParts, "/"), nil
}

// --- In-Process orchd HTTP API Execution ---

func (b *Bridge) callOrch(ctx context.Context, method, path string, reqBody any, respOut any) (int, []byte, error) {
	if b.apiHandler == nil {
		return 0, nil, errors.New("orchd API handler not wired")
	}
	var reader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://127.0.0.1"+path, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+b.localToken)
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	b.apiHandler.ServeHTTP(rec, req)
	data := bytes.TrimSpace(rec.Body.Bytes())
	if respOut != nil && len(data) > 0 {
		if err := json.Unmarshal(data, respOut); err != nil {
			return rec.Code, data, err
		}
	}
	return rec.Code, data, nil
}

func extractOrchError(status int, raw []byte) string {
	var m map[string]any
	if json.Unmarshal(raw, &m) == nil {
		if s, ok := m["error"].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	if len(raw) > 0 {
		return TruncateRunes(string(raw), 200)
	}
	return fmt.Sprintf("HTTP %d", status)
}

// --- Tracking & Deduplication Helpers ---

func (b *Bridge) nextIdempotencyKey(chatID, msgID int64) string {
	seq := b.idemSeq.Add(1)
	return fmt.Sprintf("tg-%d-%d-%d", chatID, msgID, seq)
}

func (b *Bridge) preTrackSubmission(idemKey string, chatID, msgID int64) {
	b.trackMu.Lock()
	b.originsByIdemKey[idemKey] = taskOrigin{ChatID: chatID, MessageID: msgID}
	b.trackMu.Unlock()
}

func (b *Bridge) finishSubmissionTracking(idemKey, taskID string, chatID, msgID int64) {
	b.trackMu.Lock()
	if taskID != "" {
		b.originsByTaskID[taskID] = taskOrigin{ChatID: chatID, MessageID: msgID}
	}
	b.trackMu.Unlock()
}

func (b *Bridge) lookupOrigin(task state.Task) (taskOrigin, bool) {
	b.trackMu.Lock()
	defer b.trackMu.Unlock()
	if orig, ok := b.originsByTaskID[task.TaskID]; ok {
		return orig, true
	}
	if task.IdempotencyKey != "" {
		if orig, ok := b.originsByIdemKey[task.IdempotencyKey]; ok {
			if task.TaskID != "" {
				b.originsByTaskID[task.TaskID] = orig
			}
			return orig, true
		}
	}
	return taskOrigin{}, false
}

func (b *Bridge) markApprovalNotified(task state.Task) bool {
	if strings.TrimSpace(task.TaskID) == "" {
		return false
	}
	b.trackMu.Lock()
	defer b.trackMu.Unlock()
	if _, seen := b.notifiedApprovals[task.TaskID]; seen {
		return false
	}
	b.notifiedApprovals[task.TaskID] = struct{}{}
	return true
}

func (b *Bridge) recordApprovalMsg(taskID string, msg sentApprovalMsg) (alreadyResolvedBadge string, resolved bool) {
	if strings.TrimSpace(taskID) == "" || msg.MessageID <= 0 {
		return "", false
	}
	b.trackMu.Lock()
	defer b.trackMu.Unlock()
	if badge, ok := b.resolvedApprovals[taskID]; ok {
		return badge, true
	}
	if _, exists := b.approvalMsgs[taskID]; !exists {
		b.approvalMsgsOrder = append(b.approvalMsgsOrder, taskID)
		for len(b.approvalMsgsOrder) > maxTrackedApprovalMsgs {
			oldest := b.approvalMsgsOrder[0]
			b.approvalMsgsOrder = b.approvalMsgsOrder[1:]
			delete(b.approvalMsgs, oldest)
		}
	}
	b.approvalMsgs[taskID] = append(b.approvalMsgs[taskID], msg)
	return "", false
}

func (b *Bridge) recordApprovalResolvedLocked(taskID, badge string) {
	if _, exists := b.resolvedApprovals[taskID]; !exists {
		b.resolvedApprovalsOrder = append(b.resolvedApprovalsOrder, taskID)
		for len(b.resolvedApprovalsOrder) > maxTrackedApprovalMsgs {
			oldest := b.resolvedApprovalsOrder[0]
			b.resolvedApprovalsOrder = b.resolvedApprovalsOrder[1:]
			delete(b.resolvedApprovals, oldest)
		}
	}
	b.resolvedApprovals[taskID] = badge
}

func (b *Bridge) cancelPendingApprovalTimer(taskID string) {
	if strings.TrimSpace(taskID) == "" {
		return
	}
	b.trackMu.Lock()
	cancel, ok := b.pendingApprovalTimers[taskID]
	if ok {
		delete(b.pendingApprovalTimers, taskID)
	}
	b.trackMu.Unlock()
	if ok && cancel != nil {
		cancel()
	}
}

func (b *Bridge) dismissApprovalCards(ctx context.Context, token, taskID, badge string, skipChatID, skipMsgID int64, fromExternalEvent bool) {
	if strings.TrimSpace(taskID) == "" {
		return
	}
	b.cancelPendingApprovalTimer(taskID)

	b.trackMu.Lock()
	if fromExternalEvent {
		if _, inCallback := b.callbackHandling[taskID]; inCallback {
			b.trackMu.Unlock()
			return
		}
	}
	msgs := b.approvalMsgs[taskID]
	delete(b.approvalMsgs, taskID)
	if _, already := b.resolvedApprovals[taskID]; !already && strings.TrimSpace(badge) != "" {
		b.recordApprovalResolvedLocked(taskID, badge)
	}
	b.trackMu.Unlock()

	for _, m := range msgs {
		if ctx.Err() != nil {
			return
		}
		if skipChatID != 0 && skipMsgID != 0 && m.ChatID == skipChatID && m.MessageID == skipMsgID {
			continue
		}
		base := strings.TrimSpace(m.PlainText)
		if base == "" {
			base = "Task " + taskID
		}
		b.editCallbackMessage(ctx, token, m.ChatID, m.MessageID, base+"\n\n"+badge)
	}
}

func (b *Bridge) markTerminalNotified(taskID string) bool {
	if strings.TrimSpace(taskID) == "" {
		return false
	}
	b.trackMu.Lock()
	defer b.trackMu.Unlock()
	if _, seen := b.notifiedTerminals[taskID]; seen {
		return false
	}
	b.notifiedTerminals[taskID] = struct{}{}
	return true
}

// --- Store Notifications (Capability 1) ---

func isTerminalStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed", "failed", "cancelled", "timed_out":
		return true
	default:
		return false
	}
}

func approvalMarkup(taskID string) *tgInlineKeyboardMarkup {
	return &tgInlineKeyboardMarkup{
		InlineKeyboard: [][]tgInlineKeyboardButton{
			{
				{Text: "✅ Approve", CallbackData: "approve:" + taskID},
				{Text: "❌ Deny", CallbackData: "deny:" + taskID},
			},
		},
	}
}

func (b *Bridge) pushInitialPendingApprovals(ctx context.Context, token string) {
	if !b.cfg.ShouldNotifyApprovals() {
		return
	}
	var resp struct {
		Tasks []state.Task `json:"tasks"`
	}
	code, _, err := b.callOrch(ctx, http.MethodGet, "/v1/tasks?status=awaiting_approval&limit=10", nil, &resp)
	if err != nil || code != http.StatusOK {
		return
	}
	for i := len(resp.Tasks) - 1; i >= 0; i-- {
		if ctx.Err() != nil {
			return
		}
		b.notifyTaskAwaitingApproval(ctx, token, resp.Tasks[i])
	}
}

func (b *Bridge) runStoreSubscriber(ctx context.Context, token string, subCh <-chan state.StreamNotification) {
	var timerWg sync.WaitGroup
	defer timerWg.Wait()

	for {
		select {
		case <-ctx.Done():
			return
		case n, ok := <-subCh:
			if !ok {
				return
			}
			taskID := strings.TrimSpace(n.TaskID)
			if taskID == "" {
				continue
			}
			switch n.Kind {
			case "task_event":
				if n.Event == nil {
					continue
				}
				switch strings.ToLower(strings.TrimSpace(n.Event.EventType)) {
				case "approval_granted":
					b.dismissApprovalCards(ctx, token, taskID, "✅ Approved externally", 0, 0, true)
				case "approval_denied":
					b.dismissApprovalCards(ctx, token, taskID, "❌ Denied externally", 0, 0, true)
				}
			case "task_updated":
				st := strings.ToLower(strings.TrimSpace(n.Status))
				switch {
				case st == "awaiting_approval":
					b.scheduleAwaitingApproval(ctx, token, taskID, &timerWg)
				case st != "":
					b.dismissApprovalCards(ctx, token, taskID, fmt.Sprintf("ℹ️ Resolved (%s)", st), 0, 0, true)
					if isTerminalStatus(st) {
						b.handleTerminalTaskEvent(ctx, token, taskID)
					}
				}
			}
		}
	}
}

func (b *Bridge) scheduleAwaitingApproval(ctx context.Context, token, taskID string, wg *sync.WaitGroup) {
	if !b.cfg.ShouldNotifyApprovals() {
		return
	}
	delay := b.approvalNotifyDelay
	if delay <= 0 {
		b.handleAwaitingApprovalEvent(ctx, token, taskID)
		return
	}

	b.trackMu.Lock()
	if _, alreadyPending := b.pendingApprovalTimers[taskID]; alreadyPending {
		b.trackMu.Unlock()
		return
	}
	if _, alreadyNotified := b.notifiedApprovals[taskID]; alreadyNotified {
		b.trackMu.Unlock()
		return
	}
	if _, alreadyResolved := b.resolvedApprovals[taskID]; alreadyResolved {
		b.trackMu.Unlock()
		return
	}
	timerCtx, cancel := context.WithCancel(ctx)
	b.pendingApprovalTimers[taskID] = cancel
	b.trackMu.Unlock()

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() {
			b.trackMu.Lock()
			delete(b.pendingApprovalTimers, taskID)
			b.trackMu.Unlock()
			cancel()
		}()
		if !sleepWithContext(timerCtx, delay) {
			return
		}
		b.handleAwaitingApprovalEvent(ctx, token, taskID)
	}()
}

func (b *Bridge) handleAwaitingApprovalEvent(ctx context.Context, token, taskID string) {
	if !b.cfg.ShouldNotifyApprovals() {
		return
	}
	var resp struct {
		Task state.Task `json:"task"`
	}
	code, _, err := b.callOrch(ctx, http.MethodGet, "/v1/tasks/"+url.PathEscape(taskID), nil, &resp)
	if err != nil || code != http.StatusOK {
		return
	}
	if !strings.EqualFold(strings.TrimSpace(resp.Task.Status), "awaiting_approval") {
		return
	}
	b.notifyTaskAwaitingApproval(ctx, token, resp.Task)
}

func (b *Bridge) resolveSessionTitle(ctx context.Context, convID string, events []state.TaskEvent) string {
	if title := ExtractSessionTitle(events); title != "" {
		return title
	}
	convID = strings.TrimSpace(convID)
	if convID == "" {
		return ""
	}
	var sessResp struct {
		Sessions []struct {
			ConversationID string `json:"conversation_id"`
			Title          string `json:"title"`
		} `json:"sessions"`
	}
	code, _, err := b.callOrch(ctx, http.MethodGet, "/v1/sessions?limit=200", nil, &sessResp)
	if err != nil || code != http.StatusOK {
		return ""
	}
	for _, s := range sessResp.Sessions {
		if strings.TrimSpace(s.ConversationID) == convID {
			if t := collapseWhitespace(s.Title); t != "" {
				return t
			}
		}
	}
	return ""
}

func (b *Bridge) notifyTaskAwaitingApproval(ctx context.Context, token string, task state.Task) {
	if !b.markApprovalNotified(task) {
		return
	}
	convID := extractTaskConversationID(task)
	sessionTitle := b.resolveSessionTitle(ctx, convID, nil)
	cockpitURL := b.cfg.EffectiveCockpitURL()
	htmlMsg := FormatApprovalHTMLWithMeta(task, TerminalFormatMeta{
		NodeID:       b.nodeID,
		CockpitURL:   cockpitURL,
		SessionTitle: sessionTitle,
	})
	plainMsg := fmt.Sprintf("⏳ Approval Required\nTask: %s\nCapability: %s",
		task.TaskID, task.Capability)
	if cockpitURL != "" && strings.TrimSpace(task.TaskID) != "" {
		plainMsg += "\nLink: " + cockpitURL + "#task/" + url.PathEscape(strings.TrimSpace(task.TaskID))
	}
	if desc := TruncateRunes(strings.TrimSpace(task.Description), 600); desc != "" {
		plainMsg += "\n" + desc
	}
	markup := approvalMarkup(task.TaskID)

	for _, uid := range b.cfg.AllowedUserIDs {
		if ctx.Err() != nil {
			return
		}
		msgID, err := b.sendHTMLWithFallbackID(ctx, token, uid, 0, htmlMsg, plainMsg, markup)
		if err != nil {
			if ctx.Err() == nil {
				b.logf("telegram: approval push failed for task %s: %v", task.TaskID, redactError(err, token))
			}
			continue
		}
		if msgID > 0 {
			if badge, alreadyResolved := b.recordApprovalMsg(task.TaskID, sentApprovalMsg{
				ChatID:    uid,
				MessageID: msgID,
				PlainText: plainMsg,
			}); alreadyResolved {
				b.editCallbackMessage(ctx, token, uid, msgID, plainMsg+"\n\n"+badge)
			}
		}
	}
}

func (b *Bridge) handleTerminalTaskEvent(ctx context.Context, token, taskID string) {
	var resp struct {
		Task   state.Task        `json:"task"`
		Events []state.TaskEvent `json:"events"`
	}
	code, _, err := b.callOrch(ctx, http.MethodGet, "/v1/tasks/"+url.PathEscape(taskID), nil, &resp)
	if err != nil || code != http.StatusOK {
		return
	}
	if !isTerminalStatus(resp.Task.Status) {
		return
	}
	orig, hasOrigin := b.lookupOrigin(resp.Task)
	st := strings.ToLower(strings.TrimSpace(resp.Task.Status))
	isFailure := st == "failed" || st == "timed_out"
	notifyBroadcast := b.cfg.ShouldNotifyCompletions() || (isFailure && b.cfg.ShouldNotifyFailures())
	if !hasOrigin && !notifyBroadcast {
		return
	}
	if !b.markTerminalNotified(resp.Task.TaskID) {
		return
	}

	convID := extractTaskConversationID(resp.Task)
	sessionTitle := b.resolveSessionTitle(ctx, convID, resp.Events)
	replyText := ExtractTaskReply(resp.Task, resp.Events)
	htmlChunks, plainChunks := FormatTerminalChunksWithMeta(resp.Task, replyText, TerminalFormatMeta{
		NodeID:       b.nodeID,
		CockpitURL:   b.cfg.EffectiveCockpitURL(),
		SessionTitle: sessionTitle,
	})

	sendToChat := func(chatID, replyMsgID int64) {
		for i := range htmlChunks {
			if ctx.Err() != nil {
				return
			}
			replyTo := int64(0)
			if i == 0 {
				replyTo = replyMsgID
			}
			if err := b.sendHTMLWithFallback(ctx, token, chatID, replyTo, htmlChunks[i], plainChunks[i], nil); err != nil && ctx.Err() == nil {
				b.logf("telegram: completion push failed for task %s: %v", resp.Task.TaskID, redactError(err, token))
				return
			}
		}
	}

	if hasOrigin {
		sendToChat(orig.ChatID, orig.MessageID)
		if notifyBroadcast {
			for _, uid := range b.cfg.AllowedUserIDs {
				if uid != orig.ChatID {
					sendToChat(uid, 0)
				}
			}
		}
		return
	}
	for _, uid := range b.cfg.AllowedUserIDs {
		sendToChat(uid, 0)
	}
}

// --- Update Long-Polling & Dispatch ---

func (b *Bridge) runUpdateLoop(ctx context.Context, initialToken string) {
	token := initialToken
	var offset int64
	for {
		if ctx.Err() != nil {
			return
		}
		updates, err := b.getUpdates(ctx, token, offset)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			b.setState(StateError, "")
			b.logf("telegram: getUpdates failed: %v", redactError(err, token))
			// Pick up rotated bot_token_file automatically if changed on disk.
			if rotated, rErr := readSecretFile(b.cfg.BotTokenFile); rErr == nil && rotated != "" && rotated != token {
				if me, mErr := b.getMe(ctx, rotated); mErr == nil {
					token = rotated
					b.setState(StatePolling, me.Username)
					continue
				}
			}
			if !sleepWithContext(ctx, b.errorBackoff) {
				return
			}
			continue
		}

		b.setState(StatePolling, "")
		for i := range updates {
			upd := &updates[i]
			if upd.UpdateID >= offset {
				offset = upd.UpdateID + 1
			}
			if ctx.Err() != nil {
				return
			}
			if upd.CallbackQuery != nil {
				if !b.isAuthorizedCallback(upd.CallbackQuery) {
					continue
				}
				b.handleCallbackQuery(ctx, token, upd.CallbackQuery)
				continue
			}
			if upd.Message != nil {
				if !b.isAuthorizedMessage(upd.Message) {
					continue
				}
				b.handleMessage(ctx, token, upd.Message)
			}
		}
	}
}

func (b *Bridge) handleCallbackQuery(ctx context.Context, token string, cb *tgCallbackQuery) {
	data := strings.TrimSpace(cb.Data)
	var decision, badge string
	var taskID string
	switch {
	case strings.HasPrefix(data, "approve:"):
		decision = "approved"
		badge = "✅ Approved"
		taskID = strings.TrimSpace(strings.TrimPrefix(data, "approve:"))
	case strings.HasPrefix(data, "deny:"):
		decision = "denied"
		badge = "❌ Denied"
		taskID = strings.TrimSpace(strings.TrimPrefix(data, "deny:"))
	default:
		b.answerCallbackQuery(ctx, token, cb.ID, "Unsupported action")
		return
	}
	if taskID == "" {
		b.answerCallbackQuery(ctx, token, cb.ID, "Missing task ID")
		return
	}

	b.trackMu.Lock()
	b.callbackHandling[taskID] = struct{}{}
	b.trackMu.Unlock()
	defer func() {
		b.trackMu.Lock()
		delete(b.callbackHandling, taskID)
		b.trackMu.Unlock()
	}()

	code, raw, err := b.callOrch(ctx, http.MethodPost, "/v1/tasks/"+url.PathEscape(taskID)+"/approve", map[string]any{
		"decision": decision,
		"reason":   "via telegram",
	}, nil)
	if err != nil {
		b.answerCallbackQuery(ctx, token, cb.ID, "Error: "+err.Error())
		return
	}
	var skipChat, skipMsg int64
	if cb.Message != nil {
		skipChat = cb.Message.Chat.ID
		skipMsg = cb.Message.MessageID
	}
	if code >= 400 {
		errMsg := extractOrchError(code, raw)
		b.answerCallbackQuery(ctx, token, cb.ID, errMsg)
		if cb.Message != nil && code == http.StatusConflict {
			base := strings.TrimSpace(cb.Message.Text)
			b.editCallbackMessage(ctx, token, cb.Message.Chat.ID, cb.Message.MessageID, base+"\n\nℹ️ "+errMsg)
			b.dismissApprovalCards(ctx, token, taskID, "ℹ️ "+errMsg, skipChat, skipMsg, false)
		}
		return
	}

	b.answerCallbackQuery(ctx, token, cb.ID, badge+" "+taskID)
	if cb.Message != nil {
		base := strings.TrimSpace(cb.Message.Text)
		if base == "" {
			base = "Task " + taskID
		}
		b.editCallbackMessage(ctx, token, cb.Message.Chat.ID, cb.Message.MessageID, base+"\n\n"+badge)
	}
	b.dismissApprovalCards(ctx, token, taskID, badge, skipChat, skipMsg, false)
}

func (b *Bridge) handleMessage(ctx context.Context, token string, msg *tgMessage) {
	// 1. Receipt / Photo uploads (photo or image/* document)
	if len(msg.Photo) > 0 || (msg.Document != nil && strings.HasPrefix(strings.ToLower(strings.TrimSpace(msg.Document.MimeType)), "image/")) {
		b.handlePhotoMessage(ctx, token, msg)
		return
	}

	// 2. Voice / Audio notes
	if msg.Voice != nil || msg.Audio != nil {
		b.handleVoiceMessage(ctx, token, msg)
		return
	}

	// 3. Text & slash commands
	text := strings.TrimSpace(msg.Text)
	if text == "" {
		return
	}
	if strings.HasPrefix(text, "/") {
		b.handleSlashCommand(ctx, token, msg, text)
		return
	}
	b.submitDefaultRouteText(ctx, token, msg, text, "", "")
}

// --- Capability 2: Receipt / Photo Uploads ---

func (b *Bridge) handlePhotoMessage(ctx context.Context, token string, msg *tgMessage) {
	route := b.cfg.PhotoRoute
	if route.Capability == "" {
		if b.cfg.DefaultRoute.Capability == "" {
			_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "⚠️ photo_route is not configured in node.yaml.")
			return
		}
		stagingDir := route.StagingDir
		tmpl := route.PromptTemplate
		route = b.cfg.DefaultRoute
		if route.StagingDir == "" {
			route.StagingDir = stagingDir
		}
		if tmpl != "" {
			route.PromptTemplate = tmpl
		}
	}

	var fileID, mimeType, origName string
	var declaredSize int64
	if len(msg.Photo) > 0 {
		largest := msg.Photo[len(msg.Photo)-1]
		fileID = largest.FileID
		declaredSize = largest.FileSize
	} else if msg.Document != nil {
		fileID = msg.Document.FileID
		declaredSize = msg.Document.FileSize
		mimeType = msg.Document.MimeType
		origName = msg.Document.FileName
	}

	if declaredSize > maxPhotoBytes {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "⚠️ Image exceeds 15 MiB upload limit.")
		return
	}

	tgF, imgBytes, err := b.downloadTelegramFile(ctx, token, fileID, maxPhotoBytes)
	if err != nil {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "⚠️ Failed to download image: "+RedactSecrets(err.Error(), token))
		return
	}
	if len(imgBytes) == 0 {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "⚠️ Downloaded image is empty.")
		return
	}

	stagingDir := strings.TrimSpace(route.StagingDir)
	if stagingDir == "" {
		stagingDir = config.ExpandPath("~/.local/share/orch/telegram-inbox")
	}
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "⚠️ Failed to prepare staging directory.")
		b.logf("telegram: mkdir staging_dir %s: %v", stagingDir, err)
		return
	}
	if err := os.Chmod(stagingDir, 0o700); err != nil {
		b.logf("telegram: chmod staging_dir %s: %v", stagingDir, err)
	}

	ext := sanitizeImageExtension(mimeType, tgF.FilePath, origName, imgBytes)
	fileName := fmt.Sprintf("tg_%d_%d%s", time.Now().Unix(), msg.MessageID, ext)
	destPath := filepath.Join(stagingDir, fileName)
	if err := writePrivateFile(destPath, imgBytes); err != nil {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "⚠️ Failed to stage uploaded image.")
		b.logf("telegram: write staged image %s: %v", destPath, err)
		return
	}

	prompt := RenderPhotoPrompt(route.PromptTemplate, destPath, msg.Caption)
	taskID, err := b.submitRouteTask(ctx, route, msg.Chat.ID, msg.MessageID, prompt, "telegram photo_route auto_approve")
	if err != nil {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "⚠️ Failed to submit receipt task: "+err.Error())
		return
	}
	_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "🧾 Queued receipt task "+taskID)
}

func sanitizeImageExtension(mimeType, remotePath, origName string, data []byte) string {
	switch strings.ToLower(strings.TrimSpace(mimeType)) {
	case "image/png":
		return ".png"
	case "image/webp":
		return ".webp"
	case "image/jpeg", "image/jpg":
		return ".jpg"
	}
	for _, candidate := range []string{remotePath, origName} {
		switch strings.ToLower(strings.TrimSpace(filepath.Ext(candidate))) {
		case ".png":
			return ".png"
		case ".webp":
			return ".webp"
		case ".jpg", ".jpeg":
			return ".jpg"
		}
	}
	switch http.DetectContentType(data) {
	case "image/png":
		return ".png"
	case "image/webp":
		return ".webp"
	default:
		return ".jpg"
	}
}

func writePrivateFile(destPath string, data []byte) error {
	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Chmod(destPath, 0o600)
}

// --- Capability 4: Voice Notes ---

func (b *Bridge) handleVoiceMessage(ctx context.Context, token string, msg *tgMessage) {
	if !b.cfg.Transcription.Enabled {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID,
			"⚠️ Voice transcription is disabled. Enable telegram.transcription.enabled and set telegram.transcription.api_key_file in node.yaml.")
		return
	}
	if _, err := readSecretFile(b.cfg.Transcription.APIKeyFile); err != nil {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID,
			"⚠️ Voice transcription API key file is missing or unreadable. Configure telegram.transcription.api_key_file in node.yaml.")
		return
	}

	var fileID, mimeType string
	var declaredSize int64
	if msg.Voice != nil {
		fileID = msg.Voice.FileID
		mimeType = msg.Voice.MimeType
		declaredSize = msg.Voice.FileSize
	} else if msg.Audio != nil {
		fileID = msg.Audio.FileID
		mimeType = msg.Audio.MimeType
		declaredSize = msg.Audio.FileSize
	}

	if declaredSize > maxVoiceBytes {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "⚠️ Voice note exceeds 20 MiB limit.")
		return
	}

	tgF, audioBytes, err := b.downloadTelegramFile(ctx, token, fileID, maxVoiceBytes)
	if err != nil {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "⚠️ Failed to download voice note: "+RedactSecrets(err.Error(), token))
		return
	}

	transcript, err := transcribeAudio(ctx, b.httpClient, b.cfg.Transcription, tgF.FilePath, mimeType, audioBytes)
	if err != nil {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "⚠️ Transcription failed: "+RedactSecrets(err.Error(), token))
		return
	}
	if transcript == "" {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "⚠️ Voice note produced an empty transcript.")
		return
	}

	_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "🎙️ Transcript: "+transcript)
	b.submitDefaultRouteText(ctx, token, msg, transcript, msg.Caption, transcript)
}

// --- Capability 3: Slash Commands & Default Route ---

func (b *Bridge) handleSlashCommand(ctx context.Context, token string, msg *tgMessage, text string) {
	cmdToken, rest := splitCommand(text)
	switch cmdToken {
	case "/start", "/help":
		b.cmdHelp(ctx, token, msg)
	case "/status":
		b.cmdStatus(ctx, token, msg)
	case "/tasks":
		b.cmdTasks(ctx, token, msg)
	case "/approve":
		b.cmdApproveOrDeny(ctx, token, msg, "approved", rest)
	case "/deny":
		b.cmdApproveOrDeny(ctx, token, msg, "denied", rest)
	case "/cancel":
		b.cmdCancel(ctx, token, msg, rest)
	case "/stop_all", "/stopall", "/stop-all":
		b.cmdStopAll(ctx, token, msg)
	case "/wake":
		b.cmdWake(ctx, token, msg, rest)
	case "/boss":
		if strings.TrimSpace(rest) == "" {
			_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "Usage: /boss <prompt>")
			return
		}
		b.submitDefaultRouteText(ctx, token, msg, rest, "", "")
	default:
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "Unknown command. Send /help for available commands.")
	}
}

func splitCommand(text string) (string, string) {
	trimmed := strings.TrimSpace(text)
	idx := strings.IndexAny(trimmed, " \t\r\n")
	var cmd, rest string
	if idx < 0 {
		cmd = trimmed
	} else {
		cmd = trimmed[:idx]
		rest = strings.TrimSpace(trimmed[idx+1:])
	}
	if at := strings.IndexByte(cmd, '@'); at > 0 {
		cmd = cmd[:at]
	}
	return strings.ToLower(cmd), rest
}

func (b *Bridge) cmdHelp(ctx context.Context, token string, msg *tgMessage) {
	defCap := b.cfg.DefaultRoute.Capability
	if defCap == "" {
		defCap = "(unconfigured)"
	}
	photoCap := b.cfg.PhotoRoute.Capability
	if photoCap == "" {
		if b.cfg.DefaultRoute.Capability != "" {
			photoCap = b.cfg.DefaultRoute.Capability + " (fallback)"
		} else {
			photoCap = "(unconfigured)"
		}
	}
	voiceState := "disabled"
	if b.cfg.Transcription.Enabled {
		voiceState = "enabled (" + b.cfg.Transcription.Model + ")"
	}

	var sb strings.Builder
	sb.WriteString("🤖 <b>orchd Telegram Bridge</b>\n\n")
	sb.WriteString("<b>Commands</b>\n")
	sb.WriteString("• /status — Node, RC &amp; peer health\n")
	sb.WriteString("• /tasks — Recent tasks &amp; pending approvals\n")
	sb.WriteString("• /boss &lt;text&gt; — Submit prompt to default route\n")
	sb.WriteString("• /approve &lt;task_id&gt; — Approve pending task\n")
	sb.WriteString("• /deny &lt;task_id&gt; [reason] — Deny pending task\n")
	sb.WriteString("• /cancel &lt;task_id&gt; — Cancel active/pending task\n")
	sb.WriteString("• /wake [node_id] — Wake Remote Control daemon\n")
	sb.WriteString("• /stop_all — Emergency stop all active workers\n\n")
	sb.WriteString("<b>Routes</b>\n")
	fmt.Fprintf(&sb, "• Default: <code>%s</code>\n", html.EscapeString(defCap))
	fmt.Fprintf(&sb, "• Photo: <code>%s</code>\n", html.EscapeString(photoCap))
	fmt.Fprintf(&sb, "• Voice: <code>%s</code>", html.EscapeString(voiceState))

	_ = b.sendHTMLWithFallback(ctx, token, msg.Chat.ID, msg.MessageID, sb.String(), sb.String(), nil)
}

func (b *Bridge) cmdStatus(ctx context.Context, token string, msg *tgMessage) {
	var health map[string]any
	hCode, hRaw, hErr := b.callOrch(ctx, http.MethodGet, "/v1/health", nil, &health)
	if hErr != nil || hCode != http.StatusOK {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "⚠️ Health check failed: "+extractOrchError(hCode, hRaw))
		return
	}

	var peersResp struct {
		Peers []struct {
			NodeID string `json:"node_id"`
			Status string `json:"status"`
		} `json:"peers"`
	}
	_, _, _ = b.callOrch(ctx, http.MethodGet, "/v1/peers", nil, &peersResp)

	nodeID, _ := health["node_id"].(string)
	if nodeID == "" {
		nodeID = b.nodeID
	}
	uptimeSec := intFromAny(health["uptime_sec"])
	activeWorkers := intFromAny(health["active_workers"])
	rcState := summarizeRCState(health["remote_control"])

	var htmlBuf, plainBuf strings.Builder
	fmt.Fprintf(&htmlBuf, "🟢 <b>Node</b>: <code>%s</code>\n", html.EscapeString(nodeID))
	fmt.Fprintf(&htmlBuf, "• Uptime: <code>%s</code>\n", html.EscapeString((time.Duration(uptimeSec) * time.Second).String()))
	fmt.Fprintf(&htmlBuf, "• Active workers: <code>%d</code>\n", activeWorkers)
	fmt.Fprintf(&htmlBuf, "• Remote control: <code>%s</code>\n", html.EscapeString(rcState))

	fmt.Fprintf(&plainBuf, "🟢 Node: %s\n• Uptime: %s\n• Active workers: %d\n• Remote control: %s\n",
		nodeID, (time.Duration(uptimeSec) * time.Second).String(), activeWorkers, rcState)

	if len(peersResp.Peers) == 0 {
		htmlBuf.WriteString("• Peers: <code>none</code>")
		plainBuf.WriteString("• Peers: none")
	} else {
		htmlBuf.WriteString("<b>Peers</b>\n")
		plainBuf.WriteString("Peers:\n")
		for _, p := range peersResp.Peers {
			fmt.Fprintf(&htmlBuf, "• <code>%s</code>: <code>%s</code>\n",
				html.EscapeString(p.NodeID), html.EscapeString(p.Status))
			fmt.Fprintf(&plainBuf, "• %s: %s\n", p.NodeID, p.Status)
		}
	}

	_ = b.sendHTMLWithFallback(ctx, token, msg.Chat.ID, msg.MessageID,
		strings.TrimSpace(htmlBuf.String()), strings.TrimSpace(plainBuf.String()), nil)
}

func summarizeRCState(raw any) string {
	m, ok := raw.(map[string]any)
	if !ok || m == nil {
		return "n/a"
	}
	if enabled, ok := m["enabled"].(bool); ok && !enabled {
		return "disabled"
	}
	if standby, _ := m["standby"].(bool); standby {
		return "standby"
	}
	health, _ := m["health"].(string)
	conn, _ := m["connection_state"].(string)
	if health != "" && conn != "" && conn != "unknown" {
		return health + " (" + conn + ")"
	}
	if health != "" {
		return health
	}
	return "unknown"
}

func intFromAny(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case string:
		i, _ := strconv.Atoi(n)
		return i
	default:
		return 0
	}
}

func (b *Bridge) cmdTasks(ctx context.Context, token string, msg *tgMessage) {
	var resp struct {
		Tasks []state.Task `json:"tasks"`
	}
	code, raw, err := b.callOrch(ctx, http.MethodGet, "/v1/tasks?limit=10", nil, &resp)
	if err != nil || code != http.StatusOK {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "⚠️ Failed to list tasks: "+extractOrchError(code, raw))
		return
	}
	if len(resp.Tasks) == 0 {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "📋 No recent tasks.")
		return
	}

	var pending []state.Task
	for _, t := range resp.Tasks {
		if strings.EqualFold(t.Status, "awaiting_approval") {
			pending = append(pending, t)
		}
	}

	cockpitURL := b.cfg.EffectiveCockpitURL()
	var htmlBuf, plainBuf strings.Builder
	htmlBuf.WriteString("📋 <b>Recent Tasks</b>\n")
	plainBuf.WriteString("📋 Recent Tasks\n")
	for _, t := range resp.Tasks {
		icon := statusIcon(t.Status)
		desc := TruncateRunes(strings.TrimSpace(t.Description), 60)
		taskHTML := fmt.Sprintf("<code>%s</code>", html.EscapeString(t.TaskID))
		if cockpitURL != "" && strings.TrimSpace(t.TaskID) != "" {
			taskHref := cockpitURL + "#task/" + url.PathEscape(strings.TrimSpace(t.TaskID))
			taskHTML = fmt.Sprintf(`<a href="%s">%s</a>`, html.EscapeString(taskHref), html.EscapeString(t.TaskID))
		}
		if desc != "" {
			fmt.Fprintf(&htmlBuf, "%s %s [%s] <code>%s</code> — %s\n",
				icon, taskHTML, html.EscapeString(t.Status),
				html.EscapeString(t.Capability), html.EscapeString(desc))
			fmt.Fprintf(&plainBuf, "%s %s [%s] %s — %s\n",
				icon, t.TaskID, t.Status, t.Capability, desc)
		} else {
			fmt.Fprintf(&htmlBuf, "%s %s [%s] <code>%s</code>\n",
				icon, taskHTML, html.EscapeString(t.Status),
				html.EscapeString(t.Capability))
			fmt.Fprintf(&plainBuf, "%s %s [%s] %s\n",
				icon, t.TaskID, t.Status, t.Capability)
		}
	}

	var markup *tgInlineKeyboardMarkup
	if len(pending) > 0 {
		rows := make([][]tgInlineKeyboardButton, 0, len(pending))
		for _, t := range pending {
			approveLabel := "✅ Approve"
			denyLabel := "❌ Deny"
			if len(pending) > 1 {
				shortID := TruncateRunes(t.TaskID, 14)
				approveLabel = "✅ Approve " + shortID
				denyLabel = "❌ Deny " + shortID
			}
			rows = append(rows, []tgInlineKeyboardButton{
				{Text: approveLabel, CallbackData: "approve:" + t.TaskID},
				{Text: denyLabel, CallbackData: "deny:" + t.TaskID},
			})
		}
		markup = &tgInlineKeyboardMarkup{InlineKeyboard: rows}
	}

	_ = b.sendHTMLWithFallback(ctx, token, msg.Chat.ID, msg.MessageID,
		strings.TrimSpace(htmlBuf.String()), strings.TrimSpace(plainBuf.String()), markup)
}

func statusIcon(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed":
		return "✅"
	case "failed":
		return "❌"
	case "cancelled":
		return "🚫"
	case "timed_out":
		return "⏱️"
	case "awaiting_approval":
		return "⏳"
	case "running":
		return "🔄"
	default:
		return "•"
	}
}

func (b *Bridge) cmdApproveOrDeny(ctx context.Context, token string, msg *tgMessage, decision, rest string) {
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		if decision == "approved" {
			_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "Usage: /approve <task_id>")
		} else {
			_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "Usage: /deny <task_id> [reason]")
		}
		return
	}
	taskID := fields[0]
	reason := "via telegram"
	if len(fields) > 1 {
		reason = strings.TrimSpace(strings.TrimPrefix(rest, taskID))
	}

	code, raw, err := b.callOrch(ctx, http.MethodPost, "/v1/tasks/"+url.PathEscape(taskID)+"/approve", map[string]any{
		"decision": decision,
		"reason":   reason,
	}, nil)
	if err != nil || code >= 400 {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "⚠️ "+extractOrchError(code, raw))
		return
	}
	if decision == "approved" {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "✅ Approved "+taskID)
	} else {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "❌ Denied "+taskID)
	}
}

func (b *Bridge) cmdCancel(ctx context.Context, token string, msg *tgMessage, rest string) {
	taskID := strings.TrimSpace(rest)
	if taskID == "" || strings.ContainsAny(taskID, " \t") {
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "Usage: /cancel <task_id>")
			return
		}
		taskID = fields[0]
	}
	code, raw, err := b.callOrch(ctx, http.MethodPost, "/v1/tasks/"+url.PathEscape(taskID)+"/cancel", map[string]any{}, nil)
	if err != nil || code >= 400 {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "⚠️ "+extractOrchError(code, raw))
		return
	}
	_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "🚫 Cancelled "+taskID)
}

func (b *Bridge) cmdStopAll(ctx context.Context, token string, msg *tgMessage) {
	var resp struct {
		StoppedCount int `json:"stopped_count"`
	}
	code, raw, err := b.callOrch(ctx, http.MethodPost, "/v1/stop-all", map[string]any{}, &resp)
	if err != nil || code >= 400 {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "⚠️ Stop-all failed: "+extractOrchError(code, raw))
		return
	}
	_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, fmt.Sprintf("🛑 Stopped all active tasks/workers (count=%d).", resp.StoppedCount))
}

func (b *Bridge) wakeRemoteControl(ctx context.Context, targetNodeID string) (int, map[string]any, []byte, error) {
	target := strings.TrimSpace(targetNodeID)
	path := "/v1/remote-control/wake"
	if target != "" && target != b.nodeID {
		path = "/v1/peers/" + url.PathEscape(target) + "/remote-control/wake"
	}
	var out map[string]any
	code, raw, err := b.callOrch(ctx, http.MethodPost, path, map[string]any{"reason": "via telegram"}, &out)
	return code, out, raw, err
}

func (b *Bridge) cmdWake(ctx context.Context, token string, msg *tgMessage, rest string) {
	target := ""
	if fields := strings.Fields(rest); len(fields) > 0 {
		target = fields[0]
	}
	code, out, raw, err := b.wakeRemoteControl(ctx, target)
	if err != nil || code >= 400 {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "⚠️ Wake failed: "+extractOrchError(code, raw))
		return
	}
	nodeLabel, _ := out["node_id"].(string)
	if nodeLabel == "" {
		if target != "" {
			nodeLabel = target
		} else {
			nodeLabel = b.nodeID
		}
	}
	status, _ := out["status"].(string)
	action, _ := out["action"].(string)
	if action != "" {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, fmt.Sprintf("⚡ Wake %s: %s (%s)", nodeLabel, status, action))
		return
	}
	_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, fmt.Sprintf("⚡ Wake %s: %s", nodeLabel, status))
}

func (b *Bridge) submitDefaultRouteText(ctx context.Context, token string, msg *tgMessage, text, caption, transcript string) {
	route := b.cfg.DefaultRoute
	if route.Capability == "" {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "⚠️ default_route is not configured in node.yaml.")
		return
	}
	prompt := RenderTextPrompt(route.PromptTemplate, text, caption, transcript)
	if prompt == "" {
		return
	}
	taskID, err := b.submitRouteTask(ctx, route, msg.Chat.ID, msg.MessageID, prompt, "telegram default_route auto_approve")
	if err != nil {
		_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "⚠️ Failed to submit task: "+err.Error())
		return
	}
	_ = b.sendPlain(ctx, token, msg.Chat.ID, msg.MessageID, "📨 Queued "+taskID)
}

func (b *Bridge) submitRouteTask(
	ctx context.Context,
	route config.TelegramRouteConfig,
	chatID int64,
	msgID int64,
	prompt string,
	autoApproveReason string,
) (string, error) {
	if b.cfg.WakeRemoteControl {
		_, _, _, _ = b.wakeRemoteControl(ctx, "")
	}

	ctxMap := map[string]any{
		"prompt": prompt,
	}
	if route.Workspace != "" {
		ctxMap["workspace"] = route.Workspace
	}
	if route.ConversationID != "" {
		ctxMap["conversation_id"] = route.ConversationID
	}
	if route.ProjectID != "" {
		ctxMap["project_id"] = route.ProjectID
	}
	if route.Model != "" {
		ctxMap["model"] = route.Model
	}

	idemKey := b.nextIdempotencyKey(chatID, msgID)
	b.preTrackSubmission(idemKey, chatID, msgID)

	reqPayload := map[string]any{
		"capability":      route.Capability,
		"description":     TruncateRunes(prompt, 240),
		"idempotency_key": idemKey,
		"context":         ctxMap,
	}
	if route.AutoApprove {
		reqPayload["auto_approve"] = true
		if strings.TrimSpace(autoApproveReason) != "" {
			reqPayload["approval_reason"] = strings.TrimSpace(autoApproveReason)
		}
	}

	var submitResp struct {
		Task state.Task `json:"task"`
	}
	code, raw, err := b.callOrch(ctx, http.MethodPost, "/v1/tasks", reqPayload, &submitResp)
	if err != nil {
		b.finishSubmissionTracking(idemKey, "", chatID, msgID)
		return "", err
	}
	if code >= 400 {
		b.finishSubmissionTracking(idemKey, "", chatID, msgID)
		return "", errors.New(extractOrchError(code, raw))
	}

	taskID := submitResp.Task.TaskID
	b.finishSubmissionTracking(idemKey, taskID, chatID, msgID)
	return taskID, nil
}
