package telegram_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/duzun/agy-orch/internal/config"
	"github.com/duzun/agy-orch/internal/policy"
	"github.com/duzun/agy-orch/internal/registry"
	"github.com/duzun/agy-orch/internal/remotecontrol"
	"github.com/duzun/agy-orch/internal/server"
	"github.com/duzun/agy-orch/internal/state"
	"github.com/duzun/agy-orch/internal/telegram"
	"github.com/duzun/agy-orch/internal/worker"
)

const (
	testBotToken     = "123456789:AAH_fake_unit_test_bot_secret_xyz"
	testWhisperKey   = "gsk_fake_unit_test_whisper_key_abc"
	testAllowedUser  = int64(100001)
	testAttackerUser = int64(999999)
	testGroupChatID  = int64(-100555555)
)

// --- Fake Telegram Bot API Server ---

type sentMessageRecord struct {
	ChatID           int64           `json:"chat_id"`
	ReplyToMessageID int64           `json:"reply_to_message_id"`
	Text             string          `json:"text"`
	ParseMode        string          `json:"parse_mode"`
	ReplyMarkup      json.RawMessage `json:"reply_markup"`
}

type editedMessageRecord struct {
	ChatID      int64           `json:"chat_id"`
	MessageID   int64           `json:"message_id"`
	Text        string          `json:"text"`
	ReplyMarkup json.RawMessage `json:"reply_markup"`
}

type answeredCallbackRecord struct {
	CallbackQueryID string `json:"callback_query_id"`
	Text            string `json:"text"`
}

type fakeTelegramAPI struct {
	*httptest.Server
	token string

	mu            sync.Mutex
	nextUpdateID  int64
	updates       []map[string]any
	files         map[string]fakeTGFile
	sentMessages  []sentMessageRecord
	editedMsgs    []editedMessageRecord
	callbackAcks  []answeredCallbackRecord
	commands      []map[string]any
	getFileCalls  int32
	downloadCalls int32
	failGetMeCode int
}

type fakeTGFile struct {
	RemotePath string
	Bytes      []byte
}

func newFakeTelegramAPI(t *testing.T, token string) *fakeTelegramAPI {
	t.Helper()
	f := &fakeTelegramAPI{
		token:        token,
		nextUpdateID: 1,
		files:        make(map[string]fakeTGFile),
	}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		botPrefix := "/bot" + f.token + "/"
		filePrefix := "/file/bot" + f.token + "/"

		if strings.HasPrefix(r.URL.Path, filePrefix) {
			atomic.AddInt32(&f.downloadCalls, 1)
			rel := strings.TrimPrefix(r.URL.Path, filePrefix)
			f.mu.Lock()
			var found *fakeTGFile
			for _, item := range f.files {
				if item.RemotePath == rel {
					cp := item
					found = &cp
					break
				}
			}
			f.mu.Unlock()
			if found == nil {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(found.Bytes)
			return
		}

		if !strings.HasPrefix(r.URL.Path, botPrefix) {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":          false,
				"error_code":  401,
				"description": "Unauthorized",
			})
			return
		}

		method := strings.TrimPrefix(r.URL.Path, botPrefix)
		bodyBytes, _ := io.ReadAll(r.Body)

		switch method {
		case "getMe":
			f.mu.Lock()
			failCode := f.failGetMeCode
			f.mu.Unlock()
			if failCode > 0 {
				w.WriteHeader(failCode)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok":          false,
					"error_code":  failCode,
					"description": "simulated getMe failure for " + f.token,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true,
				"result": map[string]any{
					"id":       777000,
					"is_bot":   true,
					"username": "orchd_test_bot",
				},
			})

		case "setMyCommands":
			var req struct {
				Commands []map[string]any `json:"commands"`
			}
			_ = json.Unmarshal(bodyBytes, &req)
			f.mu.Lock()
			f.commands = req.Commands
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})

		case "getUpdates":
			var req struct {
				Offset int64 `json:"offset"`
			}
			_ = json.Unmarshal(bodyBytes, &req)
			f.mu.Lock()
			var batch []map[string]any
			var remaining []map[string]any
			for _, u := range f.updates {
				uid, _ := u["update_id"].(int64)
				if uid >= req.Offset {
					batch = append(batch, u)
				}
				if uid >= req.Offset {
					remaining = append(remaining, u)
				}
			}
			f.updates = remaining
			f.mu.Unlock()

			if len(batch) == 0 {
				// Short pause to avoid tight loop during tests while staying fast.
				select {
				case <-r.Context().Done():
					return
				case <-time.After(15 * time.Millisecond):
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     true,
				"result": batch,
			})

		case "sendMessage":
			var rec sentMessageRecord
			_ = json.Unmarshal(bodyBytes, &rec)
			f.mu.Lock()
			f.sentMessages = append(f.sentMessages, rec)
			msgID := int64(len(f.sentMessages) + 1000)
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true,
				"result": map[string]any{
					"message_id": msgID,
				},
			})

		case "editMessageText":
			var rec editedMessageRecord
			_ = json.Unmarshal(bodyBytes, &rec)
			f.mu.Lock()
			f.editedMsgs = append(f.editedMsgs, rec)
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})

		case "answerCallbackQuery":
			var rec answeredCallbackRecord
			_ = json.Unmarshal(bodyBytes, &rec)
			f.mu.Lock()
			f.callbackAcks = append(f.callbackAcks, rec)
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})

		case "getFile":
			atomic.AddInt32(&f.getFileCalls, 1)
			var req struct {
				FileID string `json:"file_id"`
			}
			_ = json.Unmarshal(bodyBytes, &req)
			f.mu.Lock()
			item, ok := f.files[req.FileID]
			f.mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "description": "file not found"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true,
				"result": map[string]any{
					"file_id":   req.FileID,
					"file_size": len(item.Bytes),
					"file_path": item.RemotePath,
				},
			})

		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeTelegramAPI) putFile(fileID, remotePath string, data []byte) {
	f.mu.Lock()
	f.files[fileID] = fakeTGFile{RemotePath: remotePath, Bytes: append([]byte(nil), data...)}
	f.mu.Unlock()
}

func (f *fakeTelegramAPI) pushMessage(msg map[string]any) {
	f.mu.Lock()
	id := f.nextUpdateID
	f.nextUpdateID++
	f.updates = append(f.updates, map[string]any{
		"update_id": id,
		"message":   msg,
	})
	f.mu.Unlock()
}

func (f *fakeTelegramAPI) pushCallback(cb map[string]any) {
	f.mu.Lock()
	id := f.nextUpdateID
	f.nextUpdateID++
	f.updates = append(f.updates, map[string]any{
		"update_id":      id,
		"callback_query": cb,
	})
	f.mu.Unlock()
}

func (f *fakeTelegramAPI) messagesSnapshot() []sentMessageRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]sentMessageRecord, len(f.sentMessages))
	copy(out, f.sentMessages)
	return out
}

func (f *fakeTelegramAPI) editsSnapshot() []editedMessageRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]editedMessageRecord, len(f.editedMsgs))
	copy(out, f.editedMsgs)
	return out
}

// --- Fake RemoteControl SystemdBackend & EnvProbe ---

type fakeRCBackend struct {
	mu         sync.Mutex
	unit       remotecontrol.UnitInfo
	startCalls int
}

func (b *fakeRCBackend) ShowUnit(ctx context.Context, unit string) (remotecontrol.UnitInfo, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.unit, nil
}
func (b *fakeRCBackend) StartUnit(ctx context.Context, unit string) error {
	b.mu.Lock()
	b.startCalls++
	b.unit.ActiveState = "active"
	b.unit.SubState = "running"
	b.unit.MainPID = 1234
	b.mu.Unlock()
	return nil
}
func (b *fakeRCBackend) StopUnit(ctx context.Context, unit string) error {
	b.mu.Lock()
	b.unit.ActiveState = "inactive"
	b.unit.SubState = "dead"
	b.unit.MainPID = 0
	b.mu.Unlock()
	return nil
}
func (b *fakeRCBackend) RestartUnit(ctx context.Context, unit string) error      { return nil }
func (b *fakeRCBackend) StartRemoteControl(ctx context.Context) (string, error)  { return "ok", nil }
func (b *fakeRCBackend) ReadLogPath(mainPID int) string                          { return "" }
func (b *fakeRCBackend) ReadJournalTail(ctx context.Context, unit string) string { return "" }

type fakeRCProbe struct{}

func (fakeRCProbe) Now() time.Time                                      { return time.Now() }
func (fakeRCProbe) SuspendOffset() (time.Duration, error)               { return 0, nil }
func (fakeRCProbe) NetworkFingerprint() string                          { return "eth0=10.0.0.2" }
func (fakeRCProbe) CheckInternet(ctx context.Context, addr string) bool { return true }

// --- Thread-safe Log Buffer ---

type safeLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *safeLogBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *safeLogBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// --- Test Harness ---

type tgTestEnv struct {
	tmp       string
	ws        string
	inbox     string
	tokenFile string
	keyFile   string
	store     *state.Store
	srv       *server.Server
	tgAPI     *fakeTelegramAPI
	rcBackend *fakeRCBackend
	logs      *safeLogBuffer
	logger    *log.Logger
	localTok  string
}

func newTGTestEnv(t *testing.T, writeTokenNow bool, customize func(*config.TelegramConfig), extraOpts ...telegram.Option) (*tgTestEnv, *telegram.Bridge, context.CancelFunc) {
	t.Helper()
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "workspace")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	inbox := filepath.Join(tmp, "tg-inbox")
	tokenFile := filepath.Join(tmp, "telegram.token")
	if writeTokenNow {
		if err := os.WriteFile(tokenFile, []byte(testBotToken+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	keyFile := filepath.Join(tmp, "whisper.key")
	if err := os.WriteFile(keyFile, []byte(testWhisperKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Lightweight fake agy script for print backend so delegated tasks complete cleanly in tests.
	fakeAgy := filepath.Join(tmp, "fake-agy.sh")
	script := "#!/bin/sh\necho '{\"update\":{\"sessionUpdate\":\"agent_message_chunk\",\"content\":{\"text\":\"Processed \"}}}'\necho '{\"update\":{\"sessionUpdate\":\"agent_message_chunk\",\"content\":{\"text\":\"successfully.\"}}}'\necho '{\"type\":\"result\",\"status\":\"SUCCESS\"}'\n"
	if err := os.WriteFile(fakeAgy, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	tgAPI := newFakeTelegramAPI(t, testBotToken)

	nodeCfg := config.DefaultNodeConfig()
	nodeCfg.NodeID = "node-a"
	nodeCfg.StateDB = filepath.Join(tmp, "state.db")
	nodeCfg.RuntimeDir = filepath.Join(tmp, "runtime")
	nodeCfg.AgyBin = fakeAgy
	nodeCfg.WorkerBackend = "print"
	nodeCfg.AllowedPaths = []string{ws, inbox}
	nodeCfg.DeniedPaths = []string{"/etc", filepath.Join(tmp, ".ssh")}
	zeroDelay := 0
	nodeCfg.Telegram = config.TelegramConfig{
		Enabled:                true,
		APIBaseURL:             tgAPI.URL,
		BotTokenFile:           tokenFile,
		AllowedUserIDs:         []int64{testAllowedUser},
		PollTimeoutSec:         1,
		ApprovalNotifyDelaySec: &zeroDelay,
		DefaultRoute: config.TelegramRouteConfig{
			Capability: "project.analyze",
			Workspace:  ws,
		},
		PhotoRoute: config.TelegramRouteConfig{
			Capability:  "project.implement",
			Workspace:   ws,
			StagingDir:  inbox,
			AutoApprove: true,
		},
		Transcription: config.TelegramTranscriptionConfig{
			Enabled:    true,
			BaseURL:    tgAPI.URL, // overridden per test when fake Whisper is used
			APIKeyFile: keyFile,
			Model:      "whisper-large-v3-turbo",
		},
	}
	if customize != nil {
		customize(&nodeCfg.Telegram)
	}
	normTG, err := nodeCfg.Telegram.Normalized()
	if err != nil {
		t.Fatalf("Telegram.Normalized: %v", err)
	}
	nodeCfg.Telegram = normTG

	caps := config.DefaultCapabilitiesConfig()
	for i := range caps.Capabilities {
		if caps.Capabilities[i].Handler == "agy" {
			caps.Capabilities[i].ProbeBin = fakeAgy
		}
	}

	bundle := &config.Bundle{
		LocalToken:   "local-bearer-token-0123456789abcdef0123456789",
		Node:         nodeCfg,
		Capabilities: caps,
		Peers: config.PeersConfig{
			Peers: []config.PeerDef{
				{NodeID: "node-b", URLs: []string{"https://127.0.0.1:19443"}, Enabled: false},
			},
		},
	}

	st, err := state.Open(nodeCfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}

	pol := policy.New(nodeCfg.NodeID, nodeCfg.MaxHops, nodeCfg.AllowedPaths, nodeCfg.DeniedPaths, nodeCfg.ApprovalRequired)
	reg := registry.New(bundle.Capabilities.Capabilities, 30*time.Second)
	mgr := worker.New(nodeCfg, st, pol, reg)

	rcBackend := &fakeRCBackend{
		unit: remotecontrol.UnitInfo{
			LoadState:     "loaded",
			UnitFileState: "enabled",
			ActiveState:   "inactive",
			SubState:      "dead",
		},
	}
	rcCfg := config.DefaultRemoteControlWatchdogConfig()
	rcCfg.StartInStandby = true
	rcWatchdog := remotecontrol.NewWithDeps(rcCfg, rcBackend, fakeRCProbe{}, func(actor, action, target string, details any) {
		_ = st.AppendAudit(actor, action, target, details)
	})

	srv := server.New(bundle, st, pol, reg, mgr, nil)
	srv.SetRemoteControl(rcWatchdog)

	logBuf := &safeLogBuffer{}
	logger := log.New(logBuf, "", 0)

	opts := []telegram.Option{
		telegram.WithTokenPollInterval(20 * time.Millisecond),
		telegram.WithErrorBackoff(20 * time.Millisecond),
		telegram.WithLogger(logger),
	}
	opts = append(opts, extraOpts...)
	bridge := telegram.NewBridge(
		nodeCfg.Telegram,
		nodeCfg.NodeID,
		srv.Handler(),
		bundle.LocalToken,
		st,
		opts...,
	)
	srv.SetTelegram(bridge)

	ctx, cancel := context.WithCancel(context.Background())
	go bridge.Start(ctx)

	t.Cleanup(func() {
		cancel()
		bridge.Wait()
		_, _ = mgr.StopAll()
		_ = mgr.Close()
		_ = st.Close()
	})

	env := &tgTestEnv{
		tmp:       tmp,
		ws:        ws,
		inbox:     inbox,
		tokenFile: tokenFile,
		keyFile:   keyFile,
		store:     st,
		srv:       srv,
		tgAPI:     tgAPI,
		rcBackend: rcBackend,
		logs:      logBuf,
		logger:    logger,
		localTok:  bundle.LocalToken,
	}
	return env, bridge, cancel
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func callServerInProc(t *testing.T, env *tgTestEnv, method, path string, body any) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://127.0.0.1"+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+env.localTok)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	env.srv.Handler().ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// 1. Hot token-file detection + non-secret /v1/health snapshot
func TestHotTokenActivationAndHealthSnapshot(t *testing.T) {
	env, bridge, _ := newTGTestEnv(t, false, nil)

	// Starts in waiting_for_token without crashing orchd.
	waitForCondition(t, 2*time.Second, "waiting_for_token log", func() bool {
		return bridge.Snapshot().State == telegram.StateWaitingForToken &&
			strings.Contains(env.logs.String(), "waiting for non-empty bot_token_file")
	})

	// Check /v1/health exposes non-secret snapshot (zero tokens, zero user IDs).
	code, healthRaw := callServerInProc(t, env, http.MethodGet, "/v1/health", nil)
	if code != http.StatusOK {
		t.Fatalf("expected 200 on /v1/health, got %d", code)
	}
	if strings.Contains(string(healthRaw), testBotToken) || strings.Contains(string(healthRaw), "100001") {
		t.Fatalf("/v1/health leaked token or user ID: %s", string(healthRaw))
	}
	var hMap map[string]any
	if err := json.Unmarshal(healthRaw, &hMap); err != nil {
		t.Fatal(err)
	}
	tgSnap, _ := hMap["telegram"].(map[string]any)
	if tgSnap["state"] != "waiting_for_token" || int(tgSnap["allowed_users_count"].(float64)) != 1 {
		t.Fatalf("unexpected initial telegram health snapshot: %v", tgSnap)
	}

	// Write empty/whitespace token first -> must remain in waiting_for_token.
	if err := os.WriteFile(env.tokenFile, []byte("   \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if bridge.Snapshot().State != telegram.StateWaitingForToken {
		t.Fatalf("expected empty token file to keep state=waiting_for_token, got %s", bridge.Snapshot().State)
	}

	// Write valid token -> hot-activates via getMe + setMyCommands -> state=polling!
	if err := os.WriteFile(env.tokenFile, []byte("  "+testBotToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitForCondition(t, 3*time.Second, "bridge polling state", func() bool {
		snap := bridge.Snapshot()
		return snap.State == telegram.StatePolling && snap.BotUsername == "orchd_test_bot"
	})

	if !strings.Contains(env.logs.String(), "telegram: bridge active (@orchd_test_bot, allowed_users=1)") {
		t.Fatalf("missing bridge active log: %s", env.logs.String())
	}
	if strings.Contains(env.logs.String(), testBotToken) {
		t.Fatalf("logs leaked bot token: %s", env.logs.String())
	}
}

// 2. Unauthorized user / group chat rejection (fail-closed)
func TestUnauthorizedUserAndGroupChatRejected(t *testing.T) {
	env, bridge, _ := newTGTestEnv(t, true, nil)
	waitForCondition(t, 3*time.Second, "polling", func() bool {
		return bridge.Snapshot().State == telegram.StatePolling
	})

	env.tgAPI.putFile("unauth_photo", "photos/secret.jpg", []byte("fake-jpeg-bytes"))

	// a) Unauthorized private user text + photo + command
	env.tgAPI.pushMessage(map[string]any{
		"message_id": 10,
		"from":       map[string]any{"id": testAttackerUser, "is_bot": false},
		"chat":       map[string]any{"id": testAttackerUser, "type": "private"},
		"text":       "run something unauthorized",
	})
	env.tgAPI.pushMessage(map[string]any{
		"message_id": 11,
		"from":       map[string]any{"id": testAttackerUser, "is_bot": false},
		"chat":       map[string]any{"id": testAttackerUser, "type": "private"},
		"photo": []map[string]any{
			{"file_id": "unauth_photo", "file_size": 15, "width": 100, "height": 100},
		},
	})
	// b) Allowed user speaking inside a group chat -> MUST be dropped!
	env.tgAPI.pushMessage(map[string]any{
		"message_id": 12,
		"from":       map[string]any{"id": testAllowedUser, "is_bot": false},
		"chat":       map[string]any{"id": testGroupChatID, "type": "supergroup"},
		"text":       "/status",
	})
	// c) Spoofed private chat where from.id != chat.id -> MUST be dropped!
	env.tgAPI.pushMessage(map[string]any{
		"message_id": 13,
		"from":       map[string]any{"id": testAllowedUser, "is_bot": false},
		"chat":       map[string]any{"id": testAttackerUser, "type": "private"},
		"text":       "/status",
	})
	// d) Unauthorized callback_query -> MUST be dropped!
	env.tgAPI.pushCallback(map[string]any{
		"id":   "cb_unauth_1",
		"from": map[string]any{"id": testAttackerUser, "is_bot": false},
		"data": "approve:tsk_nonexistent",
	})

	// Follow with one authorized /help message so we know all preceding updates were processed.
	env.tgAPI.pushMessage(map[string]any{
		"message_id": 99,
		"from":       map[string]any{"id": testAllowedUser, "is_bot": false},
		"chat":       map[string]any{"id": testAllowedUser, "type": "private"},
		"text":       "/help",
	})

	waitForCondition(t, 3*time.Second, "authorized /help reply", func() bool {
		return len(env.tgAPI.messagesSnapshot()) >= 1
	})

	msgs := env.tgAPI.messagesSnapshot()
	if len(msgs) != 1 || msgs[0].ChatID != testAllowedUser || msgs[0].ReplyToMessageID != 99 {
		t.Fatalf("expected strictly 1 reply to authorized /help, got %+v", msgs)
	}
	if atomic.LoadInt32(&env.tgAPI.getFileCalls) != 0 || atomic.LoadInt32(&env.tgAPI.downloadCalls) != 0 {
		t.Fatalf("expected zero file calls for unauthorized photo, got getFile=%d download=%d",
			env.tgAPI.getFileCalls, env.tgAPI.downloadCalls)
	}
	tasks, err := env.store.ListTasks("", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 0 {
		t.Fatalf("expected zero tasks created from unauthorized updates, got %d", len(tasks))
	}
}

// 3. Push awaiting_approval notification + inline callback_query approve:<task_id>
func TestApprovalPushAndInlineCallbackApprove(t *testing.T) {
	env, bridge, _ := newTGTestEnv(t, true, nil)
	waitForCondition(t, 3*time.Second, "polling", func() bool {
		return bridge.Snapshot().State == telegram.StatePolling
	})

	// Submit a task that requires explicit approval (project.implement).
	code, respBytes := callServerInProc(t, env, http.MethodPost, "/v1/tasks", map[string]any{
		"capability":  "project.implement",
		"description": "Deploy config <alpha> & verify",
		"context": map[string]any{
			"workspace": env.ws,
			"prompt":    "Deploy config <alpha> & verify",
		},
	})
	if code != http.StatusAccepted {
		t.Fatalf("expected 202 awaiting_approval, got %d: %s", code, string(respBytes))
	}
	var submitOut struct {
		Task state.Task `json:"task"`
	}
	if err := json.Unmarshal(respBytes, &submitOut); err != nil {
		t.Fatal(err)
	}
	taskID := submitOut.Task.TaskID
	if taskID == "" {
		t.Fatalf("missing task_id")
	}

	// Verify push notification arrives with HTML escaping and inline Approve/Deny buttons.
	var approvalMsg sentMessageRecord
	waitForCondition(t, 3*time.Second, "awaiting_approval push", func() bool {
		for _, m := range env.tgAPI.messagesSnapshot() {
			if strings.Contains(m.Text, "Approval Required") && strings.Contains(m.Text, taskID) {
				approvalMsg = m
				return true
			}
		}
		return false
	})

	if !strings.Contains(approvalMsg.Text, "&lt;alpha&gt; &amp; verify") {
		t.Fatalf("expected HTML-escaped description in approval push, got: %s", approvalMsg.Text)
	}
	if !strings.Contains(string(approvalMsg.ReplyMarkup), "approve:"+taskID) ||
		!strings.Contains(string(approvalMsg.ReplyMarkup), "deny:"+taskID) {
		t.Fatalf("missing approve/deny callback buttons in markup: %s", string(approvalMsg.ReplyMarkup))
	}

	// Simulate user tapping [✅ Approve] inline button!
	env.tgAPI.pushCallback(map[string]any{
		"id":   "cb_approve_1",
		"from": map[string]any{"id": testAllowedUser, "is_bot": false},
		"message": map[string]any{
			"message_id": 1001,
			"chat":       map[string]any{"id": testAllowedUser, "type": "private"},
			"text":       "⏳ Approval Required\nTask: " + taskID,
		},
		"data": "approve:" + taskID,
	})

	// Task must transition out of awaiting_approval to completed, message edited to ✅ Approved, and completion pushed!
	waitForCondition(t, 5*time.Second, "task approved & completed", func() bool {
		tsk, err := env.store.GetTask(taskID)
		return err == nil && tsk.Status == "completed"
	})
	waitForCondition(t, 3*time.Second, "editMessageText after callback", func() bool {
		edits := env.tgAPI.editsSnapshot()
		return len(edits) >= 1 && strings.Contains(edits[0].Text, "✅ Approved")
	})
}

// 4. Completion notification extracting agy_event agent_message_chunk in ascending event ID order + chunking
func TestCompletionExtractsOrderedChunksAndSplitsLongReply(t *testing.T) {
	env, bridge, _ := newTGTestEnv(t, true, nil)
	waitForCondition(t, 3*time.Second, "polling", func() bool {
		return bridge.Snapshot().State == telegram.StatePolling
	})

	task := &state.Task{
		TaskID:         "tsk_ordered_chunks_1",
		TraceID:        "trc_1",
		SenderNode:     "node-a",
		RecipientNode:  "node-a",
		OwnerPrincipal: "local",
		Capability:     "project.analyze",
		Description:    "check chunk ordering",
		Status:         "running",
	}
	if err := env.store.CreateTask(task); err != nil {
		t.Fatal(err)
	}

	// Simulate aborted attempt 1 followed by model_fallback, then 3 ordered chunks + HTML special chars + >3900 runes!
	_ = env.store.AppendTaskEvent(task.TaskID, "agy_event", map[string]any{
		"update": map[string]any{
			"sessionUpdate": "agent_message_chunk",
			"content":       map[string]any{"text": "DISCARD_ME_BEFORE_FALLBACK "},
		},
	})
	_ = env.store.AppendTaskEvent(task.TaskID, "model_fallback", map[string]any{
		"from_model": "m1",
		"to_model":   "m2",
	})

	part1 := "First <chunk> & "
	part2 := "Second \"chunk\" — "
	part3 := strings.Repeat("OmegaLine ", 420) // > 4200 chars -> forces multi-message chunking <= 3900 runes!

	for _, piece := range []string{part1, part2, part3} {
		if err := env.store.AppendTaskEvent(task.TaskID, "agy_event", map[string]any{
			"update": map[string]any{
				"sessionUpdate": "agent_message_chunk",
				"content":       map[string]any{"text": piece},
			},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Trigger terminal completion notification via Store.SetTaskResult -> Publish(task_updated).
	if err := env.store.SetTaskResult(task.TaskID, "completed", map[string]any{}, ""); err != nil {
		t.Fatal(err)
	}

	waitForCondition(t, 3*time.Second, "multi-chunk completion push", func() bool {
		count := 0
		for _, m := range env.tgAPI.messagesSnapshot() {
			if strings.Contains(m.Text, task.TaskID) {
				count++
			}
		}
		return count >= 2
	})

	var taskMsgs []sentMessageRecord
	for _, m := range env.tgAPI.messagesSnapshot() {
		if strings.Contains(m.Text, task.TaskID) {
			taskMsgs = append(taskMsgs, m)
			if utf8.RuneCountInString(m.Text) > telegram.MaxTelegramMessageRunes {
				t.Fatalf("chunk exceeded %d runes: got %d", telegram.MaxTelegramMessageRunes, utf8.RuneCountInString(m.Text))
			}
			if strings.Contains(m.Text, "DISCARD_ME_BEFORE_FALLBACK") {
				t.Fatalf("expected pre-fallback chunk to be discarded: %s", m.Text)
			}
		}
	}
	if !strings.Contains(taskMsgs[0].Text, "First &lt;chunk&gt; &amp; Second &#34;chunk&#34;") {
		t.Fatalf("chunks not concatenated in ascending event ID order or not HTML-escaped: %s", taskMsgs[0].Text)
	}
}

// 5. Photo upload staging (0600 file in 0700 dir) + photo_route submission & auto_approve
func TestPhotoUploadStagingPermissionsAndAutoApprove(t *testing.T) {
	env, bridge, _ := newTGTestEnv(t, true, func(cfg *config.TelegramConfig) {
		cfg.WakeRemoteControl = true
		cfg.PhotoRoute.PromptTemplate = ""
		cfg.PhotoRoute.AutoApprove = true
	})
	waitForCondition(t, 3*time.Second, "polling", func() bool {
		return bridge.Snapshot().State == telegram.StatePolling
	})

	// Minimal PNG header bytes
	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 'r', 'e', 'c', 'e', 'i', 'p', 't'}
	env.tgAPI.putFile("photo_small", "photos/thumb.jpg", []byte("small"))
	env.tgAPI.putFile("photo_large", "photos/receipt_large.png", pngBytes)

	env.tgAPI.pushMessage(map[string]any{
		"message_id": 501,
		"from":       map[string]any{"id": testAllowedUser, "is_bot": false},
		"chat":       map[string]any{"id": testAllowedUser, "type": "private"},
		"caption":    "Office supplies 42.50 USD",
		"photo": []map[string]any{
			{"file_id": "photo_small", "file_size": 5, "width": 90, "height": 90},
			{"file_id": "photo_large", "file_size": len(pngBytes), "width": 1280, "height": 960},
		},
	})

	var ackMsg sentMessageRecord
	waitForCondition(t, 4*time.Second, "receipt queued ack", func() bool {
		for _, m := range env.tgAPI.messagesSnapshot() {
			if strings.HasPrefix(m.Text, "🧾 Queued receipt task tsk_") {
				ackMsg = m
				return true
			}
		}
		return false
	})

	if ackMsg.ReplyToMessageID != 501 {
		t.Fatalf("expected reply_to_message_id=501, got %d", ackMsg.ReplyToMessageID)
	}
	taskID := strings.TrimSpace(strings.TrimPrefix(ackMsg.Text, "🧾 Queued receipt task"))

	// Verify staging directory is 0700 and staged file is 0600 with .png extension and exact bytes!
	dirInfo, err := os.Stat(env.inbox)
	if err != nil {
		t.Fatalf("stat inbox dir: %v", err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 staging dir, got %o", dirInfo.Mode().Perm())
	}
	entries, err := os.ReadDir(env.inbox)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 staged file in inbox, got %v err=%v", entries, err)
	}
	stagedPath := filepath.Join(env.inbox, entries[0].Name())
	if !strings.HasPrefix(entries[0].Name(), "tg_") || !strings.HasSuffix(entries[0].Name(), "_501.png") {
		t.Fatalf("unexpected staged filename %q", entries[0].Name())
	}
	fInfo, err := os.Stat(stagedPath)
	if err != nil {
		t.Fatal(err)
	}
	if fInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 staged file permissions, got %o", fInfo.Mode().Perm())
	}
	gotBytes, err := os.ReadFile(stagedPath)
	if err != nil || !bytes.Equal(gotBytes, pngBytes) {
		t.Fatalf("staged file bytes mismatch")
	}

	// Verify task was auto-approved (not stuck in awaiting_approval, and no spurious Approval Required prompt sent)
	// and completed, with prompt containing stagedPath + caption, and WakeRemoteControl triggered!
	waitForCondition(t, 5*time.Second, "auto-approved photo task completion", func() bool {
		tsk, err := env.store.GetTask(taskID)
		return err == nil && tsk.Status == "completed"
	})
	tsk, err := env.store.GetTask(taskID)
	if err != nil {
		t.Fatal(err)
	}
	var ctxMap map[string]any
	_ = json.Unmarshal(tsk.Context, &ctxMap)
	prompt, _ := ctxMap["prompt"].(string)
	if !strings.Contains(prompt, stagedPath) || !strings.Contains(prompt, "Caption: Office supplies 42.50 USD") {
		t.Fatalf("unexpected photo task prompt: %q", prompt)
	}
	for _, m := range env.tgAPI.messagesSnapshot() {
		if strings.Contains(m.Text, "Approval Required") && strings.Contains(m.Text, taskID) {
			t.Fatalf("auto_approve photo route must not emit a duplicate Approval Required prompt")
		}
	}
	env.rcBackend.mu.Lock()
	rcStarts := env.rcBackend.startCalls
	env.rcBackend.mu.Unlock()
	if rcStarts == 0 {
		t.Fatalf("expected WakeRemoteControl=true to wake remote control daemon")
	}
}

// 6. Voice note download -> /audio/transcriptions multipart upload -> default_route submission
func TestVoiceNoteTranscriptionAndDefaultRouteSubmission(t *testing.T) {
	var (
		gotAuthHeader string
		gotModel      string
		gotLang       string
		gotFileName   string
		gotFileBytes  []byte
		whisperMu     sync.Mutex
	)
	fakeWhisper := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/audio/transcriptions" {
			http.NotFound(w, r)
			return
		}
		if err := r.ParseMultipartForm(10 << 20); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		file, hdr, err := r.FormFile("file")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer file.Close()
		data, _ := io.ReadAll(file)

		whisperMu.Lock()
		gotAuthHeader = r.Header.Get("Authorization")
		gotModel = r.FormValue("model")
		gotLang = r.FormValue("language")
		gotFileName = hdr.Filename
		gotFileBytes = data
		whisperMu.Unlock()

		_ = json.NewEncoder(w).Encode(map[string]any{
			"text": "check cluster disk usage on node-a",
		})
	}))
	t.Cleanup(fakeWhisper.Close)

	env, bridge, _ := newTGTestEnv(t, true, func(cfg *config.TelegramConfig) {
		cfg.Transcription.Enabled = true
		cfg.Transcription.BaseURL = fakeWhisper.URL + "/v1"
		cfg.Transcription.Language = "en"
	})
	waitForCondition(t, 3*time.Second, "polling", func() bool {
		return bridge.Snapshot().State == telegram.StatePolling
	})

	fakeOgg := []byte("OggS-fake-opus-voice-note-payload")
	// Telegram uses .oga for voice notes; bridge must normalize filename to .ogg for Whisper APIs.
	env.tgAPI.putFile("voice_file_1", "voice/file_10.oga", fakeOgg)

	env.tgAPI.pushMessage(map[string]any{
		"message_id": 601,
		"from":       map[string]any{"id": testAllowedUser, "is_bot": false},
		"chat":       map[string]any{"id": testAllowedUser, "type": "private"},
		"voice": map[string]any{
			"file_id":   "voice_file_1",
			"mime_type": "audio/ogg",
			"file_size": len(fakeOgg),
			"duration":  4,
		},
	})

	var transcriptAck, queuedAck, completionMsg sentMessageRecord
	waitForCondition(t, 5*time.Second, "voice transcript + queued + completed messages", func() bool {
		var hasTr, hasQ, hasC bool
		for _, m := range env.tgAPI.messagesSnapshot() {
			if strings.HasPrefix(m.Text, "🎙️ Transcript: ") {
				transcriptAck = m
				hasTr = true
			}
			if strings.HasPrefix(m.Text, "📨 Queued tsk_") {
				queuedAck = m
				hasQ = true
			}
			if strings.Contains(m.Text, "Task Completed") && strings.Contains(m.Text, "Processed successfully.") {
				completionMsg = m
				hasC = true
			}
		}
		return hasTr && hasQ && hasC
	})

	whisperMu.Lock()
	if gotAuthHeader != "Bearer "+testWhisperKey {
		t.Fatalf("expected Bearer whisper key, got %q", gotAuthHeader)
	}
	if gotModel != "whisper-large-v3-turbo" || gotLang != "en" || gotFileName != "voice.ogg" {
		t.Fatalf("unexpected multipart fields: model=%q lang=%q file=%q", gotModel, gotLang, gotFileName)
	}
	if !bytes.Equal(gotFileBytes, fakeOgg) {
		t.Fatalf("uploaded audio bytes mismatch")
	}
	whisperMu.Unlock()

	if transcriptAck.Text != "🎙️ Transcript: check cluster disk usage on node-a" || transcriptAck.ReplyToMessageID != 601 {
		t.Fatalf("unexpected transcript reply: %+v", transcriptAck)
	}
	if queuedAck.ReplyToMessageID != 601 || completionMsg.ReplyToMessageID != 601 {
		t.Fatalf("expected queued & completion messages threaded to msg 601, got queued=%d completion=%d",
			queuedAck.ReplyToMessageID, completionMsg.ReplyToMessageID)
	}
}

// 7. Slash commands (/status, /tasks, /wake, /deny) + secret token redaction on HTTP errors
func TestSlashCommandsAndSecretRedaction(t *testing.T) {
	// First verify RedactSecrets directly on realistic net/url & Bearer error strings.
	rawErr := fmt.Sprintf(
		`Post "https://api.telegram.org/bot%s/getUpdates": dial tcp: i/o timeout (auth: Bearer %s)`,
		testBotToken, testWhisperKey,
	)
	scrubbed := telegram.RedactSecrets(rawErr, testBotToken, testWhisperKey)
	if strings.Contains(scrubbed, testBotToken) || strings.Contains(scrubbed, "AAH_fake") || strings.Contains(scrubbed, testWhisperKey) {
		t.Fatalf("RedactSecrets leaked secret: %s", scrubbed)
	}
	if !strings.Contains(scrubbed, "bot[REDACTED]") {
		t.Fatalf("expected bot[REDACTED] marker, got: %s", scrubbed)
	}

	env, bridge, _ := newTGTestEnv(t, true, func(cfg *config.TelegramConfig) {
		notifyApp := false
		cfg.NotifyApprovals = &notifyApp
	})
	waitForCondition(t, 3*time.Second, "polling", func() bool {
		return bridge.Snapshot().State == telegram.StatePolling
	})

	// Create a pending approval task so /tasks renders it with inline buttons.
	code, respBytes := callServerInProc(t, env, http.MethodPost, "/v1/tasks", map[string]any{
		"capability":  "project.implement",
		"description": "Pending task for /tasks list",
		"context":     map[string]any{"workspace": env.ws, "prompt": "Pending task"},
	})
	if code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", code)
	}
	var created struct {
		Task state.Task `json:"task"`
	}
	_ = json.Unmarshal(respBytes, &created)
	pendingID := created.Task.TaskID

	// Send /status, /tasks, /wake, and /deny <task_id>
	for i, cmd := range []string{"/status", "/tasks", "/wake", "/deny " + pendingID + " not now"} {
		env.tgAPI.pushMessage(map[string]any{
			"message_id": int64(700 + i),
			"from":       map[string]any{"id": testAllowedUser, "is_bot": false},
			"chat":       map[string]any{"id": testAllowedUser, "type": "private"},
			"text":       cmd,
		})
	}

	var statusReply, tasksReply, wakeReply, denyReply sentMessageRecord
	waitForCondition(t, 4*time.Second, "slash command replies", func() bool {
		var hasS, hasT, hasW, hasD bool
		for _, m := range env.tgAPI.messagesSnapshot() {
			switch m.ReplyToMessageID {
			case 700:
				statusReply = m
				hasS = true
			case 701:
				tasksReply = m
				hasT = true
			case 702:
				wakeReply = m
				hasW = true
			case 703:
				denyReply = m
				hasD = true
			}
		}
		return hasS && hasT && hasW && hasD
	})

	if !strings.Contains(statusReply.Text, "node-a") || !strings.Contains(statusReply.Text, "node-b") || !strings.Contains(statusReply.Text, "standby") {
		t.Fatalf("unexpected /status output: %s", statusReply.Text)
	}
	if !strings.Contains(tasksReply.Text, pendingID) || !strings.Contains(string(tasksReply.ReplyMarkup), "approve:"+pendingID) {
		t.Fatalf("expected /tasks output with inline approval buttons, got text=%q markup=%s",
			tasksReply.Text, string(tasksReply.ReplyMarkup))
	}
	if !strings.Contains(wakeReply.Text, "Wake node-a: awake") {
		t.Fatalf("unexpected /wake output: %s", wakeReply.Text)
	}
	if !strings.Contains(denyReply.Text, "❌ Denied "+pendingID) {
		t.Fatalf("unexpected /deny output: %s", denyReply.Text)
	}
	tsk, err := env.store.GetTask(pendingID)
	if err != nil || tsk.Status != "cancelled" {
		t.Fatalf("expected denied task to be cancelled, got %+v err=%v", tsk, err)
	}

	// Simulate an HTTP transport failure by closing the fake Telegram server while bridge polls,
	// and verify logged errors scrub the bot token!
	env.tgAPI.Close()
	waitForCondition(t, 3*time.Second, "error state after server close", func() bool {
		return bridge.Snapshot().State == telegram.StateError
	})
	logOutput := env.logs.String()
	if strings.Contains(logOutput, testBotToken) || strings.Contains(logOutput, "AAH_fake") {
		t.Fatalf("HTTP error log leaked bot token:\n%s", logOutput)
	}
	if !strings.Contains(logOutput, "bot[REDACTED]") {
		t.Fatalf("expected redacted bot[REDACTED] URL in error log, got:\n%s", logOutput)
	}
}

// 8. Startup sweep pushes pre-existing awaiting_approval tasks once + /boss, /approve, /cancel, /stop_all, and setup hints
func TestStartupPendingApprovalsAndControlCommands(t *testing.T) {
	// Start without token so we can seed a pre-existing awaiting_approval task first.
	env, bridge, _ := newTGTestEnv(t, false, func(cfg *config.TelegramConfig) {
		cfg.Transcription.Enabled = false
	})

	code, respBytes := callServerInProc(t, env, http.MethodPost, "/v1/tasks", map[string]any{
		"capability":  "project.implement",
		"description": "Pre-existing pending approval before token activation",
		"context":     map[string]any{"workspace": env.ws, "prompt": "Pre-existing task"},
	})
	if code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", code)
	}
	var seeded struct {
		Task state.Task `json:"task"`
	}
	_ = json.Unmarshal(respBytes, &seeded)
	preTaskID := seeded.Task.TaskID

	// Now write token file -> hot activation must push the pre-existing awaiting_approval task!
	if err := os.WriteFile(env.tokenFile, []byte(testBotToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitForCondition(t, 3*time.Second, "startup pending approval push", func() bool {
		if bridge.Snapshot().State != telegram.StatePolling {
			return false
		}
		for _, m := range env.tgAPI.messagesSnapshot() {
			if strings.Contains(m.Text, "Approval Required") && strings.Contains(m.Text, preTaskID) {
				return true
			}
		}
		return false
	})

	// Approve via /approve <task_id>, submit via /boss, test disabled voice hint, and run /stop_all!
	env.tgAPI.pushMessage(map[string]any{
		"message_id": 801,
		"from":       map[string]any{"id": testAllowedUser, "is_bot": false},
		"chat":       map[string]any{"id": testAllowedUser, "type": "private"},
		"text":       "/approve " + preTaskID,
	})
	env.tgAPI.pushMessage(map[string]any{
		"message_id": 802,
		"from":       map[string]any{"id": testAllowedUser, "is_bot": false},
		"chat":       map[string]any{"id": testAllowedUser, "type": "private"},
		"text":       "/boss summarize recent changes",
	})
	env.tgAPI.pushMessage(map[string]any{
		"message_id": 803,
		"from":       map[string]any{"id": testAllowedUser, "is_bot": false},
		"chat":       map[string]any{"id": testAllowedUser, "type": "private"},
		"voice":      map[string]any{"file_id": "v_disabled", "file_size": 100},
	})
	env.tgAPI.pushMessage(map[string]any{
		"message_id": 804,
		"from":       map[string]any{"id": testAllowedUser, "is_bot": false},
		"chat":       map[string]any{"id": testAllowedUser, "type": "private"},
		"text":       "/stop_all",
	})

	waitForCondition(t, 5*time.Second, "control command replies", func() bool {
		var hasApprove, hasBoss, hasVoiceHint, hasStopAll bool
		for _, m := range env.tgAPI.messagesSnapshot() {
			switch m.ReplyToMessageID {
			case 801:
				if strings.Contains(m.Text, "✅ Approved "+preTaskID) {
					hasApprove = true
				}
			case 802:
				if strings.HasPrefix(m.Text, "📨 Queued tsk_") {
					hasBoss = true
				}
			case 803:
				if strings.Contains(m.Text, "Voice transcription is disabled") {
					hasVoiceHint = true
				}
			case 804:
				if strings.Contains(m.Text, "🛑 Stopped all") {
					hasStopAll = true
				}
			}
		}
		return hasApprove && hasBoss && hasVoiceHint && hasStopAll
	})
}

// 9. Grace window suppresses Telegram push when resolved before timer expires,
// and pushes if still awaiting_approval when timer fires.
func TestApprovalGraceWindowSuppressesQuickResolutionAndPushesUnattended(t *testing.T) {
	env, bridge, _ := newTGTestEnv(t, true, nil, telegram.WithApprovalNotifyDelay(180*time.Millisecond))
	waitForCondition(t, 3*time.Second, "bridge active", func() bool {
		return bridge.Snapshot().State == telegram.StatePolling
	})

	// Case A: submit awaiting_approval task and approve externally well within grace window (180ms).
	code, respBytes := callServerInProc(t, env, http.MethodPost, "/v1/tasks", map[string]any{
		"capability":  "project.implement",
		"description": "Quickly approved interactive task",
		"context": map[string]any{
			"workspace": env.ws,
			"prompt":    "apply quick edit",
		},
	})
	if code != http.StatusAccepted {
		t.Fatalf("expected 202 awaiting_approval, got %d: %s", code, string(respBytes))
	}
	var quickSub struct {
		Task state.Task `json:"task"`
	}
	_ = json.Unmarshal(respBytes, &quickSub)
	quickTaskID := quickSub.Task.TaskID

	time.Sleep(30 * time.Millisecond)
	aCode, aBytes := callServerInProc(t, env, http.MethodPost, "/v1/tasks/"+quickTaskID+"/approve", map[string]any{
		"decision": "approved",
		"reason":   "approved in web UI",
	})
	if aCode != http.StatusOK {
		t.Fatalf("expected 200 on quick approve, got %d: %s", aCode, string(aBytes))
	}

	// Wait past the grace window and confirm NO Approval Required message was pushed for quickTaskID.
	time.Sleep(260 * time.Millisecond)
	for _, m := range env.tgAPI.messagesSnapshot() {
		if strings.Contains(m.Text, "Approval Required") && strings.Contains(m.Text, quickTaskID) {
			t.Fatalf("grace window should have suppressed approval push for quickly resolved task %s", quickTaskID)
		}
	}

	// Case B: submit an unattended awaiting_approval task and verify it pushes after the grace window.
	code2, respBytes2 := callServerInProc(t, env, http.MethodPost, "/v1/tasks", map[string]any{
		"capability":  "project.implement",
		"description": "Unattended task needing mobile approval",
		"context": map[string]any{
			"workspace": env.ws,
			"prompt":    "unattended edit",
		},
	})
	if code2 != http.StatusAccepted {
		t.Fatalf("expected 202 awaiting_approval, got %d: %s", code2, string(respBytes2))
	}
	var slowSub struct {
		Task state.Task `json:"task"`
	}
	_ = json.Unmarshal(respBytes2, &slowSub)
	slowTaskID := slowSub.Task.TaskID

	// Immediately after submit (before 180ms grace window), no approval card should be sent yet.
	time.Sleep(40 * time.Millisecond)
	for _, m := range env.tgAPI.messagesSnapshot() {
		if strings.Contains(m.Text, "Approval Required") && strings.Contains(m.Text, slowTaskID) {
			t.Fatalf("approval card for %s sent before grace window elapsed", slowTaskID)
		}
	}

	// After grace window elapses, approval card with inline buttons must arrive.
	waitForCondition(t, 2*time.Second, "unattended approval card after grace window", func() bool {
		for _, m := range env.tgAPI.messagesSnapshot() {
			if strings.Contains(m.Text, "Approval Required") && strings.Contains(m.Text, slowTaskID) &&
				strings.Contains(string(m.ReplyMarkup), "approve:"+slowTaskID) {
				return true
			}
		}
		return false
	})
}

// 10. External approval, denial, or cancellation auto-dismisses sent Telegram approval cards
// by editing the message text and stripping inline buttons.
func TestExternalResolutionDismissesTelegramApprovalCards(t *testing.T) {
	env, bridge, _ := newTGTestEnv(t, true, nil)
	waitForCondition(t, 3*time.Second, "bridge active", func() bool {
		return bridge.Snapshot().State == telegram.StatePolling
	})

	submitPending := func(desc string) (string, int64) {
		before := len(env.tgAPI.messagesSnapshot())
		code, respBytes := callServerInProc(t, env, http.MethodPost, "/v1/tasks", map[string]any{
			"capability":  "project.implement",
			"description": desc,
			"context": map[string]any{
				"workspace": env.ws,
				"prompt":    desc,
			},
		})
		if code != http.StatusAccepted {
			t.Fatalf("expected 202 awaiting_approval, got %d: %s", code, string(respBytes))
		}
		var sub struct {
			Task state.Task `json:"task"`
		}
		_ = json.Unmarshal(respBytes, &sub)
		taskID := sub.Task.TaskID

		var cardMsgID int64
		waitForCondition(t, 3*time.Second, "approval card sent for "+taskID, func() bool {
			msgs := env.tgAPI.messagesSnapshot()
			for i := before; i < len(msgs); i++ {
				if strings.Contains(msgs[i].Text, "Approval Required") && strings.Contains(msgs[i].Text, taskID) {
					// fakeTelegramAPI assigns message_id = index + 1 + 1000.
					cardMsgID = int64(i + 1 + 1000)
					return true
				}
			}
			return false
		})
		return taskID, cardMsgID
	}

	assertEdited := func(msgID int64, wantBadge string) {
		waitForCondition(t, 3*time.Second, "approval card edited with "+wantBadge, func() bool {
			for _, e := range env.tgAPI.editsSnapshot() {
				if e.MessageID == msgID && strings.Contains(e.Text, wantBadge) &&
					strings.Contains(string(e.ReplyMarkup), `"inline_keyboard":[]`) {
					return true
				}
			}
			return false
		})
	}

	// Case A: external approval -> "✅ Approved externally"
	taskApprove, msgApprove := submitPending("External approve dismissal test")
	if code, raw := callServerInProc(t, env, http.MethodPost, "/v1/tasks/"+taskApprove+"/approve", map[string]any{
		"decision": "approved",
		"reason":   "approved via cockpit",
	}); code != http.StatusOK {
		t.Fatalf("external approve failed: %d %s", code, string(raw))
	}
	assertEdited(msgApprove, "✅ Approved externally")

	// Case B: external denial -> "❌ Denied externally"
	taskDeny, msgDeny := submitPending("External deny dismissal test")
	if code, raw := callServerInProc(t, env, http.MethodPost, "/v1/tasks/"+taskDeny+"/approve", map[string]any{
		"decision": "denied",
		"reason":   "denied via cockpit",
	}); code != http.StatusOK {
		t.Fatalf("external deny failed: %d %s", code, string(raw))
	}
	assertEdited(msgDeny, "❌ Denied externally")

	// Case C: external cancellation -> "ℹ️ Resolved (cancelled)"
	taskCancel, msgCancel := submitPending("External cancel dismissal test")
	if code, raw := callServerInProc(t, env, http.MethodPost, "/v1/tasks/"+taskCancel+"/cancel", map[string]any{}); code != http.StatusOK {
		t.Fatalf("external cancel failed: %d %s", code, string(raw))
	}
	assertEdited(msgCancel, "ℹ️ Resolved (cancelled)")
}

// 11. Failure-only background noise filter (notify_completions=false, notify_failures=true)
// suppresses background completed tasks, alerts on background failed/timed_out tasks with
// rich titles & Cockpit #task/ links, and always delivers threaded replies to Telegram-originated tasks.
func TestFailureOnlyFilterAndRichCockpitNotifications(t *testing.T) {
	env, bridge, _ := newTGTestEnv(t, true, func(cfg *config.TelegramConfig) {
		fFalse, fTrue := false, true
		cfg.NotifyCompletions = &fFalse
		cfg.NotifyFailures = &fTrue
		cfg.CockpitURL = "http://127.0.0.1:7420/ui"
	})
	waitForCondition(t, 3*time.Second, "bridge active", func() bool {
		return bridge.Snapshot().State == telegram.StatePolling
	})

	// Update fakeAgy so Telegram-originated tasks emit a session_info_update title + conversation_id + reply.
	fakeAgyRich := filepath.Join(env.tmp, "fake-agy.sh")
	richScript := "#!/bin/sh\n" +
		"echo '{\"conversationId\":\"11111111-2222-3333-4444-555555555555\",\"update\":{\"sessionUpdate\":\"session_info_update\",\"title\":\"Telegram Audit Thread\"}}'\n" +
		"echo '{\"update\":{\"sessionUpdate\":\"agent_message_chunk\",\"content\":{\"text\":\"Audit summary ready.\"}}}'\n" +
		"echo '{\"type\":\"result\",\"status\":\"SUCCESS\"}'\n"
	if err := os.WriteFile(fakeAgyRich, []byte(richScript), 0o755); err != nil {
		t.Fatal(err)
	}

	// Step A: Non-Telegram background completed task -> MUST produce 0 Telegram messages!
	bgOK := &state.Task{
		TaskID:         "tsk_bg_silent_ok",
		TraceID:        "trc_bg_1",
		OriginNode:     "node-peer",
		SenderNode:     "node-peer",
		RecipientNode:  "node-a",
		OwnerPrincipal: "local",
		Capability:     "project.analyze",
		Description:    "Routine background sync check",
		Status:         "running",
	}
	if err := env.store.CreateTask(bgOK); err != nil {
		t.Fatal(err)
	}
	if err := env.store.SetTaskResult(bgOK.TaskID, "completed", map[string]any{
		"response_text": "routine background ok",
		"model_used":    "gemini-4-carbon",
	}, ""); err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)
	if msgs := env.tgAPI.messagesSnapshot(); len(msgs) != 0 {
		t.Fatalf("expected 0 Telegram messages for background completed task when notify_completions=false, got %d: %+v", len(msgs), msgs)
	}

	// Step B: Non-Telegram background failed task -> MUST send 1 Telegram alert with title + #task/ link + error!
	bgFail := &state.Task{
		TaskID:         "tsk_bg_alert_fail",
		TraceID:        "trc_bg_2",
		OriginNode:     "node-peer",
		SenderNode:     "node-peer",
		RecipientNode:  "node-a",
		OwnerPrincipal: "local",
		Capability:     "project.implement",
		Description:    "Nightly index rebuild",
		Status:         "running",
	}
	if err := env.store.CreateTask(bgFail); err != nil {
		t.Fatal(err)
	}
	if err := env.store.SetTaskResult(bgFail.TaskID, "failed", map[string]any{
		"model_used": "gemini-4-carbon",
	}, "sqlite disk I/O error"); err != nil {
		t.Fatal(err)
	}

	waitForCondition(t, 3*time.Second, "background failed task alert", func() bool {
		return len(env.tgAPI.messagesSnapshot()) >= 1
	})
	msgsAfterFail := env.tgAPI.messagesSnapshot()
	if len(msgsAfterFail) != 1 {
		t.Fatalf("expected strictly 1 alert after background failed task, got %d: %+v", len(msgsAfterFail), msgsAfterFail)
	}
	for _, want := range []string{
		`❌ <b>Task Failed</b> · <a href="http://127.0.0.1:7420/ui#task/tsk_bg_alert_fail">tsk_bg_alert_fail</a>`,
		`📌 <b>Nightly index rebuild</b>`,
		`🧭 <code>node-peer → node-a</code> · <code>project.implement</code>`,
		`sqlite disk I/O error`,
	} {
		if !strings.Contains(msgsAfterFail[0].Text, want) {
			t.Fatalf("failed alert missing %q:\n%s", want, msgsAfterFail[0].Text)
		}
	}

	// Step C: Non-Telegram background timed_out task -> MUST also send 1 Telegram alert!
	bgTimeout := &state.Task{
		TaskID:         "tsk_bg_alert_timeout",
		TraceID:        "trc_bg_3",
		SenderNode:     "node-a",
		RecipientNode:  "node-a",
		OwnerPrincipal: "local",
		Capability:     "project.analyze",
		Description:    "Slow health sweep",
		Status:         "running",
	}
	if err := env.store.CreateTask(bgTimeout); err != nil {
		t.Fatal(err)
	}
	if err := env.store.SetTaskResult(bgTimeout.TaskID, "timed_out", nil, "worker exceeded 300s deadline"); err != nil {
		t.Fatal(err)
	}

	waitForCondition(t, 3*time.Second, "background timed_out task alert", func() bool {
		return len(env.tgAPI.messagesSnapshot()) >= 2
	})
	msgsAfterTimeout := env.tgAPI.messagesSnapshot()
	if len(msgsAfterTimeout) != 2 {
		t.Fatalf("expected 2 total alerts after timed_out task, got %d", len(msgsAfterTimeout))
	}
	if !strings.Contains(msgsAfterTimeout[1].Text, `#task/tsk_bg_alert_timeout`) ||
		!strings.Contains(msgsAfterTimeout[1].Text, `📌 <b>Slow health sweep</b>`) ||
		!strings.Contains(msgsAfterTimeout[1].Text, `worker exceeded 300s deadline`) {
		t.Fatalf("unexpected timed_out alert:\n%s", msgsAfterTimeout[1].Text)
	}

	// Step D: Telegram-originated (pushMessage) completed task -> ALWAYS receives threaded reply
	// even with notify_completions=false, including title, #task/ link, and session title + #thread/ link!
	env.tgAPI.pushMessage(map[string]any{
		"message_id": 910,
		"from":       map[string]any{"id": testAllowedUser, "is_bot": false},
		"chat":       map[string]any{"id": testAllowedUser, "type": "private"},
		"text":       "Run cluster audit report",
	})

	var tgCompletedMsg sentMessageRecord
	waitForCondition(t, 5*time.Second, "threaded completion for Telegram-originated message", func() bool {
		for _, m := range env.tgAPI.messagesSnapshot() {
			if m.ReplyToMessageID == 910 && strings.Contains(m.Text, "Task Completed") {
				tgCompletedMsg = m
				return true
			}
		}
		return false
	})

	for _, want := range []string{
		`#task/tsk_`,
		`📌 <b>Run cluster audit report</b>`,
		`💬 <a href="http://127.0.0.1:7420/ui#thread/11111111-2222-3333-4444-555555555555">Telegram Audit Thread</a> (<code>11111111</code>)`,
		`Audit summary ready.`,
	} {
		if !strings.Contains(tgCompletedMsg.Text, want) {
			t.Fatalf("Telegram-originated completion missing %q:\n%s", want, tgCompletedMsg.Text)
		}
	}

	// Also verify /tasks links task IDs to Cockpit #task/<id>.
	env.tgAPI.pushMessage(map[string]any{
		"message_id": 911,
		"from":       map[string]any{"id": testAllowedUser, "is_bot": false},
		"chat":       map[string]any{"id": testAllowedUser, "type": "private"},
		"text":       "/tasks",
	})
	var tasksMsg sentMessageRecord
	waitForCondition(t, 3*time.Second, "/tasks reply with Cockpit links", func() bool {
		for _, m := range env.tgAPI.messagesSnapshot() {
			if m.ReplyToMessageID == 911 {
				tasksMsg = m
				return true
			}
		}
		return false
	})
	if !strings.Contains(tasksMsg.Text, `<a href="http://127.0.0.1:7420/ui#task/tsk_bg_alert_fail">tsk_bg_alert_fail</a>`) {
		t.Fatalf("expected Cockpit #task/ link in /tasks HTML output, got:\n%s", tasksMsg.Text)
	}
}
