package telegram_test

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/duzun/agy-orch/internal/state"
	"github.com/duzun/agy-orch/internal/telegram"
)

func TestExtractSessionTitle(t *testing.T) {
	events := []state.TaskEvent{
		{
			ID:        5,
			EventType: "agy_event",
			Payload:   json.RawMessage(`{"update":{"sessionUpdate":"session_info_update","title":"  Final\nSession   Title  "}}`),
		},
		{
			ID:        2,
			EventType: "agy_event",
			Payload:   json.RawMessage(`{"update":{"sessionUpdate":"session_info_update","title":"Initial Draft Title"}}`),
		},
		{
			ID:        7,
			EventType: "agy_event",
			Payload:   json.RawMessage(`{"update":{"sessionUpdate":"session_info_update","title":"   "}}`),
		},
		{
			ID:        8,
			EventType: "agy_event",
			Payload:   json.RawMessage(`{"update":{"sessionUpdate":"agent_message_chunk","content":{"text":"hello"}}}`),
		},
	}

	got := telegram.ExtractSessionTitle(events)
	if got != "Final Session Title" {
		t.Fatalf("expected latest non-empty title %q, got %q", "Final Session Title", got)
	}
	if empty := telegram.ExtractSessionTitle(nil); empty != "" {
		t.Fatalf("expected empty title for nil events, got %q", empty)
	}
}

func TestFormatTerminalChunksWithMetaRichHeaderAndLinks(t *testing.T) {
	task := state.Task{
		TaskID:         "tsk_00c98e9d91e2f299",
		OriginNode:     "node-alpha",
		SenderNode:     "node-alpha",
		RecipientNode:  "node-beta",
		Capability:     "project.implement",
		Description:    "Audit   storage <pool> & verify\nreplication",
		ConversationID: "11111111-2222-3333-4444-555555555555",
		Status:         "completed",
		CreatedAt:      "2026-05-01T10:00:00Z",
		UpdatedAt:      "2026-05-01T10:02:15Z",
		Result:         json.RawMessage(`{"model_used":"gemini-4-carbon-medium"}`),
	}

	htmlChunks, plainChunks := telegram.FormatTerminalChunksWithMeta(task, "All checks green.", telegram.TerminalFormatMeta{
		NodeID:       "node-beta",
		CockpitURL:   "http://127.0.0.1:7420/ui/",
		SessionTitle: "Storage & Backup <Ops>",
	})
	if len(htmlChunks) != 1 || len(plainChunks) != 1 {
		t.Fatalf("expected 1 chunk, got html=%d plain=%d", len(htmlChunks), len(plainChunks))
	}

	h := htmlChunks[0]
	p := plainChunks[0]

	for _, wantHTML := range []string{
		`✅ <b>Task Completed</b> · <a href="http://127.0.0.1:7420/ui#task/tsk_00c98e9d91e2f299">tsk_00c98e9d91e2f299</a>`,
		`📌 <b>Audit storage &lt;pool&gt; &amp; verify replication</b>`,
		`💬 <a href="http://127.0.0.1:7420/ui#thread/11111111-2222-3333-4444-555555555555">Storage &amp; Backup &lt;Ops&gt;</a> (<code>11111111</code>)`,
		`🧭 <code>node-alpha → node-beta</code> · <code>project.implement</code> · <code>2m15s</code> · <code>gemini-4-carbon-medium</code>`,
		"\n\nAll checks green.",
	} {
		if !strings.Contains(h, wantHTML) {
			t.Fatalf("HTML chunk missing %q:\n%s", wantHTML, h)
		}
	}

	for _, wantPlain := range []string{
		`✅ Task Completed (tsk_00c98e9d91e2f299) · http://127.0.0.1:7420/ui#task/tsk_00c98e9d91e2f299`,
		`📌 Audit storage <pool> & verify replication`,
		`💬 Storage & Backup <Ops> (11111111)`,
		`🧭 node-alpha → node-beta · project.implement · 2m15s · gemini-4-carbon-medium`,
		"\n\nAll checks green.",
	} {
		if !strings.Contains(p, wantPlain) {
			t.Fatalf("Plain chunk missing %q:\n%s", wantPlain, p)
		}
	}

	// Prompt fallback title (stripping leading /plan), sub-second duration (<1s), context.model fallback,
	// no session title, and links disabled (CockpitURL == "").
	longPromptLine := "/plan   " + strings.Repeat("CheckSubsystem ", 15) + "\nSecond line ignored"
	taskFallback := state.Task{
		TaskID:        "tsk_subsec_1",
		OriginNode:    "node-a",
		RecipientNode: "node-a",
		Capability:    "project.analyze",
		Status:        "failed",
		CreatedAt:     "2026-05-01T10:00:00.000Z",
		UpdatedAt:     "2026-05-01T10:00:00.420Z",
		Context: json.RawMessage(`{
			"prompt": ` + mustJSONString(longPromptLine) + `,
			"conversation_id": "22222222-3333-4444-5555-666666666666",
			"model": "gemini-3.8-flash-medium"
		}`),
	}
	hNoLink, pNoLink := telegram.FormatTerminalChunksWithMeta(taskFallback, "boom", telegram.TerminalFormatMeta{
		NodeID:     "node-a",
		CockpitURL: "",
	})
	if strings.Contains(hNoLink[0], "<a href=") {
		t.Fatalf("expected zero anchor links when CockpitURL is empty:\n%s", hNoLink[0])
	}
	for _, want := range []string{
		`❌ <b>Task Failed</b> (<code>tsk_subsec_1</code>)`,
		`📌 <b>CheckSubsystem `,
		`…</b>`,
		`💬 Thread: <code>22222222-3333-4444-5555-666666666666</code>`,
		`🧭 <code>node-a</code> · <code>project.analyze</code> · <code>&lt;1s</code> · <code>gemini-3.8-flash-medium</code>`,
	} {
		if !strings.Contains(hNoLink[0], want) {
			t.Fatalf("disabled-link HTML chunk missing %q:\n%s", want, hNoLink[0])
		}
	}
	if strings.Contains(hNoLink[0], "/plan") || strings.Contains(hNoLink[0], "Second line ignored") {
		t.Fatalf("expected leading /plan stripped and second line ignored:\n%s", hNoLink[0])
	}
	if !strings.Contains(pNoLink[0], "💬 Thread: 22222222-3333-4444-5555-666666666666") {
		t.Fatalf("unexpected plain thread fallback:\n%s", pNoLink[0])
	}
}

func TestFormatTerminalChunksMultiChunkContinuationAndRuneBudget(t *testing.T) {
	task := state.Task{
		TaskID:         "tsk_multichunk_budget",
		OriginNode:     "node-alpha",
		RecipientNode:  "node-beta",
		Capability:     "antigravity.delegate",
		Description:    strings.Repeat("HeaderTitle ", 20),
		ConversationID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		Status:         "completed",
		CreatedAt:      "2026-05-01T10:00:00Z",
		UpdatedAt:      "2026-05-01T10:00:14Z",
		Result:         json.RawMessage(`{"model_used":"gemini-4-carbon"}`),
	}
	// Heavy HTML entity payload so escaped cost (4-5x per special char) exercises budget limits strictly.
	heavyBody := strings.Repeat("Line <tag attr=\"v\"> & 'quote' check 0123456789\n", 180)

	htmlChunks, plainChunks := telegram.FormatTerminalChunksWithMeta(task, heavyBody, telegram.TerminalFormatMeta{
		NodeID:       "node-beta",
		CockpitURL:   "http://127.0.0.1:7420/ui",
		SessionTitle: "Long Multi-Chunk Investigation Session",
	})
	if len(htmlChunks) < 3 || len(htmlChunks) != len(plainChunks) {
		t.Fatalf("expected >= 3 parallel chunks, got html=%d plain=%d", len(htmlChunks), len(plainChunks))
	}

	if !strings.Contains(htmlChunks[0], "📌 <b>") || !strings.Contains(htmlChunks[0], "💬 ") || !strings.Contains(htmlChunks[0], "🧭 <code>node-alpha → node-beta</code> · <code>antigravity.delegate</code> · <code>14s</code>") {
		t.Fatalf("chunk 0 missing rich metadata lines:\n%s", htmlChunks[0])
	}
	for i := range htmlChunks {
		if n := utf8.RuneCountInString(htmlChunks[i]); n > telegram.MaxTelegramMessageRunes {
			t.Fatalf("htmlChunks[%d] exceeded %d runes: got %d", i, telegram.MaxTelegramMessageRunes, n)
		}
		if n := utf8.RuneCountInString(plainChunks[i]); n > telegram.MaxTelegramMessageRunes {
			t.Fatalf("plainChunks[%d] exceeded %d runes: got %d", i, telegram.MaxTelegramMessageRunes, n)
		}
		if i > 0 {
			if !strings.Contains(htmlChunks[i], `(cont.)`) || !strings.Contains(plainChunks[i], `cont.)`) {
				t.Fatalf("chunk %d missing continuation marker", i)
			}
			if strings.Contains(htmlChunks[i], "📌 ") || strings.Contains(htmlChunks[i], "💬 ") || strings.Contains(htmlChunks[i], "🧭 ") {
				t.Fatalf("continuation chunk %d should use slim header without repeating metadata:\n%s", i, htmlChunks[i])
			}
		}
	}
}

func TestFormatApprovalHTMLWithMeta(t *testing.T) {
	task := state.Task{
		TaskID:         "tsk_app_42",
		RecipientNode:  "node-a",
		Capability:     "project.implement",
		Description:    "Apply schema migration",
		ConversationID: "99999999-aaaa-bbbb-cccc-dddddddddddd",
		Context:        json.RawMessage(`{"workspace":"/srv/demo"}`),
	}

	got := telegram.FormatApprovalHTMLWithMeta(task, telegram.TerminalFormatMeta{
		NodeID:       "node-a",
		CockpitURL:   "http://127.0.0.1:7420/ui",
		SessionTitle: "Schema Migration Worker",
	})
	for _, want := range []string{
		`Task: <a href="http://127.0.0.1:7420/ui#task/tsk_app_42">tsk_app_42</a>`,
		`Conversation: <a href="http://127.0.0.1:7420/ui#thread/99999999-aaaa-bbbb-cccc-dddddddddddd">Schema Migration Worker</a> (<code>99999999</code>)`,
		`Workspace: <code>/srv/demo</code>`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("FormatApprovalHTMLWithMeta missing %q:\n%s", want, got)
		}
	}

	gotNoLink := telegram.FormatApprovalHTMLWithMeta(task, telegram.TerminalFormatMeta{
		NodeID:       "node-a",
		CockpitURL:   "none",
		SessionTitle: "Schema Migration Worker",
	})
	if strings.Contains(gotNoLink, "<a href=") {
		t.Fatalf("expected no links when CockpitURL=none:\n%s", gotNoLink)
	}
	if !strings.Contains(gotNoLink, "Conversation: Schema Migration Worker (<code>99999999</code>)") {
		t.Fatalf("unexpected disabled-link approval conversation line:\n%s", gotNoLink)
	}
}

func TestExtractTaskReplyFallbacks(t *testing.T) {
	// 1. print-backend text chunks (step_update.text_delta + top-level delta + type:text), resetting on model_fallback.
	printTask := state.Task{TaskID: "tsk_print_1", Status: "completed"}
	printEvents := []state.TaskEvent{
		{ID: 1, EventType: "agy_event", Payload: json.RawMessage(`{"step_update":{"text_delta":"discarded before fallback"}}`)},
		{ID: 2, EventType: "model_fallback", Payload: json.RawMessage(`{"from_model":"m1","to_model":"m2"}`)},
		{ID: 3, EventType: "agy_event", Payload: json.RawMessage(`{"step_update":{"text_delta":"Hello from "}}`)},
		{ID: 4, EventType: "agy_event", Payload: json.RawMessage(`{"delta":"print "}`)},
		{ID: 5, EventType: "agy_event", Payload: json.RawMessage(`{"type":"text","text":"backend!"}`)},
	}
	if got := telegram.ExtractTaskReply(printTask, printEvents); got != "Hello from print backend!" {
		t.Fatalf("unexpected print-backend reply: %q", got)
	}

	// 2. Denied acp_permission with zero text reply and zero ErrorText.
	deniedTask := state.Task{
		TaskID: "tsk_denied_perm",
		Status: "completed",
		Result: json.RawMessage(`{"model_used":"gemini-4-carbon","event_count":3}`),
	}
	deniedEvents := []state.TaskEvent{
		{
			ID:        1,
			EventType: "acp_permission",
			Payload:   json.RawMessage(`{"allowed":false,"reason":"tool kind \"execute\" rejected in read-only/plan mode","title":"run_command"}`),
		},
	}
	wantDenied := `(no text reply — turn ended after denied tool permission: tool kind "execute" rejected in read-only/plan mode)`
	if got := telegram.ExtractTaskReply(deniedTask, deniedEvents); got != wantDenied {
		t.Fatalf("expected %q, got %q", wantDenied, got)
	}

	// 3. Generic completed no-text fallback (instead of bare "(completed)").
	silentCompleted := state.Task{
		TaskID: "tsk_silent_ok",
		Status: "completed",
		Result: json.RawMessage(`{"model_used":"gemini-4-carbon","backend":"acp"}`),
	}
	wantSilent := "(no text reply emitted — open task/thread for tool activity)"
	if got := telegram.ExtractTaskReply(silentCompleted, nil); got != wantSilent {
		t.Fatalf("expected %q, got %q", wantSilent, got)
	}

	// 4. Non-completed status without error text keeps "(<status>)".
	cancelledTask := state.Task{
		TaskID: "tsk_cancelled_1",
		Status: "cancelled",
	}
	if got := telegram.ExtractTaskReply(cancelledTask, nil); got != "(cancelled)" {
		t.Fatalf("expected (cancelled), got %q", got)
	}
}

func mustJSONString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
