// Package telegram implements an opt-in, fail-closed Telegram human-in-the-loop
// approval, command control, receipt/photo staging, and voice-note routing
// bridge for orchd using only the Go standard library.
package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/duzun/agy-orch/internal/state"
)

const (
	// MaxTelegramMessageRunes keeps every outbound Telegram message safely under
	// Telegram's 4096-character limit even with multi-byte Unicode and HTML entities.
	MaxTelegramMessageRunes = 3900

	defaultCockpitURL = "http://127.0.0.1:7420/ui"
)

// TerminalFormatMeta carries optional node, Cockpit UI base URL, and session
// metadata used to enrich Telegram task notifications and approval cards.
type TerminalFormatMeta struct {
	NodeID       string
	CockpitURL   string
	SessionTitle string
}

var (
	botTokenPattern = regexp.MustCompile(`(?i)bot[0-9]+(?::|%3a)[A-Za-z0-9_%-]+`)
	bearerPattern   = regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._-]+`)
)

type redactedError struct {
	msg   string
	cause error
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.cause }

// RedactSecrets scrubs Telegram bot tokens (bot<id>:<secret>), Bearer tokens,
// and any caller-supplied secret values (raw and URL-encoded) from s.
func RedactSecrets(s string, secrets ...string) string {
	if s == "" {
		return ""
	}
	out := s
	for _, raw := range secrets {
		sec := strings.TrimSpace(raw)
		if sec == "" {
			continue
		}
		for _, candidate := range []string{
			sec,
			url.PathEscape(sec),
			url.QueryEscape(sec),
		} {
			if candidate == "" {
				continue
			}
			out = strings.ReplaceAll(out, "bot"+candidate, "bot[REDACTED]")
			out = strings.ReplaceAll(out, candidate, "[REDACTED]")
		}
	}
	out = botTokenPattern.ReplaceAllString(out, "bot[REDACTED]")
	out = bearerPattern.ReplaceAllString(out, "Bearer [REDACTED]")
	return out
}

func redactError(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	var cause error
	switch {
	case errors.Is(err, context.Canceled):
		cause = context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		cause = context.DeadlineExceeded
	}
	return &redactedError{
		msg:   RedactSecrets(err.Error(), secrets...),
		cause: cause,
	}
}

// TruncateRunes truncates s to at most maxRunes runes, appending "…" when truncated.
func TruncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	if maxRunes <= 1 {
		return string(runes[:maxRunes])
	}
	return strings.TrimRightFunc(string(runes[:maxRunes-1]), unicode.IsSpace) + "…"
}

// RenderPhotoPrompt renders the task prompt for a staged photo/receipt upload.
func RenderPhotoPrompt(tmpl, filePath, caption string) string {
	tmpl = strings.TrimSpace(tmpl)
	caption = strings.TrimSpace(caption)
	if tmpl == "" {
		out := "Process uploaded receipt/image at " + filePath
		if caption != "" {
			out += "\nCaption: " + caption
		}
		return out
	}
	hasCaption := strings.Contains(tmpl, "{{caption}}")
	r := strings.NewReplacer(
		"{{file_path}}", filePath,
		"{{caption}}", caption,
		"{{transcript}}", "",
	)
	out := strings.TrimSpace(r.Replace(tmpl))
	if !hasCaption && caption != "" {
		out += "\nCaption: " + caption
	}
	return out
}

// RenderTextPrompt renders the task prompt for a plain-text or voice-transcribed message.
func RenderTextPrompt(tmpl, text, caption, transcript string) string {
	tmpl = strings.TrimSpace(tmpl)
	text = strings.TrimSpace(text)
	caption = strings.TrimSpace(caption)
	transcript = strings.TrimSpace(transcript)

	if tmpl == "" {
		if transcript != "" && caption != "" {
			return transcript + "\nCaption: " + caption
		}
		if transcript != "" {
			return transcript
		}
		return text
	}

	hasTranscript := strings.Contains(tmpl, "{{transcript}}")
	hasCaption := strings.Contains(tmpl, "{{caption}}")
	hasFile := strings.Contains(tmpl, "{{file_path}}")
	if hasTranscript || hasCaption || hasFile {
		trVal := transcript
		if trVal == "" {
			trVal = text
		}
		capVal := caption
		if capVal == "" && !hasTranscript {
			capVal = text
		}
		r := strings.NewReplacer(
			"{{file_path}}", "",
			"{{caption}}", capVal,
			"{{transcript}}", trVal,
		)
		out := strings.TrimSpace(r.Replace(tmpl))
		if !hasCaption && caption != "" && transcript != "" {
			out += "\nCaption: " + caption
		}
		return out
	}
	if text == "" {
		return tmpl
	}
	return tmpl + "\n" + text
}

// ExtractSessionTitle scans events in ascending ID order for agy_event
// session_info_update notifications and returns the latest non-empty title.
func ExtractSessionTitle(events []state.TaskEvent) string {
	if len(events) == 0 {
		return ""
	}
	sorted := sortTaskEvents(events)
	var latest string
	for _, ev := range sorted {
		if ev.EventType != "agy_event" || len(bytes.TrimSpace(ev.Payload)) == 0 {
			continue
		}
		var env struct {
			Update struct {
				SessionUpdate string `json:"sessionUpdate"`
				Type          string `json:"type"`
				Title         string `json:"title"`
			} `json:"update"`
		}
		if err := json.Unmarshal(ev.Payload, &env); err != nil {
			continue
		}
		uType := strings.TrimSpace(env.Update.SessionUpdate)
		if uType == "" {
			uType = strings.TrimSpace(env.Update.Type)
		}
		if !strings.EqualFold(uType, "session_info_update") {
			continue
		}
		if t := collapseWhitespace(env.Update.Title); t != "" {
			latest = t
		}
	}
	return latest
}

func sortTaskEvents(events []state.TaskEvent) []state.TaskEvent {
	sorted := make([]state.TaskEvent, len(events))
	copy(sorted, events)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].ID < sorted[j].ID
	})
	return sorted
}

// ExtractTaskReply reconstructs the assistant's reply from task events (sorted
// by ascending event ID, concatenating agy_event agent_message_chunk updates or
// print-backend text chunks), falling back to task.Result, task.ErrorText, or
// informative no-text summaries.
func ExtractTaskReply(task state.Task, events []state.TaskEvent) string {
	var deniedPermReason string
	if len(events) > 0 {
		sorted := sortTaskEvents(events)

		var buf strings.Builder
		var printBuf strings.Builder
		for _, ev := range sorted {
			switch ev.EventType {
			case "model_fallback":
				buf.Reset()
				printBuf.Reset()
				deniedPermReason = ""
			case "agy_event":
				if chunk := extractAgentMessageChunk(ev.Payload); chunk != "" {
					buf.WriteString(chunk)
				} else if pChunk := extractPrintMessageChunk(ev.Payload); pChunk != "" {
					printBuf.WriteString(pChunk)
				}
			case "acp_permission":
				if reason, denied := extractDeniedPermissionReason(ev.Payload); denied && reason != "" {
					deniedPermReason = reason
				}
			}
		}
		text := strings.TrimSpace(buf.String())
		if text == "" {
			text = strings.TrimSpace(printBuf.String())
		}
		if text != "" {
			if !strings.EqualFold(task.Status, "completed") && strings.TrimSpace(task.ErrorText) != "" {
				errTxt := strings.TrimSpace(task.ErrorText)
				if !strings.Contains(text, errTxt) {
					return text + "\n\nError: " + errTxt
				}
			}
			return text
		}
	}

	resText := extractResultText(task.Result)
	errTxt := strings.TrimSpace(task.ErrorText)
	if resText != "" {
		if !strings.EqualFold(task.Status, "completed") && errTxt != "" && !strings.Contains(resText, errTxt) {
			return resText + "\n\nError: " + errTxt
		}
		return resText
	}
	if errTxt != "" {
		return errTxt
	}
	if deniedPermReason != "" {
		return fmt.Sprintf("(no text reply — turn ended after denied tool permission: %s)", deniedPermReason)
	}
	st := strings.TrimSpace(task.Status)
	if strings.EqualFold(st, "completed") {
		return "(no text reply emitted — open task/thread for tool activity)"
	}
	if st == "" {
		st = "done"
	}
	return "(" + st + ")"
}

func extractPrintMessageChunk(raw json.RawMessage) string {
	if len(bytes.TrimSpace(raw)) == 0 {
		return ""
	}
	var env struct {
		Type       string `json:"type"`
		Delta      string `json:"delta"`
		Text       string `json:"text"`
		StepUpdate *struct {
			TextDelta string `json:"text_delta"`
		} `json:"step_update"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return ""
	}
	if env.StepUpdate != nil && env.StepUpdate.TextDelta != "" {
		return env.StepUpdate.TextDelta
	}
	if env.Delta != "" {
		return env.Delta
	}
	if strings.EqualFold(strings.TrimSpace(env.Type), "text") && env.Text != "" {
		return env.Text
	}
	return ""
}

func extractDeniedPermissionReason(raw json.RawMessage) (string, bool) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return "", false
	}
	type permDecision struct {
		Allowed *bool  `json:"allowed"`
		Reason  string `json:"reason"`
		Title   string `json:"title"`
	}
	var env struct {
		permDecision
		Decision *permDecision `json:"decision"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return "", false
	}
	dec := env.permDecision
	if dec.Allowed == nil && env.Decision != nil {
		dec = *env.Decision
	}
	if dec.Allowed == nil || *dec.Allowed {
		return "", false
	}
	reason := collapseWhitespace(dec.Reason)
	if reason == "" {
		reason = collapseWhitespace(dec.Title)
	}
	return reason, reason != ""
}

func extractAgentMessageChunk(raw json.RawMessage) string {
	if len(bytes.TrimSpace(raw)) == 0 {
		return ""
	}
	var env struct {
		Update struct {
			SessionUpdate string          `json:"sessionUpdate"`
			Type          string          `json:"type"`
			Content       json.RawMessage `json:"content"`
		} `json:"update"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return ""
	}
	uType := strings.TrimSpace(env.Update.SessionUpdate)
	if uType == "" {
		uType = strings.TrimSpace(env.Update.Type)
	}
	if !strings.EqualFold(uType, "agent_message_chunk") {
		return ""
	}
	if len(bytes.TrimSpace(env.Update.Content)) == 0 {
		return ""
	}
	var contentObj struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(env.Update.Content, &contentObj); err == nil {
		return contentObj.Text
	}
	var contentStr string
	if err := json.Unmarshal(env.Update.Content, &contentStr); err == nil {
		return contentStr
	}
	return ""
}

var internalRunnerMetaKeys = map[string]bool{
	"run_dir":         true,
	"event_count":     true,
	"conversation_id": true,
	"model_used":      true,
	"backend":         true,
	"attempts":        true,
	"stop_reason":     true,
	"last_event":      true,
	"response_text":   true,
}

func isOnlyRunnerMetadata(m map[string]any) bool {
	if len(m) == 0 {
		return true
	}
	for k := range m {
		if !internalRunnerMetaKeys[k] {
			return false
		}
	}
	return true
}

func extractResultText(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "{}" || string(trimmed) == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var m map[string]any
	if err := json.Unmarshal(trimmed, &m); err == nil && len(m) > 0 {
		for _, k := range []string{"response_text", "output", "stdout", "text", "message", "content"} {
			if v, ok := m[k]; ok {
				if str, ok := v.(string); ok && strings.TrimSpace(str) != "" {
					return strings.TrimSpace(str)
				}
			}
		}
		// Avoid dumping noisy internal runner metadata when no textual response exists.
		if _, hasRunDir := m["run_dir"]; hasRunDir {
			if resp, _ := m["response_text"].(string); strings.TrimSpace(resp) == "" {
				return ""
			}
		}
		if isOnlyRunnerMetadata(m) {
			return ""
		}
		pretty, err := json.MarshalIndent(m, "", "  ")
		if err == nil {
			return string(pretty)
		}
	}
	return string(trimmed)
}

func cleanCockpitURL(raw string) string {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if s == "" || strings.EqualFold(s, "none") || s == "-" {
		return ""
	}
	return s
}

func collapseWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func extractTaskConversationID(task state.Task) string {
	if conv := strings.TrimSpace(task.ConversationID); conv != "" {
		return conv
	}
	if len(bytes.TrimSpace(task.Context)) > 0 {
		var ctxMap map[string]any
		if json.Unmarshal(task.Context, &ctxMap) == nil {
			if conv := strFromAnyMap(ctxMap, "conversation_id", "conversation"); conv != "" {
				return conv
			}
		}
	}
	if len(bytes.TrimSpace(task.Result)) > 0 {
		var resMap map[string]any
		if json.Unmarshal(task.Result, &resMap) == nil {
			if conv := strFromAnyMap(resMap, "conversation_id"); conv != "" {
				return conv
			}
		}
	}
	return ""
}

func shortenConversationID(convID string) string {
	if utf8.RuneCountInString(convID) > 12 {
		return string([]rune(convID)[:8])
	}
	return convID
}

func extractTaskShortTitle(task state.Task, ctxMap map[string]any) string {
	raw := strings.TrimSpace(task.Description)
	if raw == "" {
		prompt := strFromAnyMap(ctxMap, "prompt")
		for _, line := range strings.Split(prompt, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if len(line) >= 6 && strings.EqualFold(line[:6], "/plan ") {
				line = strings.TrimSpace(line[6:])
			}
			if line != "" {
				raw = line
				break
			}
		}
	}
	if raw == "" {
		return ""
	}
	return TruncateRunes(collapseWhitespace(raw), 140)
}

func parseTaskTimestamp(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil && !t.IsZero() {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil && !t.IsZero() {
		return t, true
	}
	return time.Time{}, false
}

func formatTaskDuration(createdRaw, updatedRaw string) string {
	createdAt, ok1 := parseTaskTimestamp(createdRaw)
	updatedAt, ok2 := parseTaskTimestamp(updatedRaw)
	if !ok1 || !ok2 || updatedAt.Before(createdAt) {
		return ""
	}
	d := updatedAt.Sub(createdAt)
	if d <= 0 {
		return ""
	}
	if d < time.Second {
		return "<1s"
	}
	sec := int64(d.Round(time.Second) / time.Second)
	if sec < 1 {
		return "<1s"
	}
	if sec < 60 {
		return fmt.Sprintf("%ds", sec)
	}
	if sec < 3600 {
		m := sec / 60
		s := sec % 60
		if s == 0 {
			return fmt.Sprintf("%dm", m)
		}
		return fmt.Sprintf("%dm%ds", m, s)
	}
	h := sec / 3600
	m := (sec % 3600) / 60
	if m == 0 {
		return fmt.Sprintf("%dh", h)
	}
	return fmt.Sprintf("%dh%dm", h, m)
}

// FormatApprovalHTML renders an HTML-escaped awaiting_approval notification message
// using the default loopback Cockpit UI link base.
func FormatApprovalHTML(task state.Task, defaultNodeID string) string {
	return FormatApprovalHTMLWithMeta(task, TerminalFormatMeta{
		NodeID:     defaultNodeID,
		CockpitURL: defaultCockpitURL,
	})
}

// FormatApprovalHTMLWithMeta renders an HTML-escaped awaiting_approval notification
// card enriched with Cockpit #task/ and #thread/ deep-links and optional session title.
func FormatApprovalHTMLWithMeta(task state.Task, meta TerminalFormatMeta) string {
	node := strings.TrimSpace(task.RecipientNode)
	if node == "" {
		node = strings.TrimSpace(meta.NodeID)
	}
	if node == "" {
		node = "local"
	}

	var ctxMap map[string]any
	if len(bytes.TrimSpace(task.Context)) > 0 {
		_ = json.Unmarshal(task.Context, &ctxMap)
	}
	ws := strFromAnyMap(ctxMap, "workspace", "path")
	conv := strings.TrimSpace(task.ConversationID)
	if conv == "" {
		conv = strFromAnyMap(ctxMap, "conversation_id", "conversation")
	}
	preview := strings.TrimSpace(task.Description)
	if preview == "" {
		preview = strFromAnyMap(ctxMap, "prompt")
	}

	cockpitURL := cleanCockpitURL(meta.CockpitURL)
	sessionTitle := TruncateRunes(collapseWhitespace(meta.SessionTitle), 100)
	taskID := strings.TrimSpace(task.TaskID)

	var b strings.Builder
	b.WriteString("⏳ <b>Approval Required</b>\n")
	if cockpitURL != "" && taskID != "" {
		taskHref := cockpitURL + "#task/" + url.PathEscape(taskID)
		fmt.Fprintf(&b, "Task: <a href=\"%s\">%s</a>\n", html.EscapeString(taskHref), html.EscapeString(taskID))
	} else {
		fmt.Fprintf(&b, "Task: <code>%s</code>\n", html.EscapeString(task.TaskID))
	}
	fmt.Fprintf(&b, "Node / Capability: <code>%s</code> · <code>%s</code>\n",
		html.EscapeString(node),
		html.EscapeString(task.Capability),
	)
	if ws != "" {
		fmt.Fprintf(&b, "Workspace: <code>%s</code>\n", html.EscapeString(TruncateRunes(ws, 200)))
	}
	if conv != "" {
		shortConv := shortenConversationID(conv)
		if sessionTitle != "" {
			if cockpitURL != "" {
				threadHref := cockpitURL + "#thread/" + url.PathEscape(conv)
				fmt.Fprintf(&b, "Conversation: <a href=\"%s\">%s</a> (<code>%s</code>)\n",
					html.EscapeString(threadHref),
					html.EscapeString(sessionTitle),
					html.EscapeString(shortConv),
				)
			} else {
				fmt.Fprintf(&b, "Conversation: %s (<code>%s</code>)\n",
					html.EscapeString(sessionTitle),
					html.EscapeString(shortConv),
				)
			}
		} else if cockpitURL != "" {
			threadHref := cockpitURL + "#thread/" + url.PathEscape(conv)
			fmt.Fprintf(&b, "Conversation: <a href=\"%s\">%s</a>\n",
				html.EscapeString(threadHref),
				html.EscapeString(TruncateRunes(conv, 120)),
			)
		} else {
			fmt.Fprintf(&b, "Conversation: <code>%s</code>\n", html.EscapeString(TruncateRunes(conv, 120)))
		}
	}
	if preview != "" {
		fmt.Fprintf(&b, "\n%s", html.EscapeString(TruncateRunes(preview, 700)))
	}
	return b.String()
}

// FormatTerminalChunks formats a terminal task notification into parallel slices
// of safe HTML chunks and plain-text fallback chunks, each <= MaxTelegramMessageRunes.
func FormatTerminalChunks(task state.Task, reply string) ([]string, []string) {
	return FormatTerminalChunksWithMeta(task, reply, TerminalFormatMeta{
		CockpitURL: defaultCockpitURL,
	})
}

// FormatTerminalChunksWithMeta formats a terminal task notification with rich
// compact metadata (short title, conversation title, Cockpit #task/ & #thread/
// deep-links, route, capability, duration, and model) on chunk 1 and a slim
// continuation header on subsequent chunks, keeping every chunk <= MaxTelegramMessageRunes.
func FormatTerminalChunksWithMeta(task state.Task, reply string, meta TerminalFormatMeta) ([]string, []string) {
	status := strings.ToLower(strings.TrimSpace(task.Status))
	htmlBadge := "ℹ️ <b>Task " + html.EscapeString(status) + "</b>"
	plainBadge := "ℹ️ Task " + status
	switch status {
	case "completed":
		htmlBadge = "✅ <b>Task Completed</b>"
		plainBadge = "✅ Task Completed"
	case "failed":
		htmlBadge = "❌ <b>Task Failed</b>"
		plainBadge = "❌ Task Failed"
	case "cancelled":
		htmlBadge = "🚫 <b>Task Cancelled</b>"
		plainBadge = "🚫 Task Cancelled"
	case "timed_out":
		htmlBadge = "⏱️ <b>Task Timed Out</b>"
		plainBadge = "⏱️ Task Timed Out"
	}

	var ctxMap map[string]any
	if len(bytes.TrimSpace(task.Context)) > 0 {
		_ = json.Unmarshal(task.Context, &ctxMap)
	}
	var resMap map[string]any
	if len(bytes.TrimSpace(task.Result)) > 0 {
		_ = json.Unmarshal(task.Result, &resMap)
	}

	cockpitURL := cleanCockpitURL(meta.CockpitURL)
	taskID := TruncateRunes(strings.TrimSpace(task.TaskID), 120)
	if taskID == "" {
		taskID = task.TaskID
	}

	var htmlLines, plainLines []string
	var contHTMLHdr string
	if cockpitURL != "" && taskID != "" {
		taskHref := cockpitURL + "#task/" + url.PathEscape(taskID)
		htmlLines = append(htmlLines, fmt.Sprintf(`%s · <a href="%s">%s</a>`,
			htmlBadge, html.EscapeString(taskHref), html.EscapeString(taskID)))
		plainLines = append(plainLines, fmt.Sprintf("%s (%s) · %s", plainBadge, taskID, taskHref))
		contHTMLHdr = fmt.Sprintf(`%s · <a href="%s">%s</a> (cont.)`+"\n\n",
			htmlBadge, html.EscapeString(taskHref), html.EscapeString(taskID))
	} else {
		htmlLines = append(htmlLines, fmt.Sprintf("%s (<code>%s</code>)", htmlBadge, html.EscapeString(taskID)))
		plainLines = append(plainLines, fmt.Sprintf("%s (%s)", plainBadge, taskID))
		contHTMLHdr = fmt.Sprintf("%s (<code>%s</code> cont.)\n\n", htmlBadge, html.EscapeString(taskID))
	}
	contPlainHdr := fmt.Sprintf("%s (%s cont.)\n\n", plainBadge, taskID)

	if shortTitle := extractTaskShortTitle(task, ctxMap); shortTitle != "" {
		htmlLines = append(htmlLines, fmt.Sprintf("📌 <b>%s</b>", html.EscapeString(shortTitle)))
		plainLines = append(plainLines, "📌 "+shortTitle)
	}

	if convID := TruncateRunes(extractTaskConversationID(task), 120); convID != "" {
		shortConv := shortenConversationID(convID)
		sessionTitle := TruncateRunes(collapseWhitespace(meta.SessionTitle), 100)
		if sessionTitle != "" {
			if cockpitURL != "" {
				threadHref := cockpitURL + "#thread/" + url.PathEscape(convID)
				htmlLines = append(htmlLines, fmt.Sprintf(`💬 <a href="%s">%s</a> (<code>%s</code>)`,
					html.EscapeString(threadHref),
					html.EscapeString(sessionTitle),
					html.EscapeString(shortConv),
				))
			} else {
				htmlLines = append(htmlLines, fmt.Sprintf("💬 %s (<code>%s</code>)",
					html.EscapeString(sessionTitle),
					html.EscapeString(shortConv),
				))
			}
			plainLines = append(plainLines, fmt.Sprintf("💬 %s (%s)", sessionTitle, shortConv))
		} else {
			if cockpitURL != "" {
				threadHref := cockpitURL + "#thread/" + url.PathEscape(convID)
				htmlLines = append(htmlLines, fmt.Sprintf(`💬 Thread: <a href="%s">%s</a>`,
					html.EscapeString(threadHref),
					html.EscapeString(shortConv),
				))
			} else {
				htmlLines = append(htmlLines, fmt.Sprintf("💬 Thread: <code>%s</code>", html.EscapeString(convID)))
			}
			plainLines = append(plainLines, "💬 Thread: "+convID)
		}
	}

	target := strings.TrimSpace(task.RecipientNode)
	if target == "" {
		target = strings.TrimSpace(meta.NodeID)
	}
	if target == "" {
		target = "local"
	}
	source := strings.TrimSpace(task.OriginNode)
	if source == "" {
		source = strings.TrimSpace(task.SenderNode)
	}
	route := target
	if source != "" && source != target {
		route = source + " → " + target
	}

	var metaTokens []string
	if route != "" {
		metaTokens = append(metaTokens, TruncateRunes(route, 80))
	}
	if capName := strings.TrimSpace(task.Capability); capName != "" {
		metaTokens = append(metaTokens, TruncateRunes(capName, 80))
	}
	if dur := formatTaskDuration(task.CreatedAt, task.UpdatedAt); dur != "" {
		metaTokens = append(metaTokens, dur)
	}
	model := strFromAnyMap(resMap, "model_used")
	if model == "" {
		model = strFromAnyMap(ctxMap, "model")
	}
	if model != "" {
		metaTokens = append(metaTokens, TruncateRunes(model, 80))
	}
	if len(metaTokens) > 0 {
		htmlTokens := make([]string, 0, len(metaTokens))
		for _, tok := range metaTokens {
			htmlTokens = append(htmlTokens, "<code>"+html.EscapeString(tok)+"</code>")
		}
		htmlLines = append(htmlLines, "🧭 "+strings.Join(htmlTokens, " · "))
		plainLines = append(plainLines, "🧭 "+strings.Join(metaTokens, " · "))
	}

	firstHTMLHdr := strings.Join(htmlLines, "\n") + "\n\n"
	firstPlainHdr := strings.Join(plainLines, "\n") + "\n\n"

	firstReserve := utf8.RuneCountInString(firstHTMLHdr)
	if n := utf8.RuneCountInString(firstPlainHdr); n > firstReserve {
		firstReserve = n
	}
	contReserve := utf8.RuneCountInString(contHTMLHdr)
	if n := utf8.RuneCountInString(contPlainHdr); n > contReserve {
		contReserve = n
	}

	firstBudget := MaxTelegramMessageRunes - firstReserve
	if firstBudget < 200 {
		firstBudget = 200
	}
	contBudget := MaxTelegramMessageRunes - contReserve
	if contBudget < 200 {
		contBudget = 200
	}

	rawParts := splitEscapedBudgets(strings.TrimSpace(reply), firstBudget, contBudget)
	htmlChunks := make([]string, 0, len(rawParts))
	plainChunks := make([]string, 0, len(rawParts))
	for i, part := range rawParts {
		hHdr, pHdr := firstHTMLHdr, firstPlainHdr
		if i > 0 {
			hHdr, pHdr = contHTMLHdr, contPlainHdr
		}
		htmlChunks = append(htmlChunks, hHdr+html.EscapeString(part))
		plainChunks = append(plainChunks, pHdr+part)
	}
	return htmlChunks, plainChunks
}

func escapedRuneCost(r rune) int {
	switch r {
	case '&':
		return 5 // &amp;
	case '<', '>':
		return 4 // &lt; / &gt;
	case '"', '\'':
		return 5 // &#34; / &#39;
	default:
		return 1
	}
}

func splitEscapedBudgets(s string, firstBudget, contBudget int) []string {
	if s == "" {
		return []string{""}
	}
	if firstBudget <= 0 {
		firstBudget = MaxTelegramMessageRunes
	}
	if contBudget <= 0 {
		contBudget = firstBudget
	}
	runes := []rune(s)
	var chunks []string
	start := 0
	for start < len(runes) {
		maxEscapedRunes := contBudget
		if len(chunks) == 0 {
			maxEscapedRunes = firstBudget
		}
		cost := 0
		end := start
		lastNewline := -1
		lastSpace := -1
		for end < len(runes) {
			rc := escapedRuneCost(runes[end])
			if cost+rc > maxEscapedRunes && end > start {
				break
			}
			cost += rc
			if runes[end] == '\n' {
				lastNewline = end + 1
			} else if unicode.IsSpace(runes[end]) {
				lastSpace = end + 1
			}
			end++
		}
		if end < len(runes) {
			half := start + (end-start)/2
			if lastNewline > half {
				end = lastNewline
			} else if lastSpace > half {
				end = lastSpace
			}
		}
		chunk := strings.TrimRight(string(runes[start:end]), " \t")
		chunks = append(chunks, chunk)
		start = end
		for start < len(runes) && (runes[start] == ' ' || runes[start] == '\t') {
			start++
		}
	}
	if len(chunks) == 0 {
		return []string{""}
	}
	return chunks
}

func strFromAnyMap(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}
