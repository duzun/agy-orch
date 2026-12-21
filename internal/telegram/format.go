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
	"unicode"
	"unicode/utf8"

	"github.com/duzun/agy-orch/internal/state"
)

const (
	// MaxTelegramMessageRunes keeps every outbound Telegram message safely under
	// Telegram's 4096-character limit even with multi-byte Unicode and HTML entities.
	MaxTelegramMessageRunes = 3900
)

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

// ExtractTaskReply reconstructs the assistant's reply from task events (sorted
// by ascending event ID, concatenating agy_event agent_message_chunk updates),
// falling back to task.Result and task.ErrorText.
func ExtractTaskReply(task state.Task, events []state.TaskEvent) string {
	if len(events) > 0 {
		sorted := make([]state.TaskEvent, len(events))
		copy(sorted, events)
		sort.Slice(sorted, func(i, j int) bool {
			return sorted[i].ID < sorted[j].ID
		})

		var buf strings.Builder
		for _, ev := range sorted {
			switch ev.EventType {
			case "model_fallback":
				buf.Reset()
			case "agy_event":
				if chunk := extractAgentMessageChunk(ev.Payload); chunk != "" {
					buf.WriteString(chunk)
				}
			}
		}
		if text := strings.TrimSpace(buf.String()); text != "" {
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
	st := strings.TrimSpace(task.Status)
	if st == "" {
		st = "done"
	}
	return "(" + st + ")"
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
		// Avoid dumping noisy internal runner metadata when only run_dir/attempts exist.
		if _, hasRunDir := m["run_dir"]; hasRunDir {
			if resp, _ := m["response_text"].(string); strings.TrimSpace(resp) == "" {
				return ""
			}
		}
		pretty, err := json.MarshalIndent(m, "", "  ")
		if err == nil {
			return string(pretty)
		}
	}
	return string(trimmed)
}

// FormatApprovalHTML renders an HTML-escaped awaiting_approval notification message.
func FormatApprovalHTML(task state.Task, defaultNodeID string) string {
	node := strings.TrimSpace(task.RecipientNode)
	if node == "" {
		node = strings.TrimSpace(defaultNodeID)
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

	var b strings.Builder
	b.WriteString("⏳ <b>Approval Required</b>\n")
	fmt.Fprintf(&b, "Task: <code>%s</code>\n", html.EscapeString(task.TaskID))
	fmt.Fprintf(&b, "Node / Capability: <code>%s</code> · <code>%s</code>\n",
		html.EscapeString(node),
		html.EscapeString(task.Capability),
	)
	if ws != "" {
		fmt.Fprintf(&b, "Workspace: <code>%s</code>\n", html.EscapeString(TruncateRunes(ws, 200)))
	}
	if conv != "" {
		fmt.Fprintf(&b, "Conversation: <code>%s</code>\n", html.EscapeString(TruncateRunes(conv, 120)))
	}
	if preview != "" {
		fmt.Fprintf(&b, "\n%s", html.EscapeString(TruncateRunes(preview, 700)))
	}
	return b.String()
}

// FormatTerminalChunks formats a terminal task notification into parallel slices
// of safe HTML chunks and plain-text fallback chunks, each <= MaxTelegramMessageRunes.
func FormatTerminalChunks(task state.Task, reply string) ([]string, []string) {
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

	firstHTMLHdr := fmt.Sprintf("%s (<code>%s</code>)\n\n", htmlBadge, html.EscapeString(task.TaskID))
	contHTMLHdr := fmt.Sprintf("%s (<code>%s</code> cont.)\n\n", htmlBadge, html.EscapeString(task.TaskID))
	firstPlainHdr := fmt.Sprintf("%s (%s)\n\n", plainBadge, task.TaskID)
	contPlainHdr := fmt.Sprintf("%s (%s cont.)\n\n", plainBadge, task.TaskID)

	headerReserve := utf8.RuneCountInString(contHTMLHdr)
	if n := utf8.RuneCountInString(firstHTMLHdr); n > headerReserve {
		headerReserve = n
	}
	if n := utf8.RuneCountInString(contPlainHdr); n > headerReserve {
		headerReserve = n
	}
	budget := MaxTelegramMessageRunes - headerReserve
	if budget < 200 {
		budget = 200
	}

	rawParts := splitEscapedBudget(strings.TrimSpace(reply), budget)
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

func splitEscapedBudget(s string, maxEscapedRunes int) []string {
	if s == "" {
		return []string{""}
	}
	if maxEscapedRunes <= 0 {
		maxEscapedRunes = MaxTelegramMessageRunes
	}
	runes := []rune(s)
	var chunks []string
	start := 0
	for start < len(runes) {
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
