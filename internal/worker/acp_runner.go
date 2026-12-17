package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/duzun/agy-orch/internal/policy"
	"github.com/duzun/agy-orch/internal/registry"
	"github.com/duzun/agy-orch/internal/state"
)

type acpPermissionDecision struct {
	Allowed  bool   `json:"allowed"`
	OptionID string `json:"option_id,omitempty"`
	Reason   string `json:"reason"`
	ToolKind string `json:"tool_kind,omitempty"`
	Title    string `json:"title,omitempty"`
}

func pickPermissionOption(options []acpPermissionOption, allow bool) (acpPermissionOutcome, string) {
	if allow {
		// Prefer allow_once, then allow_always
		for _, opt := range options {
			if strings.EqualFold(opt.Kind, "allow_once") && opt.OptionID != "" {
				return acpPermissionOutcome{Outcome: "selected", OptionID: opt.OptionID}, opt.OptionID
			}
		}
		for _, opt := range options {
			if strings.EqualFold(opt.Kind, "allow_always") && opt.OptionID != "" {
				return acpPermissionOutcome{Outcome: "selected", OptionID: opt.OptionID}, opt.OptionID
			}
		}
		for _, opt := range options {
			if strings.Contains(strings.ToLower(opt.OptionID), "allow") {
				return acpPermissionOutcome{Outcome: "selected", OptionID: opt.OptionID}, opt.OptionID
			}
		}
		return acpPermissionOutcome{Outcome: "selected", OptionID: "allow_once"}, "allow_once"
	}

	// Deny: prefer reject_once, then reject_always, else cancelled
	for _, opt := range options {
		if strings.EqualFold(opt.Kind, "reject_once") && opt.OptionID != "" {
			return acpPermissionOutcome{Outcome: "selected", OptionID: opt.OptionID}, opt.OptionID
		}
	}
	for _, opt := range options {
		if strings.EqualFold(opt.Kind, "reject_always") && opt.OptionID != "" {
			return acpPermissionOutcome{Outcome: "selected", OptionID: opt.OptionID}, opt.OptionID
		}
	}
	return acpPermissionOutcome{Outcome: "cancelled"}, ""
}

func isReadOnlyToolKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "read", "search", "think", "fetch":
		return true
	default:
		return false
	}
}

var sensitiveOrchestratorMarkers = []string{
	"orch_task_approve",
	"orch_stop_all",
	"orch_task_submit",
	"orch_task_cancel",
	"orch_task_status",
	"orch_task_list",
	"orch_audit_log",
	"orch_sessions",
	"orch_peers",
	"orch_peer_capabilities",
	"orch_rc_status",
	"orch_rc_restart",
	"orch_rc_wake",
	"orchd mcp",
	"agy-orch",
	"local.token",
	".config/orch/secrets",
	"ca.key",
}

// orchMCPServerPattern matches any orchestrator MCP server identifier such as "<node>-orch"
// (e.g. "node-a-orch:tool", "mcp_node-a-orch_health") or "orchd", plus bare "orch:" / "mcp_orch_".
var (
	orchMCPServerPattern = regexp.MustCompile(`(^|[^a-z0-9-])([a-z0-9._-]+-orch|orchd)([^a-z0-9-]|$)`)
	orchBareMCPPattern   = regexp.MustCompile(`(^|[^a-z0-9_-])(mcp_orch_|orch:[a-z0-9_])`)
)

func isOrchestratorSensitiveToolCall(title string, rawInput json.RawMessage) (string, bool) {
	haystack := strings.ToLower(title + " " + string(rawInput))
	for _, marker := range sensitiveOrchestratorMarkers {
		if strings.Contains(haystack, marker) {
			return marker, true
		}
	}
	if m := orchMCPServerPattern.FindStringSubmatch(haystack); len(m) >= 3 {
		return m[2], true
	}
	if m := orchBareMCPPattern.FindStringSubmatch(haystack); len(m) >= 3 {
		return strings.TrimRight(m[2], ":_"), true
	}
	return "", false
}

var coordinatorForbiddenMarkers = []string{
	"orch_stop_all",
	"orch_task_approve",
	"local.token",
	".config/orch/secrets",
	"ca.key",
}

func isCoordinatorForbiddenToolCall(title string, rawInput json.RawMessage) (string, bool) {
	haystack := strings.ToLower(title + " " + string(rawInput))
	for _, marker := range coordinatorForbiddenMarkers {
		if strings.Contains(haystack, marker) {
			return marker, true
		}
	}
	return "", false
}

// evaluateACPPermission enforces capability policy on ACP session/request_permission callbacks
// for isolated worker sessions.
func evaluateACPPermission(capDef registry.CapabilityStatus, mode string, pol *policy.Engine, caller policy.Principal, req acpPermissionRequest) (acpPermissionResponse, acpPermissionDecision) {
	return evaluateACPPermissionForSession(capDef, mode, pol, caller, req, false)
}

// evaluateACPPermissionForSession enforces capability policy on ACP session/request_permission callbacks:
//   - Regular workers: orchestrator MCP tools and secret files are always denied.
//   - Allowlisted coordinator sessions: secret files and admin/approval tools (orch_stop_all,
//     orch_task_approve) remain denied, while delegation/status orchestrator MCP tools are permitted.
//   - Read-only capabilities (mode == "plan") deny non-read-only mutating/exec tool calls.
//   - Already-approved accept-edits / auto capabilities validate any reported file paths against
//     caller + node allowed/denied path policy and auto-approve in-workspace sandbox callbacks.
func evaluateACPPermissionForSession(capDef registry.CapabilityStatus, mode string, pol *policy.Engine, caller policy.Principal, req acpPermissionRequest, isCoordinator bool) (acpPermissionResponse, acpPermissionDecision) {
	kind := strings.ToLower(strings.TrimSpace(req.ToolCall.Kind))
	title := strings.TrimSpace(req.ToolCall.Title)

	if isCoordinator {
		if marker, forbidden := isCoordinatorForbiddenToolCall(title, req.ToolCall.RawInput); forbidden {
			out, optID := pickPermissionOption(req.Options, false)
			return acpPermissionResponse{Outcome: out}, acpPermissionDecision{
				Allowed:  false,
				OptionID: optID,
				Reason:   fmt.Sprintf("orchestrator admin/secret resource %q forbidden even in coordinator session", marker),
				ToolKind: kind,
				Title:    title,
			}
		}
	} else {
		if marker, sensitive := isOrchestratorSensitiveToolCall(title, req.ToolCall.RawInput); sensitive {
			out, optID := pickPermissionOption(req.Options, false)
			return acpPermissionResponse{Outcome: out}, acpPermissionDecision{
				Allowed:  false,
				OptionID: optID,
				Reason:   fmt.Sprintf("orchestrator resource/tool %q forbidden inside worker", marker),
				ToolKind: kind,
				Title:    title,
			}
		}
	}

	// Validate any explicit file locations against caller + node allowed/denied path policy first
	if pol != nil {
		for _, loc := range req.ToolCall.Locations {
			if strings.TrimSpace(loc.Path) == "" {
				continue
			}
			if _, err := pol.ValidatePathForCaller(caller, loc.Path); err != nil {
				out, optID := pickPermissionOption(req.Options, false)
				return acpPermissionResponse{Outcome: out}, acpPermissionDecision{
					Allowed:  false,
					OptionID: optID,
					Reason:   "path policy denied: " + err.Error(),
					ToolKind: kind,
					Title:    title,
				}
			}
		}
	}

	// Allowlisted coordinator delegation/status MCP calls are allowed even in plan mode
	if isCoordinator {
		if _, isOrchTool := isOrchestratorSensitiveToolCall(title, req.ToolCall.RawInput); isOrchTool {
			out, optID := pickPermissionOption(req.Options, true)
			return acpPermissionResponse{Outcome: out}, acpPermissionDecision{
				Allowed:  true,
				OptionID: optID,
				Reason:   "orchestrator delegation tool allowed for allowlisted coordinator",
				ToolKind: kind,
				Title:    title,
			}
		}
	}

	// Read-only / plan mode strictly blocks edits, deletes, moves, shell execution, or unknown kinds
	if capDef.ReadOnly || mode == "plan" {
		if isReadOnlyToolKind(kind) {
			out, optID := pickPermissionOption(req.Options, true)
			return acpPermissionResponse{Outcome: out}, acpPermissionDecision{
				Allowed:  true,
				OptionID: optID,
				Reason:   "read-only tool allowed in plan mode",
				ToolKind: kind,
				Title:    title,
			}
		}
		out, optID := pickPermissionOption(req.Options, false)
		return acpPermissionResponse{Outcome: out}, acpPermissionDecision{
			Allowed:  false,
			OptionID: optID,
			Reason:   fmt.Sprintf("tool kind %q rejected in read-only/plan mode", kind),
			ToolKind: kind,
			Title:    title,
		}
	}

	// Already-approved non-read-only capability (accept-edits / auto): auto-approve in-workspace sandbox callbacks
	if mode == "accept-edits" || mode == "auto" {
		out, optID := pickPermissionOption(req.Options, true)
		return acpPermissionResponse{Outcome: out}, acpPermissionDecision{
			Allowed:  true,
			OptionID: optID,
			Reason:   "auto-approved for " + mode + " task",
			ToolKind: kind,
			Title:    title,
		}
	}

	out, optID := pickPermissionOption(req.Options, false)
	return acpPermissionResponse{Outcome: out}, acpPermissionDecision{
		Allowed:  false,
		OptionID: optID,
		Reason:   "mode " + mode + " does not permit auto-approval",
		ToolKind: kind,
		Title:    title,
	}
}

func extractACPUpdateInfo(raw json.RawMessage) (chunkText string, isError bool, isProgressReset bool) {
	var env struct {
		Update map[string]any `json:"update"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.Update == nil {
		return "", false, false
	}
	uType := strings.ToLower(strings.TrimSpace(strFromMap(env.Update, "sessionUpdate", "type")))
	switch uType {
	case "agent_message_chunk":
		if content, ok := env.Update["content"].(map[string]any); ok {
			if txt, ok := content["text"].(string); ok {
				chunkText = txt
			}
		}
		isProgressReset = true
	case "agent_thought_chunk", "tool_call", "tool_call_update":
		isProgressReset = true
	case "error", "error_message":
		isError = true
	}
	if errStr := strFromMap(env.Update, "error"); errStr != "" && isCapacity503(errStr) {
		isError = true
	}
	return chunkText, isError, isProgressReset
}

func (m *Manager) runACPAttempts(
	task *state.Task,
	capDef registry.CapabilityStatus,
	rp *runningProc,
	pool *acpPool,
	isCoordinator bool,
	runCtx context.Context,
	cancel context.CancelFunc,
	eventsFile *os.File,
	stderrFile *os.File,
	runDir string,
	workspace string,
	prompt string,
	mode string,
	proj string,
	convArg string,
	ownerPrincipal string,
	attempts []string,
	timeoutSec int,
	startTime time.Time,
) {
	defer func() {
		close(rp.done)
		cancel()
		eventsFile.Close()
		stderrFile.Close()
		m.mu.Lock()
		delete(m.active, task.TaskID)
		m.mu.Unlock()
	}()

	if pool == nil {
		pool = m.acpPool
	}
	caller := m.callerForTask(task)
	var lastEvent json.RawMessage
	var convID = convArg
	var responseBuilder strings.Builder
	eventCount := 0
	finalStatus := "failed"
	errText := ""
	finalModel := attempts[0]
	finalStopReason := ""
	attemptRecords := make([]map[string]any, 0, len(attempts))

	// Acquire (or create/resume) the ACP session once; reuse across in-session model fallbacks.
	client, sess, reloaded, reloadReason, acqErr := pool.Acquire(runCtx, convArg, workspace)
	if acqErr != nil {
		if rp.isCancelled() {
			finalStatus = "cancelled"
			errText = "cancelled by operator"
		} else if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			finalStatus = "timed_out"
			errText = "worker exceeded timeout"
		} else {
			finalStatus = "failed"
			errText = fmt.Sprintf("acp acquire session: %v", acqErr)
		}
		attemptRecords = append(attemptRecords, map[string]any{
			"attempt": 1,
			"model":   modelLabel(finalModel),
			"status":  finalStatus,
			"reason":  errText,
		})
		m.finalizeAgyTask(task, runDir, eventCount, convID, finalModel, "acp", finalStopReason, "", lastEvent, attemptRecords, finalStatus, errText, proj, workspace, ownerPrincipal)
		return
	}

	convID = sess.conversationID
	evictSession := false
	defer func() {
		if client != nil {
			client.ClearSessionHandlers(convID)
		}
		if evictSession {
			pool.Evict(sess, true)
		} else {
			pool.Release(sess)
		}
	}()

	rp.mu.Lock()
	rp.convID = convID
	rp.isACP = true
	rp.acpPool = pool
	wasAlreadyCancelled := rp.cancelled
	rp.mu.Unlock()

	if wasAlreadyCancelled {
		_ = pool.CancelSession(convID)
		m.finalizeAgyTask(task, runDir, 0, convID, finalModel, "acp", "cancelled", "", nil, []map[string]any{
			{"attempt": 1, "model": modelLabel(finalModel), "status": "cancelled", "reason": "cancelled by operator"},
		}, "cancelled", "cancelled by operator", proj, workspace, ownerPrincipal)
		return
	}

	pid := client.PID()
	_ = m.store.UpdateTaskWorker(task.TaskID, pid, convID)
	_ = m.store.UpsertSession(state.Session{
		ConversationID: convID,
		NodeID:         m.cfg.NodeID,
		ProjectID:      proj,
		Workspace:      workspace,
		Status:         "running",
		TaskID:         task.TaskID,
		OwnerPrincipal: ownerPrincipal,
	})
	_ = m.store.AppendTaskEvent(task.TaskID, "started", map[string]any{
		"handler":         "agy",
		"backend":         "acp",
		"coordinator":     isCoordinator,
		"pid":             pid,
		"conversation_id": convID,
		"mode":            mode,
		"model":           modelLabel(attempts[0]),
		"attempt":         1,
		"run_dir":         runDir,
		"reloaded":        reloaded,
		"reload_reason":   reloadReason,
	})
	if reloaded {
		_ = m.store.AppendTaskEvent(task.TaskID, "acp_session_reloaded", map[string]any{
			"conversation_id": convID,
			"reason":          reloadReason,
		})
	}

	// Apply session mode once (if changed or newly opened/reloaded)
	if sess.mode != mode {
		if modeErr := client.SetMode(runCtx, convID, mode); modeErr != nil {
			evictSession = true
			finalStatus = "failed"
			errText = fmt.Sprintf("acp set_mode %q: %v", mode, modeErr)
			attemptRecords = append(attemptRecords, map[string]any{
				"attempt": 1,
				"model":   modelLabel(finalModel),
				"status":  "failed",
				"reason":  errText,
			})
			m.finalizeAgyTask(task, runDir, eventCount, convID, finalModel, "acp", "", "", lastEvent, attemptRecords, finalStatus, errText, proj, workspace, ownerPrincipal)
			return
		}
		sess.mode = mode
	}

	for i, model := range attempts {
		if rp.isCancelled() {
			finalStatus = "cancelled"
			errText = "cancelled by operator"
			break
		}
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			finalStatus = "timed_out"
			errText = "worker exceeded timeout"
			break
		}

		rem := time.Duration(timeoutSec)*time.Second - time.Since(startTime)
		if i == 0 && rem < time.Second {
			rem = time.Second
		}
		if rem <= 0 {
			finalStatus = "timed_out"
			errText = "worker exceeded timeout"
			break
		}

		finalModel = model
		attemptNum := i + 1
		attemptEventsFile, _ := os.Create(filepath.Join(runDir, fmt.Sprintf("attempt-%d.ndjson", attemptNum)))

		// Switch model in-session without respawning ACP process
		if model != "" && sess.model != model {
			if modelErr := client.SetModel(runCtx, convID, model); modelErr != nil {
				if attemptEventsFile != nil {
					attemptEventsFile.Close()
				}
				if !client.IsAlive() {
					evictSession = true
				}
				finalStatus = "failed"
				errText = fmt.Sprintf("acp set_model %q: %v", model, modelErr)
				attemptRecords = append(attemptRecords, map[string]any{
					"attempt": attemptNum,
					"model":   modelLabel(model),
					"status":  "failed",
					"reason":  errText,
				})
				break
			}
			sess.model = model
		}

		attemptCtx, attemptCancel := context.WithTimeout(runCtx, rem)
		var sawErrorStep atomic.Bool
		var earlyAborted atomic.Bool
		var timerMu sync.Mutex
		var earlyTimer *time.Timer
		var evMu sync.Mutex
		var attemptLastEvent json.RawMessage
		responseBuilder.Reset()

		stopEarlyTimer := func() {
			timerMu.Lock()
			if earlyTimer != nil {
				earlyTimer.Stop()
				earlyTimer = nil
			}
			timerMu.Unlock()
		}

		hasNextAttempt := i < len(attempts)-1

		client.SetSessionHandlers(
			convID,
			func(rawParams json.RawMessage) {
				evMu.Lock()
				_, _ = eventsFile.Write(rawParams)
				_, _ = eventsFile.Write([]byte("\n"))
				if attemptEventsFile != nil {
					_, _ = attemptEventsFile.Write(rawParams)
					_, _ = attemptEventsFile.Write([]byte("\n"))
				}
				eventCount++
				cp := make([]byte, len(rawParams))
				copy(cp, rawParams)
				lastEvent = cp
				attemptLastEvent = cp
				chunkText, isErr, isReset := extractACPUpdateInfo(cp)
				if chunkText != "" {
					responseBuilder.WriteString(chunkText)
				}
				evMu.Unlock()

				_ = m.store.AppendTaskEvent(task.TaskID, "agy_event", json.RawMessage(cp))

				if isReset {
					sawErrorStep.Store(false)
					stopEarlyTimer()
				} else if isErr && hasNextAttempt {
					if !sawErrorStep.Swap(true) {
						timerMu.Lock()
						grace := m.earlyRetryGrace
						earlyTimer = time.AfterFunc(grace, func() {
							if sawErrorStep.Load() && !rp.isCancelled() {
								earlyAborted.Store(true)
								_ = client.Cancel(convID)
								attemptCancel()
							}
						})
						timerMu.Unlock()
					}
				}
			},
			func(req acpPermissionRequest) acpPermissionResponse {
				resp, dec := evaluateACPPermissionForSession(capDef, mode, m.policy, caller, req, isCoordinator)
				_ = m.store.AppendTaskEvent(task.TaskID, "acp_permission", dec)
				if b, err := json.Marshal(map[string]any{"type": "acp_permission", "decision": dec}); err == nil {
					evMu.Lock()
					_, _ = eventsFile.Write(b)
					_, _ = eventsFile.Write([]byte("\n"))
					if attemptEventsFile != nil {
						_, _ = attemptEventsFile.Write(b)
						_, _ = attemptEventsFile.Write([]byte("\n"))
					}
					evMu.Unlock()
				}
				return resp
			},
		)

		// Send prompt verbatim (no attribution text tagging)
		promptRes, promptErr := client.Prompt(attemptCtx, convID, prompt)
		stopEarlyTimer()
		attemptCancel()
		client.ClearSessionHandlers(convID)

		if attemptEventsFile != nil {
			attemptEventsFile.Close()
		}

		// Record final ACP prompt response as terminal event if present
		if len(promptRes.Raw) > 0 {
			evMu.Lock()
			_, _ = eventsFile.Write(promptRes.Raw)
			_, _ = eventsFile.Write([]byte("\n"))
			lastEvent = promptRes.Raw
			attemptLastEvent = promptRes.Raw
			eventCount++
			evMu.Unlock()
			_ = m.store.AppendTaskEvent(task.TaskID, "agy_event", promptRes.Raw)
		}

		if stderrTxt := client.StderrText(); stderrTxt != "" {
			_, _ = stderrFile.WriteString(stderrTxt)
		}

		if rp.isCancelled() {
			finalStatus = "cancelled"
			errText = "cancelled by operator"
			finalStopReason = "cancelled"
			attemptRecords = append(attemptRecords, map[string]any{
				"attempt": attemptNum,
				"model":   modelLabel(model),
				"status":  "cancelled",
				"reason":  errText,
			})
			break
		}
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			finalStatus = "timed_out"
			errText = "worker exceeded timeout"
			attemptRecords = append(attemptRecords, map[string]any{
				"attempt": attemptNum,
				"model":   modelLabel(model),
				"status":  "timed_out",
				"reason":  errText,
			})
			break
		}

		if !client.IsAlive() {
			evictSession = true
		}

		if promptErr == nil && !earlyAborted.Load() && !strings.EqualFold(promptRes.StopReason, "cancelled") {
			finalStatus = "completed"
			errText = ""
			finalStopReason = promptRes.StopReason
			attemptRecords = append(attemptRecords, map[string]any{
				"attempt": attemptNum,
				"model":   modelLabel(model),
				"status":  "completed",
				"reason":  "",
			})
			break
		}

		reason := ""
		if earlyAborted.Load() {
			reason = "stalled after error update"
		} else if promptErr != nil {
			reason = promptErr.Error()
		} else {
			reason = "acp turn ended with stopReason=" + promptRes.StopReason
		}

		stderrText := client.StderrText()
		shouldFallback := earlyAborted.Load() || isCapacity503(reason) || isCapacity503(string(attemptLastEvent)) || isCapacity503(stderrText)
		minRem := 10 * time.Second
		if m.earlyRetryGrace < minRem {
			minRem = m.earlyRetryGrace
		}
		remainingDur := time.Duration(timeoutSec)*time.Second - time.Since(startTime)

		if hasNextAttempt && shouldFallback && remainingDur >= minRem && client.IsAlive() {
			nextModel := attempts[i+1]
			attemptRecords = append(attemptRecords, map[string]any{
				"attempt": attemptNum,
				"model":   modelLabel(model),
				"status":  "fallback",
				"reason":  reason,
			})
			_ = m.store.AppendTaskEvent(task.TaskID, "model_fallback", map[string]any{
				"attempt":    attemptNum + 1,
				"from_model": modelLabel(model),
				"to_model":   modelLabel(nextModel),
				"reason":     reason,
			})
			continue
		}

		finalStatus = "failed"
		errText = reason
		attemptRecords = append(attemptRecords, map[string]any{
			"attempt": attemptNum,
			"model":   modelLabel(model),
			"status":  "failed",
			"reason":  reason,
		})
		break
	}

	m.finalizeAgyTask(
		task,
		runDir,
		eventCount,
		convID,
		finalModel,
		"acp",
		finalStopReason,
		responseBuilder.String(),
		lastEvent,
		attemptRecords,
		finalStatus,
		errText,
		proj,
		workspace,
		ownerPrincipal,
	)
}

func (m *Manager) finalizeAgyTask(
	task *state.Task,
	runDir string,
	eventCount int,
	convID string,
	finalModel string,
	backend string,
	stopReason string,
	responseText string,
	lastEvent json.RawMessage,
	attemptRecords []map[string]any,
	finalStatus string,
	errText string,
	proj string,
	workspace string,
	ownerPrincipal string,
) {
	res := map[string]any{
		"run_dir":         runDir,
		"event_count":     eventCount,
		"conversation_id": convID,
		"model_used":      modelLabel(finalModel),
		"backend":         backend,
		"attempts":        attemptRecords,
	}
	if stopReason != "" {
		res["stop_reason"] = stopReason
	}
	if responseText != "" {
		res["response_text"] = responseText
	}
	if len(lastEvent) > 0 {
		res["last_event"] = lastEvent
	}
	_ = m.store.SetTaskResult(task.TaskID, finalStatus, res, errText)
	_ = m.store.AppendTaskEvent(task.TaskID, finalStatus, map[string]any{
		"error":      errText,
		"model_used": modelLabel(finalModel),
		"backend":    backend,
	})
	if convID != "" {
		_ = m.store.UpsertSession(state.Session{
			ConversationID: convID,
			NodeID:         m.cfg.NodeID,
			ProjectID:      proj,
			Workspace:      workspace,
			Status:         finalStatus,
			TaskID:         task.TaskID,
			OwnerPrincipal: ownerPrincipal,
		})
	}
}
