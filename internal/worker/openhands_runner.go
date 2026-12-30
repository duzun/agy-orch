package worker

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/duzun/agy-orch/internal/openhands"
	"github.com/duzun/agy-orch/internal/policy"
	"github.com/duzun/agy-orch/internal/registry"
	"github.com/duzun/agy-orch/internal/state"
)

// startOpenHandsAsync validates an openhands task and runs it asynchronously:
// start or resume an OpenHands conversation (or dispatch an automation run),
// then poll with zero LLM tokens until a terminal status is reached.
func (m *Manager) startOpenHandsAsync(task *state.Task, capDef registry.CapabilityStatus) error {
	if m.ohClient == nil || !m.cfg.OpenHands.Enabled {
		err := errors.New("openhands handler is not enabled in node.yaml")
		_ = m.store.SetTaskResult(task.TaskID, "failed", nil, err.Error())
		return err
	}
	ctxMap := parseContextMap(task.Context)
	constraints := parseContextMap(task.Constraints)
	caller := m.callerForTask(task)
	mode := strings.TrimSpace(capDef.Mode)
	if mode == "" {
		mode = strings.TrimPrefix(strings.TrimSpace(capDef.Name), "openhands.")
	}
	timeoutSec := intFromMap(constraints, "timeout_sec", m.cfg.DefaultTimeoutSec)
	if timeoutSec <= 0 {
		timeoutSec = m.cfg.DefaultTimeoutSec
	}

	if mode == "automation" {
		return m.startOpenHandsAutomation(task, capDef, ctxMap, timeoutSec, caller)
	}
	return m.startOpenHandsConversation(task, capDef, ctxMap, timeoutSec, caller)
}

func (m *Manager) startOpenHandsConversation(task *state.Task, capDef registry.CapabilityStatus, ctxMap map[string]any, timeoutSec int, caller policy.Principal) error {
	fail := func(err error) error {
		_ = m.store.SetTaskResult(task.TaskID, "failed", nil, err.Error())
		return err
	}

	rawWS := strFromMap(ctxMap, "workspace", "path")
	if rawWS == "" {
		return fail(errors.New("workspace is required for openhands capabilities"))
	}
	if m.policy == nil {
		return fail(errors.New("policy engine not configured"))
	}
	workspace, err := m.policy.ValidateWorkspace(caller, rawWS)
	if err != nil {
		return fail(err)
	}

	convArg := strings.TrimSpace(strFromMap(ctxMap, "conversation_id", "conversation"))
	isCoordinator := convArg != "" && m.cfg.IsCoordinatorConversation(convArg)
	ownerPrincipal := caller.CanonicalID()
	if convArg != "" {
		if err := policy.ValidateConversationIDFormat(convArg); err != nil {
			return fail(err)
		}
		if caller.IsPeer() {
			sess, gErr := m.store.GetSession(convArg)
			var sessOwner, sessWS string
			sessExists := gErr == nil && sess != nil
			if sessExists {
				sessOwner = sess.OwnerPrincipal
				sessWS = sess.Workspace
			}
			if authErr := m.policy.AuthorizeConversation(caller, convArg, workspace, sessOwner, sessWS, sessExists); authErr != nil {
				return fail(authErr)
			}
			// Preserve "local" ownership when a peer targets a coordinator conversation or an
			// allowlisted local conversation, mirroring the agy runner.
			if isCoordinator || (m.policy.IsConversationAllowlisted(caller, convArg) && (!sessExists || sessOwner == "" || sessOwner == "local")) {
				ownerPrincipal = "local"
			}
		}
	}

	prompt := strings.TrimSpace(strFromMap(ctxMap, "prompt"))
	if prompt == "" {
		prompt = strings.TrimSpace(task.Description)
	}
	if prompt == "" && convArg == "" {
		return fail(errors.New("prompt or description is required"))
	}

	profileName := strings.TrimSpace(strFromMap(ctxMap, "agent_profile"))
	if profileName == "" {
		profileName = strings.TrimSpace(m.cfg.OpenHands.DefaultAgentProfile)
	}
	profileID := strings.TrimSpace(strFromMap(ctxMap, "agent_profile_id"))
	if profileID == "" && profileName != "" {
		resolveCtx, resolveCancel := context.WithTimeout(context.Background(), 10*time.Second)
		id, resolvedName, err := m.ohClient.ResolveAgentProfileID(resolveCtx, profileName)
		resolveCancel()
		if err != nil {
			return fail(err)
		}
		profileID = id
		if resolvedName != "" {
			profileName = resolvedName
		}
	}

	startReq, err := m.buildOpenHandsStartRequest(ctxMap, workspace, prompt, profileID, task.TaskID)
	if err != nil {
		return fail(err)
	}

	runCtx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	rp := &runningProc{
		taskID: task.TaskID,
		isOH:   true,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	m.mu.Lock()
	m.active[task.TaskID] = rp
	m.mu.Unlock()

	_ = m.store.UpdateTaskStatus(task.TaskID, "running", "")
	_ = m.store.AppendTaskEvent(task.TaskID, "started", map[string]any{
		"handler":       "openhands",
		"mode":          capDef.Mode,
		"workspace":     workspace,
		"agent_profile": profileName,
	})

	// Watchdog for the outer timeout: like the agy runner, interrupt the
	// handler-specific work when the run deadline fires.
	go func() {
		select {
		case <-runCtx.Done():
			if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
				m.terminateProcGroup(rp)
			}
		case <-rp.done:
		}
	}()

	proj := strFromMap(ctxMap, "project", "project_id")
	startTime := time.Now()
	go m.runOpenHandsConversation(task, capDef, rp, runCtx, startReq, convArg, workspace, proj, ownerPrincipal, profileID, profileName, startTime)
	return nil
}

func (m *Manager) startOpenHandsAutomation(task *state.Task, capDef registry.CapabilityStatus, ctxMap map[string]any, timeoutSec int, caller policy.Principal) error {
	fail := func(err error) error {
		_ = m.store.SetTaskResult(task.TaskID, "failed", nil, err.Error())
		return err
	}
	automationID := strings.TrimSpace(strFromMap(ctxMap, "automation_id"))
	if err := validateAutomationID(automationID); err != nil {
		return fail(err)
	}

	runCtx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	rp := &runningProc{
		taskID: task.TaskID,
		isOH:   true,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	m.mu.Lock()
	m.active[task.TaskID] = rp
	m.mu.Unlock()

	_ = m.store.UpdateTaskStatus(task.TaskID, "running", "")
	_ = m.store.AppendTaskEvent(task.TaskID, "started", map[string]any{
		"handler":       "openhands",
		"mode":          "automation",
		"automation_id": automationID,
	})

	go func() {
		select {
		case <-runCtx.Done():
			if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
				m.terminateProcGroup(rp)
			}
		case <-rp.done:
		}
	}()

	proj := strFromMap(ctxMap, "project", "project_id")
	startTime := time.Now()
	go m.runOpenHandsAutomation(task, capDef, rp, runCtx, startTime, automationID, proj, caller.CanonicalID())
	return nil
}

func (m *Manager) buildOpenHandsStartRequest(ctxMap map[string]any, workspace, prompt, profileID, taskID string) (openhands.StartConversationRequest, error) {
	req := openhands.StartConversationRequest{
		Workspace: openhands.LocalWorkspace{
			Kind:       "LocalWorkspace",
			WorkingDir: workspace,
		},
		AgentProfileID: profileID,
		Tags: map[string]string{
			"orchtaskid": taskID,
			"orchnode":   m.cfg.NodeID,
		},
		StuckDetection: boolPtr(true),
	}

	if v, ok := ctxMap["worktree"]; ok {
		switch b := v.(type) {
		case bool:
			req.Worktree = b
		case string:
			req.Worktree = strings.EqualFold(strings.TrimSpace(b), "true")
		}
	}
	if v, ok := ctxMap["worktree_options"]; ok {
		if optsMap, ok := v.(map[string]any); ok {
			opts := openhands.WorktreeOptions{
				Base:         strFromMap(optsMap, "base"),
				Ref:          strFromMap(optsMap, "ref"),
				BranchPrefix: strFromMap(optsMap, "branch_prefix"),
			}
			req.WorktreeOptions = &opts
		}
	}

	if n, err := nonNegativeIntFromMap(ctxMap, "max_iterations"); err != nil {
		return req, err
	} else if n > 0 {
		req.MaxIterations = n
	} else if m.cfg.OpenHands.DefaultMaxIterations > 0 {
		req.MaxIterations = m.cfg.OpenHands.DefaultMaxIterations
	}

	if f, err := nonNegativeFloatFromMap(ctxMap, "max_budget_per_run"); err != nil {
		return req, err
	} else if f > 0 {
		req.MaxBudgetPerRun = &f
	}

	runtime := strings.ToLower(strings.TrimSpace(strFromMap(ctxMap, "runtime")))
	if runtime == "" {
		runtime = strings.ToLower(strings.TrimSpace(m.cfg.OpenHands.DefaultRuntime))
	}
	switch runtime {
	case "", "local", "docker":
		req.ConversationRuntime = runtime
	default:
		return req, fmt.Errorf("invalid runtime %q: must be \"local\" or \"docker\"", runtime)
	}

	if strings.TrimSpace(prompt) != "" {
		req.InitialMessage = &openhands.SendMessageRequest{
			Role: "user",
			Content: []openhands.TextContent{{
				Type: "text",
				Text: prompt,
			}},
			Run: true,
		}
	}
	return req, nil
}

func (m *Manager) runOpenHandsConversation(
	task *state.Task,
	capDef registry.CapabilityStatus,
	rp *runningProc,
	runCtx context.Context,
	startReq openhands.StartConversationRequest,
	convArg, workspace, proj, ownerPrincipal, profileID, profileName string,
	startTime time.Time,
) {
	defer func() {
		close(rp.done)
		rp.cancel()
		m.mu.Lock()
		delete(m.active, task.TaskID)
		m.mu.Unlock()
	}()

	convID := strings.TrimSpace(convArg)
	rp.mu.Lock()
	rp.convID = convID
	rp.mu.Unlock()

	res := m.openHandsResult(convID, workspace, profileID, profileName, "", startTime)
	res.Worktree = startReq.Worktree

	resumed := convID != ""
	if !resumed {
		info, err := m.ohClient.StartConversation(runCtx, startReq)
		if err != nil {
			m.finishOpenHandsStartError(task, capDef, res, rp, err, startTime, proj, ownerPrincipal)
			return
		}
		convID = strings.TrimSpace(info.ID)
		if convID == "" {
			m.finalizeOpenHands(task, capDef, "failed", res, "openhands returned no conversation id", startTime, proj, ownerPrincipal)
			return
		}
		res.ConversationID = convID
	} else if startReq.InitialMessage != nil {
		// Resume an existing conversation with a follow-up message.
		msg := openhands.SendMessageRequest{
			Role:    "user",
			Content: startReq.InitialMessage.Content,
			Run:     true,
		}
		if err := m.ohClient.SendMessage(runCtx, convID, msg); err != nil {
			m.finishOpenHandsStartError(task, capDef, res, rp, err, startTime, proj, ownerPrincipal)
			return
		}
	}

	var interruptOnce sync.Once
	interruptFn := func(ctx context.Context) {
		interruptOnce.Do(func() { m.interruptOpenHands(ctx, convID) })
	}

	rp.mu.Lock()
	rp.convID = convID
	rp.cancelFn = interruptFn
	wasAlreadyCancelled := rp.cancelled
	rp.mu.Unlock()
	res.ConversationID = convID
	_ = m.store.UpdateTaskWorker(task.TaskID, 0, convID)
	_ = m.store.UpsertSession(state.Session{
		ConversationID: convID,
		NodeID:         m.cfg.NodeID,
		ProjectID:      proj,
		Workspace:      workspace,
		Status:         "running",
		TaskID:         task.TaskID,
		OwnerPrincipal: ownerPrincipal,
	})
	_ = m.store.AppendTaskEvent(task.TaskID, "openhands_conversation", map[string]any{
		"conversation_id": convID,
		"resumed":         resumed,
	})
	if wasAlreadyCancelled {
		interruptFn(context.Background())
		m.finalizeOpenHands(task, capDef, "cancelled", res, "cancelled by operator", startTime, proj, ownerPrincipal)
		return
	}

	m.pollOpenHandsConversation(task, capDef, rp, runCtx, res, resumed, interruptFn, proj, ownerPrincipal, startTime)
}

func (m *Manager) pollOpenHandsConversation(
	task *state.Task,
	capDef registry.CapabilityStatus,
	rp *runningProc,
	runCtx context.Context,
	res openhandsResult,
	resumed bool,
	interruptFn func(context.Context),
	proj, ownerPrincipal string,
	startTime time.Time,
) {
	convID := res.ConversationID
	pollPeriod := m.cfg.OpenHands.PollIntervalDuration()
	ticker := time.NewTicker(pollPeriod)
	defer ticker.Stop()

	var lastStatus string
	var pollErrReported bool
	var sawActive bool
	staleFinishedPolls := 0

	for {
		if rp.isCancelled() {
			interruptFn(context.Background())
			res.ExecutionStatus = lastStatus
			m.finalizeOpenHands(task, capDef, "cancelled", res, "cancelled by operator", startTime, proj, ownerPrincipal)
			return
		}
		if runCtx.Err() != nil {
			interruptFn(context.Background())
			res.ExecutionStatus = lastStatus
			if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
				m.finalizeOpenHands(task, capDef, "timed_out", res, "openhands worker exceeded timeout", startTime, proj, ownerPrincipal)
			} else {
				m.finalizeOpenHands(task, capDef, "cancelled", res, "cancelled by operator", startTime, proj, ownerPrincipal)
			}
			return
		}

		pollCtx, cancel := context.WithTimeout(runCtx, 30*time.Second)
		info, err := m.ohClient.GetConversation(pollCtx, convID)
		cancel()

		if err != nil {
			var apiErr *openhands.APIError
			if errors.As(err, &apiErr) && apiErr.IsFatal() {
				m.finalizeOpenHands(task, capDef, "failed", res, err.Error(), startTime, proj, ownerPrincipal)
				return
			}
			// Transient network/5xx: retry until timeout; log first occurrence and recovery only.
			if !pollErrReported {
				pollErrReported = true
				_ = m.store.AppendTaskEvent(task.TaskID, "openhands_poll_error", map[string]any{
					"conversation_id": convID,
					"error":           err.Error(),
				})
			}
			select {
			case <-runCtx.Done():
			case <-ticker.C:
			}
			continue
		}
		if pollErrReported {
			pollErrReported = false
			_ = m.store.AppendTaskEvent(task.TaskID, "openhands_poll_error", map[string]any{
				"conversation_id": convID,
				"error":           "recovered",
			})
		}

		status := strings.ToLower(strings.TrimSpace(info.ExecutionStatus))
		if status != lastStatus {
			lastStatus = status
			_ = m.store.AppendTaskEvent(task.TaskID, "openhands_status", map[string]any{
				"conversation_id":  convID,
				"execution_status": status,
			})
		}

		switch status {
		case "finished":
			// Resume edge case: a resumed conversation may briefly still report the
			// previous terminal "finished" status before OpenHands flips it to active.
			if resumed && !sawActive {
				staleFinishedPolls++
				if staleFinishedPolls <= 3 {
					select {
					case <-runCtx.Done():
					case <-ticker.C:
					}
					continue
				}
			}
			res.ExecutionStatus = status
			finalCtx, finalCancel := context.WithTimeout(context.WithoutCancel(runCtx), 15*time.Second)
			res.ResponseText, _ = m.ohClient.GetFinalResponse(finalCtx, convID)
			finalCancel()
			m.finalizeOpenHands(task, capDef, "completed", res, "", startTime, proj, ownerPrincipal)
			return
		case "error", "stuck", "deleting":
			errText := "openhands conversation " + status
			fetchCtx, fetchCancel := context.WithTimeout(context.WithoutCancel(runCtx), 15*time.Second)
			if detail, lErr := m.ohClient.GetLastError(fetchCtx, convID); lErr == nil && strings.TrimSpace(detail) != "" {
				errText = detail
			}
			res.ExecutionStatus = status
			res.ResponseText, _ = m.ohClient.GetFinalResponse(fetchCtx, convID)
			fetchCancel()
			m.finalizeOpenHands(task, capDef, "failed", res, errText, startTime, proj, ownerPrincipal)
			return
		case "waiting_for_confirmation":
			res.ExecutionStatus = status
			m.finalizeOpenHands(task, capDef, "failed", res,
				fmt.Sprintf("openhands conversation waiting_for_confirmation (conversation_id=%s)", convID), startTime, proj, ownerPrincipal)
			return
		case "paused":
			res.ExecutionStatus = status
			if rp.isCancelled() {
				m.finalizeOpenHands(task, capDef, "cancelled", res, "cancelled by operator", startTime, proj, ownerPrincipal)
			} else {
				m.finalizeOpenHands(task, capDef, "failed", res, "openhands conversation paused externally", startTime, proj, ownerPrincipal)
			}
			return
		default:
			// idle, running, pending, or unknown: keep polling until timeout.
			sawActive = true
		}

		select {
		case <-runCtx.Done():
		case <-ticker.C:
		}
	}
}

func (m *Manager) runOpenHandsAutomation(
	task *state.Task,
	capDef registry.CapabilityStatus,
	rp *runningProc,
	runCtx context.Context,
	startTime time.Time,
	automationID, proj, ownerPrincipal string,
) {
	defer func() {
		close(rp.done)
		rp.cancel()
		m.mu.Lock()
		delete(m.active, task.TaskID)
		m.mu.Unlock()
	}()

	res := openhandsResult{
		Handler:      "openhands",
		Backend:      "openhands",
		AutomationID: automationID,
	}

	run, err := m.ohClient.DispatchAutomation(runCtx, automationID)
	if err != nil {
		m.finishOpenHandsStartError(task, capDef, res, rp, err, startTime, proj, ownerPrincipal)
		return
	}
	runID := strings.TrimSpace(run.ID)
	if runID == "" {
		m.finalizeOpenHands(task, capDef, "failed", res, "openhands dispatch returned no run id", startTime, proj, ownerPrincipal)
		return
	}
	res.RunID = runID
	res.RunStatus = strings.ToUpper(strings.TrimSpace(run.Status))

	var cancelOnce sync.Once
	cancelRunFn := func(ctx context.Context) {
		cancelOnce.Do(func() {
			cCtx, cCancel := context.WithTimeout(ctx, 5*time.Second)
			defer cCancel()
			_ = m.ohClient.CancelAutomationRun(cCtx, runID)
		})
	}

	rp.mu.Lock()
	rp.convID = runID
	rp.cancelFn = cancelRunFn
	wasAlreadyCancelled := rp.cancelled
	rp.mu.Unlock()

	_ = m.store.UpsertSession(state.Session{
		ConversationID: "auto:" + runID,
		NodeID:         m.cfg.NodeID,
		ProjectID:      proj,
		Status:         "running",
		TaskID:         task.TaskID,
		OwnerPrincipal: ownerPrincipal,
	})
	_ = m.store.AppendTaskEvent(task.TaskID, "openhands_run", map[string]any{
		"automation_id": automationID,
		"run_id":        runID,
		"status":        res.RunStatus,
	})
	if wasAlreadyCancelled {
		cancelRunFn(context.Background())
		m.finalizeOpenHands(task, capDef, "cancelled", res, "cancelled by operator", startTime, proj, ownerPrincipal)
		return
	}

	pollPeriod := m.cfg.OpenHands.PollIntervalDuration()
	ticker := time.NewTicker(pollPeriod)
	defer ticker.Stop()
	var lastStatus string
	var pollErrReported bool

	for {
		if rp.isCancelled() {
			cancelRunFn(context.Background())
			m.finalizeOpenHands(task, capDef, "cancelled", res, "cancelled by operator", startTime, proj, ownerPrincipal)
			return
		}
		if runCtx.Err() != nil {
			cancelRunFn(context.Background())
			if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
				m.finalizeOpenHands(task, capDef, "timed_out", res, "openhands worker exceeded timeout", startTime, proj, ownerPrincipal)
			} else {
				m.finalizeOpenHands(task, capDef, "cancelled", res, "cancelled by operator", startTime, proj, ownerPrincipal)
			}
			return
		}

		pollCtx, cancel := context.WithTimeout(runCtx, 30*time.Second)
		latest, err := m.ohClient.GetAutomationRun(pollCtx, automationID, runID)
		cancel()
		if err != nil {
			var apiErr *openhands.APIError
			if errors.As(err, &apiErr) && (apiErr.StatusCode == 401 || apiErr.StatusCode == 403) {
				m.finalizeOpenHands(task, capDef, "failed", res, err.Error(), startTime, proj, ownerPrincipal)
				return
			}
			if !pollErrReported {
				pollErrReported = true
				_ = m.store.AppendTaskEvent(task.TaskID, "openhands_poll_error", map[string]any{
					"automation_id": automationID,
					"run_id":        runID,
					"error":         err.Error(),
				})
			}
			select {
			case <-runCtx.Done():
			case <-ticker.C:
			}
			continue
		}
		if pollErrReported {
			pollErrReported = false
			_ = m.store.AppendTaskEvent(task.TaskID, "openhands_poll_error", map[string]any{
				"automation_id": automationID,
				"run_id":        runID,
				"error":         "recovered",
			})
		}

		status := strings.ToUpper(strings.TrimSpace(latest.Status))
		if status != lastStatus {
			lastStatus = status
			res.RunStatus = status
			_ = m.store.AppendTaskEvent(task.TaskID, "openhands_run_status", map[string]any{
				"automation_id": automationID,
				"run_id":        runID,
				"status":        status,
			})
		}

		switch status {
		case "COMPLETED", "SKIPPED":
			if errText := strings.TrimSpace(latest.ErrorDetail); errText != "" {
				m.finalizeOpenHands(task, capDef, "failed", res, errText, startTime, proj, ownerPrincipal)
			} else {
				m.finalizeOpenHands(task, capDef, "completed", res, "", startTime, proj, ownerPrincipal)
			}
			return
		case "FAILED":
			errText := strings.TrimSpace(latest.ErrorDetail)
			if errText == "" {
				errText = "automation run FAILED"
			}
			m.finalizeOpenHands(task, capDef, "failed", res, errText, startTime, proj, ownerPrincipal)
			return
		case "CANCELLED":
			errText := strings.TrimSpace(latest.ErrorDetail)
			if errText == "" {
				errText = "automation run CANCELLED"
			}
			m.finalizeOpenHands(task, capDef, "cancelled", res, errText, startTime, proj, ownerPrincipal)
			return
		default:
			// PENDING, RUNNING, or unknown: keep polling.
		}

		select {
		case <-runCtx.Done():
		case <-ticker.C:
		}
	}
}

// finishOpenHandsStartError finalizes a start-phase failure, mapping operator
// cancellation (or deadline expiry) to cancelled/timed_out instead of failed.
func (m *Manager) finishOpenHandsStartError(task *state.Task, capDef registry.CapabilityStatus, res openhandsResult, rp *runningProc, err error, startTime time.Time, proj, ownerPrincipal string) {
	switch {
	case rp.isCancelled():
		m.finalizeOpenHands(task, capDef, "cancelled", res, "cancelled by operator", startTime, proj, ownerPrincipal)
	case errors.Is(err, context.DeadlineExceeded):
		m.finalizeOpenHands(task, capDef, "timed_out", res, "openhands worker exceeded timeout", startTime, proj, ownerPrincipal)
	case errors.Is(err, context.Canceled):
		// runCtx cancelled without a prior Cancel call: treat as cancelled to
		// avoid racing the shutdown path into a misleading "failed".
		m.finalizeOpenHands(task, capDef, "cancelled", res, "cancelled before completion", startTime, proj, ownerPrincipal)
	default:
		m.finalizeOpenHands(task, capDef, "failed", res, err.Error(), startTime, proj, ownerPrincipal)
	}
}

func (m *Manager) interruptOpenHands(ctx context.Context, convID string) {
	if strings.TrimSpace(convID) == "" || m.ohClient == nil {
		return
	}
	interruptCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_ = m.ohClient.InterruptConversation(interruptCtx, convID)
}

func (m *Manager) openHandsResult(convID, workspace, profileID, profileName, execStatus string, startTime time.Time) openhandsResult {
	return openhandsResult{
		Handler:          "openhands",
		Backend:          "openhands",
		ConversationID:   convID,
		ExecutionStatus:  execStatus,
		AgentProfileID:   profileID,
		AgentProfileName: profileName,
		Workspace:        workspace,
		ElapsedSec:       int(time.Since(startTime).Seconds()),
	}
}

type openhandsResult struct {
	Handler          string `json:"handler"`
	Backend          string `json:"backend"`
	ConversationID   string `json:"conversation_id,omitempty"`
	ExecutionStatus  string `json:"execution_status,omitempty"`
	AgentProfileID   string `json:"agent_profile_id,omitempty"`
	AgentProfileName string `json:"agent_profile_name,omitempty"`
	Workspace        string `json:"workspace,omitempty"`
	Worktree         bool   `json:"worktree,omitempty"`
	ResponseText     string `json:"response_text,omitempty"`
	AutomationID     string `json:"automation_id,omitempty"`
	RunID            string `json:"run_id,omitempty"`
	RunStatus        string `json:"run_status,omitempty"`
	ElapsedSec       int    `json:"elapsed_sec"`
}

func (m *Manager) finalizeOpenHands(task *state.Task, capDef registry.CapabilityStatus, finalStatus string, res openhandsResult, errText string, startTime time.Time, proj, ownerPrincipal string) {
	res.ElapsedSec = int(time.Since(startTime).Seconds())
	_ = m.store.SetTaskResult(task.TaskID, finalStatus, res, errText)
	payload := map[string]any{
		"handler":         "openhands",
		"conversation_id": res.ConversationID,
		"status":          finalStatus,
	}
	if res.RunID != "" {
		payload["run_id"] = res.RunID
	}
	if errText != "" {
		payload["error"] = errText
	}
	_ = m.store.AppendTaskEvent(task.TaskID, finalStatus, payload)
	sessID := res.ConversationID
	if sessID == "" && res.RunID != "" {
		sessID = "auto:" + res.RunID
	}
	if sessID != "" {
		_ = m.store.UpsertSession(state.Session{
			ConversationID: sessID,
			NodeID:         m.cfg.NodeID,
			ProjectID:      proj,
			Workspace:      res.Workspace,
			Status:         finalStatus,
			TaskID:         task.TaskID,
			OwnerPrincipal: ownerPrincipal,
		})
	}
}

func boolPtr(v bool) *bool { return &v }

func nonNegativeIntFromMap(m map[string]any, key string) (int, error) {
	v, ok := m[key]
	if !ok {
		return 0, nil
	}
	switch n := v.(type) {
	case float64:
		if n < 0 || n != float64(int(n)) {
			return 0, fmt.Errorf("context.%s must be a non-negative integer", key)
		}
		return int(n), nil
	case string:
		s := strings.TrimSpace(n)
		if s == "" {
			return 0, nil
		}
		var parsed int
		if _, err := fmt.Sscanf(s, "%d", &parsed); err != nil || parsed < 0 || fmt.Sprintf("%d", parsed) != s {
			return 0, fmt.Errorf("context.%s must be a non-negative integer", key)
		}
		return parsed, nil
	}
	return 0, fmt.Errorf("context.%s must be a non-negative integer", key)
}

func nonNegativeFloatFromMap(m map[string]any, key string) (float64, error) {
	v, ok := m[key]
	if !ok {
		return 0, nil
	}
	switch n := v.(type) {
	case float64:
		if n < 0 {
			return 0, fmt.Errorf("context.%s must be non-negative", key)
		}
		return n, nil
	}
	return 0, fmt.Errorf("context.%s must be non-negative", key)
}

// validateAutomationID rejects empty or path-unsafe automation identifiers.
func validateAutomationID(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("context.automation_id is required for openhands.automation")
	}
	if strings.ContainsRune(id, 0) || strings.Contains(id, "..") || strings.ContainsAny(id, "/\\\n\r ?#&%") {
		return fmt.Errorf("invalid automation_id %q", id)
	}
	if len(id) > 200 {
		return errors.New("automation_id too long")
	}
	return nil
}
