package profiler

import (
	"bufio"
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var (
	reConvIDField = regexp.MustCompile(`"conversationId"\s*:\s*"([^"]+)"`)
	reBrainLogURI = regexp.MustCompile(`/brain/([^/"\s]+)/\.system_generated/logs/transcript\.jsonl`)
)

// BrainDirFromSummariesDB derives the Antigravity brain directory from agy_summaries_db.
// If summariesDB is empty, it falls back to ~/.gemini/antigravity-cli/brain.
func BrainDirFromSummariesDB(summariesDB string) string {
	s := strings.TrimSpace(summariesDB)
	if s != "" {
		return filepath.Join(filepath.Dir(s), "brain")
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, ".gemini", "antigravity-cli", "brain")
}

// ValidateConversationID strictly validates a conversation ID as a single safe path segment
// (UUID or alphanumeric/hyphen/underscore/dot token without traversal or separators).
func ValidateConversationID(convID string) error {
	if convID == "" || convID != strings.TrimSpace(convID) {
		return fmt.Errorf("%w: empty or padded conversation_id", ErrInvalidConversationID)
	}
	if len(convID) > 128 {
		return fmt.Errorf("%w: exceeds max length", ErrInvalidConversationID)
	}
	if convID == "." || convID == ".." || strings.Contains(convID, "..") {
		return fmt.Errorf("%w: path traversal not allowed", ErrInvalidConversationID)
	}
	if strings.ContainsRune(convID, 0) || strings.ContainsAny(convID, "/\\") {
		return fmt.Errorf("%w: path separators not allowed", ErrInvalidConversationID)
	}
	first := convID[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || (first >= '0' && first <= '9')) {
		return fmt.Errorf("%w: must start with alphanumeric character", ErrInvalidConversationID)
	}
	for i := 0; i < len(convID); i++ {
		c := convID[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return fmt.Errorf("%w: disallowed character %q", ErrInvalidConversationID, c)
		}
	}
	if filepath.Base(convID) != convID || filepath.Clean(convID) != convID {
		return fmt.Errorf("%w: not a clean single path segment", ErrInvalidConversationID)
	}
	return nil
}

// TranscriptPath validates convID and resolves <brainDir>/<convID>/.system_generated/logs/transcript.jsonl.
func TranscriptPath(brainDir, convID string) (string, error) {
	if err := ValidateConversationID(convID); err != nil {
		return "", err
	}
	cleanBrain := filepath.Clean(strings.TrimSpace(brainDir))
	if cleanBrain == "" || cleanBrain == "." {
		return "", fmt.Errorf("%w: empty brain directory", ErrTranscriptNotFound)
	}
	convDir := filepath.Join(cleanBrain, convID)
	if filepath.Dir(convDir) != cleanBrain || filepath.Base(convDir) != convID {
		return "", fmt.Errorf("%w: resolved path escapes brain directory", ErrInvalidConversationID)
	}
	return filepath.Join(convDir, ".system_generated", "logs", "transcript.jsonl"), nil
}

// NormalizeSort validates and normalizes the leaderboard sort key.
func NormalizeSort(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "uncached", nil
	}
	switch s {
	case "uncached", "total", "output":
		return s, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidSort, raw)
	}
}

type rawToolCall struct {
	Name string          `json:"name"`
	Args json.RawMessage `json:"args"`
}

type rawStep struct {
	StepIndex       *int            `json:"step_index"`
	Source          string          `json:"source"`
	Type            string          `json:"type"`
	Model           string          `json:"model"`
	CreatedAt       string          `json:"created_at"`
	InputTokens     int64           `json:"input_tokens"`
	CacheReadTokens int64           `json:"cache_read_tokens"`
	OutputTokens    int64           `json:"output_tokens"`
	Content         json.RawMessage `json:"content"`
	Thinking        string          `json:"thinking"`
	Status          string          `json:"status"`
	ToolCalls       []rawToolCall   `json:"tool_calls"`
	TruncatedFields json.RawMessage `json:"truncated_fields"`
}

type pendingGeneric struct {
	stepIndex int
	text      string
	byteLen   int
	truncated bool
}

type repeatedReadAcc struct {
	path        string
	count       int
	totalBytes  int
	stepIndices []int
}

// ProfileSession profiles a single conversation transcript and optionally rolls up child subagents.
func ProfileSession(brainDir, convID string, opts ProfileOptions) (*SessionProfile, error) {
	if err := ValidateConversationID(convID); err != nil {
		return nil, err
	}
	meta := mergeMetadata(opts.Metadata, opts.SummariesDB)
	prof, err := profileSingle(brainDir, convID, opts.MaxLineBytes, meta)
	if err != nil {
		return nil, err
	}

	if opts.IncludeSubagents && len(prof.SubagentIDs) > 0 {
		maxDepth := opts.MaxSubagentDepth
		if maxDepth <= 0 {
			maxDepth = DefaultMaxSubagentDepth
		}
		visited := map[string]bool{convID: true}
		var children []SubagentSummary
		var walk func(parentID string, ids []string, depth int)
		walk = func(parentID string, ids []string, depth int) {
			if depth > maxDepth {
				return
			}
			for _, cid := range ids {
				if visited[cid] {
					continue
				}
				visited[cid] = true
				childProf, cErr := profileSingle(brainDir, cid, opts.MaxLineBytes, meta)
				if cErr != nil {
					m := meta[cid]
					children = append(children, SubagentSummary{
						ConversationID: cid,
						ParentID:       parentID,
						Title:          m.Title,
						Depth:          depth,
						Missing:        true,
					})
					continue
				}
				children = append(children, SubagentSummary{
					ConversationID: cid,
					ParentID:       parentID,
					Title:          childProf.Title,
					Depth:          depth,
					Models:         modelNamesFromStats(childProf.Models),
					Totals:         childProf.Totals,
				})
				if len(childProf.SubagentIDs) > 0 && depth < maxDepth {
					walk(cid, childProf.SubagentIDs, depth+1)
				}
			}
		}
		walk(convID, prof.SubagentIDs, 1)
		prof.Subagents = children
		prof.Rollup = computeRollup(prof.Totals, children)
	}
	return prof, nil
}

// Leaderboard scans all valid conversation directories in brainDir and returns the top sessions.
func Leaderboard(brainDir string, opts LeaderboardOptions) (*LeaderboardResult, error) {
	sortBy, err := NormalizeSort(opts.Sort)
	if err != nil {
		return nil, err
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = DefaultLeaderboardLimit
	}
	if limit > MaxLeaderboardLimit {
		limit = MaxLeaderboardLimit
	}

	meta := mergeMetadata(opts.Metadata, opts.SummariesDB)
	cleanBrain := filepath.Clean(strings.TrimSpace(brainDir))
	entries, err := os.ReadDir(cleanBrain)
	if err != nil {
		if os.IsNotExist(err) {
			return &LeaderboardResult{
				Sort:          sortBy,
				Limit:         limit,
				TotalSessions: 0,
				Sessions:      []SessionSummary{},
			}, nil
		}
		return nil, err
	}

	summaries := make([]SessionSummary, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		cid := entry.Name()
		if ValidateConversationID(cid) != nil {
			continue
		}
		prof, pErr := profileSingle(cleanBrain, cid, opts.MaxLineBytes, meta)
		if pErr != nil {
			continue
		}
		summaries = append(summaries, SessionSummary{
			ConversationID:      prof.ConversationID,
			Title:               prof.Title,
			Workspace:           prof.Workspace,
			Models:              modelNamesFromStats(prof.Models),
			Steps:               prof.Totals.Steps,
			PlannerTurns:        prof.Totals.PlannerTurns,
			Checkpoints:         prof.Totals.Checkpoints,
			UncachedInputTokens: prof.Totals.UncachedInputTokens,
			CacheReadTokens:     prof.Totals.CacheReadTokens,
			TotalPromptTokens:   prof.Totals.TotalPromptTokens,
			OutputTokens:        prof.Totals.OutputTokens,
			CacheHitPct:         prof.Totals.CacheHitPct,
			PeakContextTokens:   prof.Totals.PeakContextTokens,
			TranscriptBytes:     prof.Totals.TranscriptBytes,
			FirstTS:             prof.Totals.FirstTS,
			LastTS:              prof.Totals.LastTS,
			SubagentCount:       len(prof.SubagentIDs),
		})
	}

	sort.Slice(summaries, func(i, j int) bool {
		a, b := summaries[i], summaries[j]
		var va, vb int64
		switch sortBy {
		case "total":
			va, vb = a.TotalPromptTokens, b.TotalPromptTokens
		case "output":
			va, vb = a.OutputTokens, b.OutputTokens
		default: // "uncached"
			va, vb = a.UncachedInputTokens, b.UncachedInputTokens
		}
		if va != vb {
			return va > vb
		}
		if a.TotalPromptTokens != b.TotalPromptTokens {
			return a.TotalPromptTokens > b.TotalPromptTokens
		}
		if a.OutputTokens != b.OutputTokens {
			return a.OutputTokens > b.OutputTokens
		}
		return a.ConversationID < b.ConversationID
	})

	totalSessions := len(summaries)
	if len(summaries) > limit {
		summaries = summaries[:limit]
	}
	return &LeaderboardResult{
		Sort:          sortBy,
		Limit:         limit,
		TotalSessions: totalSessions,
		Sessions:      summaries,
	}, nil
}

func profileSingle(brainDir, convID string, maxLineBytes int64, meta map[string]SessionMeta) (*SessionProfile, error) {
	path, err := TranscriptPath(brainDir, convID)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s", ErrTranscriptNotFound, convID)
		}
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%w: %s", ErrTranscriptNotFound, convID)
	}

	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s", ErrTranscriptNotFound, convID)
		}
		return nil, err
	}
	defer f.Close()

	if maxLineBytes <= 0 {
		maxLineBytes = DefaultMaxLineBytes
	}

	prof := &SessionProfile{
		ConversationID:  convID,
		Title:           meta[convID].Title,
		Workspace:       meta[convID].Workspace,
		Models:          []ModelStats{},
		Timeline:        []TurnPoint{},
		TopToolOutputs:  []Hotspot{},
		TopMessages:     []Hotspot{},
		RepeatedReads:   []RepeatedRead{},
		CacheMissSpikes: []CacheMissSpike{},
		Hints:           []Hint{},
	}
	prof.Totals.TranscriptBytes = info.Size()

	modelAcc := make(map[string]*ModelStats)
	readAcc := make(map[string]*repeatedReadAcc)
	subagentSeen := make(map[string]bool)
	var subagentIDs []string
	var toolHotspots []Hotspot
	var msgHotspots []Hotspot

	var pendingCalls []rawToolCall
	var pendingGenerics []pendingGeneric

	flushPending := func() {
		if len(pendingGenerics) == 0 {
			pendingCalls = nil
			return
		}
		for i, g := range pendingGenerics {
			toolName := "unknown"
			target := ""
			var matchedCall *rawToolCall
			if i < len(pendingCalls) {
				matchedCall = &pendingCalls[i]
				if strings.TrimSpace(matchedCall.Name) != "" {
					toolName = strings.TrimSpace(matchedCall.Name)
				}
				target = extractToolTarget(matchedCall.Args)
			}

			if matchedCall != nil && isFileReadTool(toolName) {
				if p := extractFilePathArg(matchedCall.Args); p != "" {
					if acc, ok := readAcc[p]; ok {
						acc.totalBytes += g.byteLen
					}
				}
			}

			if g.byteLen > 0 {
				toolHotspots = append(toolHotspots, Hotspot{
					StepIndex: g.stepIndex,
					Kind:      "tool_output",
					ToolName:  toolName,
					Target:    target,
					Bytes:     g.byteLen,
					EstTokens: g.byteLen / 4,
					Truncated: g.truncated,
				})
			}

			isSubagentCall := matchedCall != nil && strings.EqualFold(strings.TrimSpace(matchedCall.Name), "invoke_subagent")
			if isSubagentCall || strings.Contains(g.text, `"conversationId"`) || strings.Contains(g.text, ".system_generated/logs/transcript.jsonl") {
				for _, cid := range extractSubagentIDs(g.text) {
					if cid == convID || subagentSeen[cid] {
						continue
					}
					subagentSeen[cid] = true
					subagentIDs = append(subagentIDs, cid)
				}
			}
		}
		pendingCalls = nil
		pendingGenerics = nil
	}

	reader := bufio.NewReaderSize(f, 256*1024)
	var (
		lineNum            int
		hasPrevPlanner     bool
		prevPlannerContext int64
		justCheckpointed   bool
		turnCounter        int
	)

	for {
		line, overLimit, readErr := readLineCapped(reader, maxLineBytes)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, readErr
		}
		if overLimit {
			prof.Totals.MalformedLines++
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}

		var step rawStep
		if err := json.Unmarshal(trimmed, &step); err != nil {
			prof.Totals.MalformedLines++
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}

		stepIdx := lineNum
		if step.StepIndex != nil {
			stepIdx = *step.StepIndex
		}
		lineNum++
		prof.Totals.Steps++

		if ts := strings.TrimSpace(step.CreatedAt); ts != "" {
			if prof.Totals.FirstTS == "" {
				prof.Totals.FirstTS = ts
			}
			prof.Totals.LastTS = ts
		}

		stepType := strings.ToUpper(strings.TrimSpace(step.Type))
		switch stepType {
		case "PLANNER_RESPONSE":
			flushPending()
			prof.Totals.PlannerTurns++
			turnCounter++

			totalCtx := step.InputTokens + step.CacheReadTokens
			prof.Totals.UncachedInputTokens += step.InputTokens
			prof.Totals.CacheReadTokens += step.CacheReadTokens
			prof.Totals.OutputTokens += step.OutputTokens
			if totalCtx > prof.Totals.PeakContextTokens {
				prof.Totals.PeakContextTokens = totalCtx
			}

			modelKey := strings.TrimSpace(step.Model)
			if modelKey == "" {
				modelKey = "(unknown)"
			}
			ms := modelAcc[modelKey]
			if ms == nil {
				ms = &ModelStats{Model: modelKey}
				modelAcc[modelKey] = ms
			}
			ms.Turns++
			ms.UncachedInputTokens += step.InputTokens
			ms.CacheReadTokens += step.CacheReadTokens
			ms.OutputTokens += step.OutputTokens

			var delta int64
			if hasPrevPlanner {
				delta = totalCtx - prevPlannerContext
			}

			toolNames := make([]string, 0, len(step.ToolCalls))
			for _, tc := range step.ToolCalls {
				name := strings.TrimSpace(tc.Name)
				if name != "" {
					toolNames = append(toolNames, name)
				}
				if isFileReadTool(name) {
					if p := extractFilePathArg(tc.Args); p != "" {
						acc := readAcc[p]
						if acc == nil {
							acc = &repeatedReadAcc{path: p}
							readAcc[p] = acc
						}
						acc.count++
						acc.stepIndices = append(acc.stepIndices, stepIdx)
					}
				}
			}

			prof.Timeline = append(prof.Timeline, TurnPoint{
				Turn:                turnCounter,
				StepIndex:           stepIdx,
				Timestamp:           step.CreatedAt,
				Type:                stepType,
				Model:               modelKey,
				UncachedInputTokens: step.InputTokens,
				CacheReadTokens:     step.CacheReadTokens,
				TotalContextTokens:  totalCtx,
				ContextDelta:        delta,
				OutputTokens:        step.OutputTokens,
				ToolNames:           toolNames,
				IsCheckpoint:        false,
			})

			if prof.Totals.PlannerTurns > 1 && step.CacheReadTokens == 0 && step.InputTokens >= 10000 {
				prof.CacheMissSpikes = append(prof.CacheMissSpikes, CacheMissSpike{
					Turn:            prof.Totals.PlannerTurns,
					StepIndex:       stepIdx,
					Timestamp:       step.CreatedAt,
					Model:           modelKey,
					InputTokens:     step.InputTokens,
					OutputTokens:    step.OutputTokens,
					AfterCheckpoint: justCheckpointed,
				})
			}

			prevPlannerContext = totalCtx
			hasPrevPlanner = true
			justCheckpointed = false

			if len(step.ToolCalls) > 0 {
				pendingCalls = append([]rawToolCall(nil), step.ToolCalls...)
			}

		case "CHECKPOINT":
			flushPending()
			prof.Totals.Checkpoints++
			turnCounter++
			justCheckpointed = true

			totalCtx := step.InputTokens + step.CacheReadTokens
			prof.Totals.UncachedInputTokens += step.InputTokens
			prof.Totals.CacheReadTokens += step.CacheReadTokens
			prof.Totals.OutputTokens += step.OutputTokens
			if totalCtx > prof.Totals.PeakContextTokens {
				prof.Totals.PeakContextTokens = totalCtx
			}

			if step.InputTokens > 0 || step.CacheReadTokens > 0 || step.OutputTokens > 0 {
				modelKey := strings.TrimSpace(step.Model)
				if modelKey == "" {
					modelKey = "(checkpoint)"
				}
				ms := modelAcc[modelKey]
				if ms == nil {
					ms = &ModelStats{Model: modelKey}
					modelAcc[modelKey] = ms
				}
				ms.Turns++
				ms.UncachedInputTokens += step.InputTokens
				ms.CacheReadTokens += step.CacheReadTokens
				ms.OutputTokens += step.OutputTokens
			}

			var delta int64
			if hasPrevPlanner {
				delta = totalCtx - prevPlannerContext
			}
			prof.Timeline = append(prof.Timeline, TurnPoint{
				Turn:                turnCounter,
				StepIndex:           stepIdx,
				Timestamp:           step.CreatedAt,
				Type:                stepType,
				Model:               strings.TrimSpace(step.Model),
				UncachedInputTokens: step.InputTokens,
				CacheReadTokens:     step.CacheReadTokens,
				TotalContextTokens:  totalCtx,
				ContextDelta:        delta,
				OutputTokens:        step.OutputTokens,
				IsCheckpoint:        true,
			})

		case "GENERIC":
			text, byteLen := extractContentText(step.Content)
			pendingGenerics = append(pendingGenerics, pendingGeneric{
				stepIndex: stepIdx,
				text:      text,
				byteLen:   byteLen,
				truncated: hasTruncatedFields(step.TruncatedFields),
			})

		case "USER_INPUT", "SYSTEM_MESSAGE":
			flushPending()
			text, byteLen := extractContentText(step.Content)
			if byteLen > 0 {
				kind := "user_input"
				if stepType == "SYSTEM_MESSAGE" {
					kind = "system_message"
				}
				msgHotspots = append(msgHotspots, Hotspot{
					StepIndex: stepIdx,
					Kind:      kind,
					ToolName:  stepType,
					Target:    compactSnippet(text, 100),
					Bytes:     byteLen,
					EstTokens: byteLen / 4,
					Truncated: hasTruncatedFields(step.TruncatedFields),
				})
			}

		default:
			// Other types (e.g. ERROR_MESSAGE): flush pending tool responses if any non-GENERIC step arrives
			flushPending()
			if step.InputTokens > 0 || step.CacheReadTokens > 0 || step.OutputTokens > 0 {
				totalCtx := step.InputTokens + step.CacheReadTokens
				prof.Totals.UncachedInputTokens += step.InputTokens
				prof.Totals.CacheReadTokens += step.CacheReadTokens
				prof.Totals.OutputTokens += step.OutputTokens
				if totalCtx > prof.Totals.PeakContextTokens {
					prof.Totals.PeakContextTokens = totalCtx
				}
			}
		}

		if errors.Is(readErr, io.EOF) {
			break
		}
	}
	flushPending()

	prof.Totals.TotalPromptTokens = prof.Totals.UncachedInputTokens + prof.Totals.CacheReadTokens
	prof.Totals.CacheHitPct = calcPct(prof.Totals.CacheReadTokens, prof.Totals.TotalPromptTokens)

	models := make([]ModelStats, 0, len(modelAcc))
	for _, ms := range modelAcc {
		ms.TotalPromptTokens = ms.UncachedInputTokens + ms.CacheReadTokens
		ms.CacheHitPct = calcPct(ms.CacheReadTokens, ms.TotalPromptTokens)
		models = append(models, *ms)
	}
	sort.Slice(models, func(i, j int) bool {
		if models[i].TotalPromptTokens != models[j].TotalPromptTokens {
			return models[i].TotalPromptTokens > models[j].TotalPromptTokens
		}
		return models[i].Model < models[j].Model
	})
	prof.Models = models

	sort.Slice(toolHotspots, func(i, j int) bool {
		if toolHotspots[i].Bytes != toolHotspots[j].Bytes {
			return toolHotspots[i].Bytes > toolHotspots[j].Bytes
		}
		return toolHotspots[i].StepIndex < toolHotspots[j].StepIndex
	})
	if len(toolHotspots) > MaxTopToolOutputs {
		toolHotspots = toolHotspots[:MaxTopToolOutputs]
	}
	prof.TopToolOutputs = toolHotspots

	sort.Slice(msgHotspots, func(i, j int) bool {
		if msgHotspots[i].Bytes != msgHotspots[j].Bytes {
			return msgHotspots[i].Bytes > msgHotspots[j].Bytes
		}
		return msgHotspots[i].StepIndex < msgHotspots[j].StepIndex
	})
	if len(msgHotspots) > MaxTopMessages {
		msgHotspots = msgHotspots[:MaxTopMessages]
	}
	prof.TopMessages = msgHotspots

	repeated := make([]RepeatedRead, 0)
	for _, acc := range readAcc {
		if acc.count >= 2 {
			repeated = append(repeated, RepeatedRead{
				Path:        acc.path,
				Count:       acc.count,
				TotalBytes:  acc.totalBytes,
				EstTokens:   acc.totalBytes / 4,
				StepIndices: acc.stepIndices,
			})
		}
	}
	sort.Slice(repeated, func(i, j int) bool {
		if repeated[i].Count != repeated[j].Count {
			return repeated[i].Count > repeated[j].Count
		}
		if repeated[i].TotalBytes != repeated[j].TotalBytes {
			return repeated[i].TotalBytes > repeated[j].TotalBytes
		}
		return repeated[i].Path < repeated[j].Path
	})
	prof.RepeatedReads = repeated
	prof.SubagentIDs = subagentIDs
	prof.Hints = deriveHints(prof)
	return prof, nil
}

func readLineCapped(r *bufio.Reader, maxBytes int64) ([]byte, bool, error) {
	var buf []byte
	over := false
	for {
		frag, err := r.ReadSlice('\n')
		if !over {
			if int64(len(buf))+int64(len(frag)) > maxBytes {
				over = true
				buf = nil
			} else {
				buf = append(buf, frag...)
			}
		}
		if err == nil {
			return buf, over, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return buf, over, err
	}
}

func extractContentText(raw json.RawMessage) (string, int) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", 0
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		return s, len(s)
	}
	return string(trimmed), len(trimmed)
}

func hasTruncatedFields(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false
	}
	var arr []any
	if err := json.Unmarshal(trimmed, &arr); err == nil {
		return len(arr) > 0
	}
	var obj map[string]any
	if err := json.Unmarshal(trimmed, &obj); err == nil {
		return len(obj) > 0
	}
	return false
}

func extractToolTarget(rawArgs json.RawMessage) string {
	trimmed := bytes.TrimSpace(rawArgs)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	var args map[string]any
	if err := json.Unmarshal(trimmed, &args); err != nil || len(args) == 0 {
		return ""
	}
	priorityKeys := []string{
		"Path", "path", "AbsolutePath", "FilePath", "file_path", "TargetFile", "DirectoryPath", "SearchPath",
		"toolSummary", "ToolSummary", "ToolName", "toolName",
		"Role", "TypeName", "Recipient", "CommandLine", "command", "Query", "query", "Url", "url", "Description",
	}
	for _, k := range priorityKeys {
		if v, ok := args[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return compactSnippet(s, 120)
			}
		}
	}
	return ""
}

func extractFilePathArg(rawArgs json.RawMessage) string {
	trimmed := bytes.TrimSpace(rawArgs)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	var args map[string]any
	if err := json.Unmarshal(trimmed, &args); err != nil || len(args) == 0 {
		return ""
	}
	for _, k := range []string{"Path", "path", "AbsolutePath", "FilePath", "file_path", "TargetFile"} {
		if v, ok := args[k]; ok {
			if s, ok := v.(string); ok {
				s = strings.TrimSpace(s)
				if s != "" {
					return s
				}
			}
		}
	}
	return ""
}

func isFileReadTool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "read_file", "view_file", "filesystem.read", "read":
		return true
	default:
		return false
	}
}

func extractSubagentIDs(text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	add := func(cand string) {
		cand = strings.TrimSpace(cand)
		if cand == "" || seen[cand] {
			return
		}
		if ValidateConversationID(cand) != nil {
			return
		}
		seen[cand] = true
		out = append(out, cand)
	}

	var obj map[string]any
	if err := json.Unmarshal([]byte(text), &obj); err == nil {
		if v, ok := obj["conversationId"].(string); ok {
			add(v)
		}
		if v, ok := obj["conversation_id"].(string); ok {
			add(v)
		}
		if v, ok := obj["logAbsoluteUri"].(string); ok {
			for _, m := range reBrainLogURI.FindAllStringSubmatch(v, -1) {
				if len(m) > 1 {
					add(m[1])
				}
			}
		}
	}

	for _, m := range reConvIDField.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			add(m[1])
		}
	}
	for _, m := range reBrainLogURI.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			add(m[1])
		}
	}
	return out
}

func compactSnippet(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = strings.Join(strings.Fields(s), " ")
	runes := []rune(s)
	if len(runes) > maxLen {
		return string(runes[:maxLen-1]) + "…"
	}
	return s
}

func calcPct(part, total int64) float64 {
	if total <= 0 || part <= 0 {
		return 0
	}
	return math.Round(float64(part)*1000.0/float64(total)) / 10.0
}

func modelNamesFromStats(models []ModelStats) []string {
	out := make([]string, 0, len(models))
	for _, m := range models {
		if m.Model == "" || m.Model == "(checkpoint)" {
			continue
		}
		out = append(out, m.Model)
	}
	return out
}

func computeRollup(root Totals, children []SubagentSummary) *RollupTotals {
	r := &RollupTotals{
		SessionCount:        1,
		Steps:               root.Steps,
		PlannerTurns:        root.PlannerTurns,
		Checkpoints:         root.Checkpoints,
		UncachedInputTokens: root.UncachedInputTokens,
		CacheReadTokens:     root.CacheReadTokens,
		TotalPromptTokens:   root.TotalPromptTokens,
		OutputTokens:        root.OutputTokens,
		PeakContextTokens:   root.PeakContextTokens,
		TranscriptBytes:     root.TranscriptBytes,
	}
	for _, c := range children {
		if c.Missing {
			r.MissingSubagents++
			continue
		}
		r.SessionCount++
		r.Steps += c.Totals.Steps
		r.PlannerTurns += c.Totals.PlannerTurns
		r.Checkpoints += c.Totals.Checkpoints
		r.UncachedInputTokens += c.Totals.UncachedInputTokens
		r.CacheReadTokens += c.Totals.CacheReadTokens
		r.OutputTokens += c.Totals.OutputTokens
		r.TranscriptBytes += c.Totals.TranscriptBytes
		if c.Totals.PeakContextTokens > r.PeakContextTokens {
			r.PeakContextTokens = c.Totals.PeakContextTokens
		}
	}
	r.TotalPromptTokens = r.UncachedInputTokens + r.CacheReadTokens
	r.CacheHitPct = calcPct(r.CacheReadTokens, r.TotalPromptTokens)
	return r
}

func isHeavyModelName(model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "" || strings.Contains(m, "flash") || strings.Contains(m, "lite") || strings.Contains(m, "haiku") {
		return false
	}
	for _, kw := range []string{"pro", "opus", "ultra", "high", "neon", "max"} {
		if strings.Contains(m, kw) {
			return true
		}
	}
	return false
}

func deriveHints(p *SessionProfile) []Hint {
	hints := make([]Hint, 0, 6)

	if p.Totals.PeakContextTokens >= 100000 && p.Totals.Checkpoints == 0 {
		hints = append(hints, Hint{
			Severity: "warn",
			Code:     "high_context_no_compact",
			Message:  fmt.Sprintf("Peak context reached %d tokens with 0 checkpoints; run /compact earlier to cap per-turn prompt growth.", p.Totals.PeakContextTokens),
		})
	}
	if p.Totals.PlannerTurns >= 3 && p.Totals.TotalPromptTokens >= 20000 && p.Totals.CacheHitPct < 50.0 {
		hints = append(hints, Hint{
			Severity: "warn",
			Code:     "low_cache_hit",
			Message:  fmt.Sprintf("Low cache hit rate (%.1f%% across %d turns); avoid mid-session tool/prompt churn or long idle gaps that drop prompt cache.", p.Totals.CacheHitPct, p.Totals.PlannerTurns),
		})
	}
	if len(p.CacheMissSpikes) > 0 {
		hints = append(hints, Hint{
			Severity: "warn",
			Code:     "cache_miss_spikes",
			Message:  fmt.Sprintf("Detected %d post-turn-1 cache-miss spike(s) with >=10k uncached input tokens; check for cache TTL expiry or model switching.", len(p.CacheMissSpikes)),
		})
	}
	if len(p.RepeatedReads) > 0 {
		top := p.RepeatedReads[0]
		hints = append(hints, Hint{
			Severity: "info",
			Code:     "repeated_file_reads",
			Message:  fmt.Sprintf("Repeatedly read %d file(s) (most repeated: %s x%d); batch reads or narrow line ranges to avoid redundant context.", len(p.RepeatedReads), top.Path, top.Count),
		})
	}
	if len(p.TopToolOutputs) > 0 && p.TopToolOutputs[0].Bytes >= 32768 {
		top := p.TopToolOutputs[0]
		hints = append(hints, Hint{
			Severity: "info",
			Code:     "oversized_tool_output",
			Message:  fmt.Sprintf("Largest tool output was %d bytes (~%d est tokens) from %s; filter command/search outputs or read bounded line ranges.", top.Bytes, top.EstTokens, top.ToolName),
		})
	}
	for _, m := range p.Models {
		if isHeavyModelName(m.Model) && (m.Turns >= 15 || (m.Turns >= 10 && m.TotalPromptTokens >= 500000)) {
			hints = append(hints, Hint{
				Severity: "info",
				Code:     "heavy_model_many_turns",
				Message:  fmt.Sprintf("Heavy model %s ran for %d turns (%d prompt tokens); consider delegating routine reads/exploration to a flash subagent.", m.Model, m.Turns, m.TotalPromptTokens),
			})
			break
		}
	}
	return hints
}

func mergeMetadata(explicit map[string]SessionMeta, summariesDB string) map[string]SessionMeta {
	out := make(map[string]SessionMeta, len(explicit))
	if strings.TrimSpace(summariesDB) != "" {
		for cid, m := range loadMetadataFromSummariesDB(summariesDB) {
			out[cid] = m
		}
	}
	for cid, m := range explicit {
		existing := out[cid]
		if m.Title != "" {
			existing.Title = m.Title
		}
		if m.Workspace != "" {
			existing.Workspace = m.Workspace
		}
		if m.Status != "" {
			existing.Status = m.Status
		}
		if m.UpdatedAt != "" {
			existing.UpdatedAt = m.UpdatedAt
		}
		out[cid] = existing
	}
	return out
}

func hasSQLiteDriver() bool {
	for _, d := range sql.Drivers() {
		if d == "sqlite" {
			return true
		}
	}
	return false
}

// loadMetadataFromSummariesDB reads titles/workspaces read-only via database/sql
// when the "sqlite" driver is already registered in the process (no extra imports).
func loadMetadataFromSummariesDB(summariesDB string) map[string]SessionMeta {
	out := map[string]SessionMeta{}
	if !hasSQLiteDriver() {
		return out
	}
	if _, err := os.Stat(summariesDB); err != nil {
		return out
	}
	dsn := fmt.Sprintf("file:%s?mode=ro&_busy_timeout=2000", summariesDB)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return out
	}
	defer db.Close()

	rows, err := db.Query(`
		SELECT conversation_id, title, workspace_uris, status, last_modified_time
		FROM conversation_summaries
		WHERE killed = 0`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var cid, title, ws, status, modTime string
		if err := rows.Scan(&cid, &title, &ws, &status, &modTime); err != nil {
			continue
		}
		out[cid] = SessionMeta{
			Title:     title,
			Workspace: normalizeWorkspaceURI(ws),
			Status:    status,
			UpdatedAt: modTime,
		}
	}
	return out
}

func normalizeWorkspaceURI(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "[") {
		var arr []string
		if err := json.Unmarshal([]byte(s), &arr); err == nil && len(arr) > 0 {
			s = strings.TrimSpace(arr[0])
		}
	}
	return strings.TrimPrefix(s, "file://")
}
