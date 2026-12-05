package remotecontrol

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ActivitySnapshot captures the four non-idle veto signals evaluated before
// transitioning the remote-control daemon into standby:
//  1. ActiveWorkers: in-flight ACP / --print worker turns (>0 vetoes stop)
//  2. ActiveTasks: queued, running, or awaiting_approval tasks (>0 vetoes stop)
//  3. LastUserActivity: latest user/task/transcript/DB activity timestamp
//  4. ScheduledDueSoon: scheduled/cron work due within the configured lead window
type ActivitySnapshot struct {
	ActiveWorkers    int
	ActiveTasks      int
	LastUserActivity time.Time
	ScheduledDueSoon bool
	ScheduledReason  string
}

// ActivityProbe inspects local orchestrator and transcript activity to ensure
// idle-stop never interrupts an active turn or upcoming scheduled task.
type ActivityProbe interface {
	ProbeActivity(ctx context.Context, now time.Time) ActivitySnapshot
}

// WakeResult summarizes an idempotent WakeNow operation.
type WakeResult struct {
	Action string `json:"action"` // "already_running" | "started" | "coalesced"
	Status Status `json:"status"`
}

// CompositeActivityProbe combines worker counts, task store queries, file mtime
// checks (transcripts/DB), and an optional schedule guard command.
type CompositeActivityProbe struct {
	ActiveWorkersFunc func() int
	TasksProbeFunc    func() (activeTasks int, lastTaskActivity time.Time)
	WatchPaths        []string
	IdleGuardCommand  string
	ScheduleLead      time.Duration
}

func (p *CompositeActivityProbe) ProbeActivity(ctx context.Context, now time.Time) ActivitySnapshot {
	var snap ActivitySnapshot
	if p == nil {
		return snap
	}
	if p.ActiveWorkersFunc != nil {
		snap.ActiveWorkers = p.ActiveWorkersFunc()
	}
	if p.TasksProbeFunc != nil {
		active, lastTask := p.TasksProbeFunc()
		snap.ActiveTasks = active
		if lastTask.After(snap.LastUserActivity) {
			snap.LastUserActivity = lastTask
		}
	}
	if mtime := latestWatchPathsModTime(p.WatchPaths); mtime.After(snap.LastUserActivity) {
		snap.LastUserActivity = mtime
	}
	if strings.TrimSpace(p.IdleGuardCommand) != "" {
		if due, reason := runIdleGuardCommand(ctx, p.IdleGuardCommand, p.ScheduleLead); due {
			snap.ScheduledDueSoon = true
			snap.ScheduledReason = reason
		}
	}
	return snap
}

// latestWatchPathsModTime inspects configured files and directories (bounded to
// conversation/transcript layout without unbounded recursive walks) and returns
// the newest modification time found.
func latestWatchPathsModTime(paths []string) time.Time {
	var newest time.Time
	consider := func(path string) {
		info, err := os.Stat(path)
		if err != nil {
			return
		}
		if info.ModTime().After(newest) {
			newest = info.ModTime()
		}
	}
	for _, raw := range paths {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		info, err := os.Stat(p)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			if info.ModTime().After(newest) {
				newest = info.ModTime()
			}
			continue
		}
		// Inspect direct children and known transcript locations under conversation dirs.
		entries, err := os.ReadDir(p)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			child := filepath.Join(p, entry.Name())
			if !entry.IsDir() {
				consider(child)
				continue
			}
			consider(filepath.Join(child, ".system_generated", "logs", "transcript.jsonl"))
			consider(filepath.Join(child, ".system_generated", "logs", "transcript_full.jsonl"))
			// Also check direct file updates inside one level of subdirectories (bounded).
			subEntries, err := os.ReadDir(child)
			if err != nil {
				continue
			}
			for i, se := range subEntries {
				if i >= 64 {
					break
				}
				if !se.IsDir() {
					consider(filepath.Join(child, se.Name()))
				}
			}
		}
	}
	return newest
}

// runIdleGuardCommand executes an optional user-configured shell check with a
// short timeout. Exit 0 means safe to idle-stop; any non-zero exit or timeout
// fails safe and vetoes idle-stop.
func runIdleGuardCommand(ctx context.Context, command string, lead time.Duration) (bool, string) {
	ctx2, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx2, "sh", "-c", command)
	leadSec := int(lead.Seconds())
	if leadSec < 0 {
		leadSec = 0
	}
	cmd.Env = append(os.Environ(), fmt.Sprintf("ORCH_SCHEDULE_LEAD_SEC=%d", leadSec))
	out, err := cmd.CombinedOutput()
	if err == nil {
		return false, ""
	}
	reason := strings.TrimSpace(string(out))
	if reason == "" {
		reason = "scheduled_due_soon"
	} else {
		reason = capStr(reason, 120)
	}
	return true, reason
}
