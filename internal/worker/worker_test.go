package worker

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/duzun/agy-orch/internal/config"
	"github.com/duzun/agy-orch/internal/policy"
	"github.com/duzun/agy-orch/internal/registry"
	"github.com/duzun/agy-orch/internal/state"
)

func TestWorkerProcessGroupCancellation(t *testing.T) {
	tmp := t.TempDir()
	childPIDFile := filepath.Join(tmp, "child.pid")
	fakeAgy := filepath.Join(tmp, "fake-agy.sh")
	script := `#!/bin/sh
sleep 60 &
CHILD_PID=$!
echo "$CHILD_PID" > "` + childPIDFile + `"
echo '{"type":"init","conversation_id":"conv_test_123"}'
wait $CHILD_PID
`
	if err := os.WriteFile(fakeAgy, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	nodeCfg := config.DefaultNodeConfig()
	nodeCfg.NodeID = "node-a"
	nodeCfg.WorkerBackend = "print"
	nodeCfg.StateDB = filepath.Join(tmp, "state.db")
	nodeCfg.RuntimeDir = filepath.Join(tmp, "runtime")
	nodeCfg.AgyBin = fakeAgy
	nodeCfg.AllowedPaths = []string{tmp}
	nodeCfg.DeniedPaths = []string{"/etc"}

	st, err := state.Open(nodeCfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	pol := policy.New(nodeCfg.NodeID, 4, nodeCfg.AllowedPaths, nodeCfg.DeniedPaths, nil)
	capDef := config.CapabilityDef{
		Name:    "project.analyze",
		Handler: "agy",
		Mode:    "plan",
		Enabled: true,
	}
	reg := registry.New([]config.CapabilityDef{capDef}, 30*time.Second)
	mgr := New(nodeCfg, st, pol, reg)
	mgr.SetKillGrace(300 * time.Millisecond)

	task := &state.Task{
		TaskID:      "tsk_pgid_test",
		TraceID:     "trc_pgid_test",
		HopChain:    []string{"node-a"},
		MaxHops:     4,
		Capability:  "project.analyze",
		Description: "test process group kill",
		Context:     json.RawMessage(`{"workspace":"` + tmp + `"}`),
		Status:      "queued",
	}
	if err := st.CreateTask(task); err != nil {
		t.Fatal(err)
	}

	cs, _ := reg.Get("project.analyze")
	if err := mgr.Dispatch(task, cs); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}

	// Wait for child.pid file to appear
	var childPID int
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(childPIDFile); err == nil {
			if p, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && p > 0 {
				childPID = p
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if childPID == 0 {
		t.Fatalf("fake-agy did not spawn child process in time")
	}

	// Cancel should kill the entire process group (parent + child sleep)
	cancelled, err := mgr.Cancel(task.TaskID)
	if err != nil || !cancelled {
		t.Fatalf("Cancel: cancelled=%v err=%v", cancelled, err)
	}

	// Wait briefly for task status to settle to cancelled
	deadline = time.Now().Add(3 * time.Second)
	var finalStatus string
	for time.Now().Before(deadline) {
		got, _ := st.GetTask(task.TaskID)
		if got != nil && got.Status == "cancelled" {
			finalStatus = got.Status
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if finalStatus != "cancelled" {
		t.Fatalf("expected task status 'cancelled', got %q", finalStatus)
	}

	// Verify child process is terminated (ESRCH, or defunct zombie in PID-namespace containers without an init reaper)
	time.Sleep(150 * time.Millisecond)
	if !isProcessTerminated(childPID) {
		t.Fatalf("expected child process %d to be terminated with process group, but it is still alive", childPID)
	}
}

func isProcessTerminated(pid int) bool {
	if err := syscall.Kill(pid, 0); err != nil {
		return true
	}
	// On Linux, kill(pid, 0) returns nil for a terminated zombie (state 'Z' or 'X') awaiting PID 1 reap.
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return true
	}
	raw := string(stat)
	if idx := strings.LastIndexByte(raw, ')'); idx >= 0 && idx+2 < len(raw) {
		state := raw[idx+2]
		if state == 'Z' || state == 'X' || state == 'x' {
			return true
		}
	}
	return false
}

func TestResolveAgyModeReadOnlyLock(t *testing.T) {
	roCap := registry.CapabilityStatus{
		CapabilityDef: config.CapabilityDef{
			Name:     "project.analyze",
			Handler:  "agy",
			Mode:     "plan",
			ReadOnly: true,
		},
	}
	if m, err := ResolveAgyMode(roCap, ""); err != nil || m != "plan" {
		t.Fatalf("expected plan, got %q err=%v", m, err)
	}
	if m, err := ResolveAgyMode(roCap, "plan"); err != nil || m != "plan" {
		t.Fatalf("expected plan, got %q err=%v", m, err)
	}
	for _, bad := range []string{"accept-edits", "auto", "invalid"} {
		if _, err := ResolveAgyMode(roCap, bad); err == nil {
			t.Fatalf("expected read-only mode override %q to be rejected", bad)
		}
	}

	rwCap := registry.CapabilityStatus{
		CapabilityDef: config.CapabilityDef{
			Name:     "project.implement",
			Handler:  "agy",
			Mode:     "accept-edits",
			ReadOnly: false,
		},
	}
	if m, err := ResolveAgyMode(rwCap, ""); err != nil || m != "accept-edits" {
		t.Fatalf("expected accept-edits, got %q err=%v", m, err)
	}
	if m, err := ResolveAgyMode(rwCap, "auto"); err != nil || m != "auto" {
		t.Fatalf("expected auto, got %q err=%v", m, err)
	}
	if _, err := ResolveAgyMode(rwCap, "yolo"); err == nil {
		t.Fatalf("expected invalid mode 'yolo' to be rejected")
	}
}

func TestValidateModelName(t *testing.T) {
	if got, err := ValidateModelName(""); err != nil || got != "" {
		t.Fatalf("expected empty valid, got %q err=%v", got, err)
	}
	if got, err := ValidateModelName("  gemini-4-carbon-medium "); err != nil || got != "gemini-4-carbon-medium" {
		t.Fatalf("expected trimmed model, got %q err=%v", got, err)
	}
	if got, err := ValidateModelName("gemini-3.8-flash_v1"); err != nil || got != "gemini-3.8-flash_v1" {
		t.Fatalf("expected valid model with dot/underscore, got %q err=%v", got, err)
	}
	for _, bad := range []string{"-leading", "bad space", "bad/slash", "bad;cmd", strings.Repeat("a", 81)} {
		if _, err := ValidateModelName(bad); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}

func waitForTaskTerminal(t *testing.T, st *state.Store, taskID string, timeout time.Duration) *state.Task {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		got, err := st.GetTask(taskID)
		if err == nil && (got.Status == "completed" || got.Status == "failed" || got.Status == "cancelled" || got.Status == "timed_out") {
			return got
		}
		time.Sleep(30 * time.Millisecond)
	}
	got, _ := st.GetTask(taskID)
	t.Fatalf("task %s did not reach terminal state in %v (last=%+v)", taskID, timeout, got)
	return nil
}

func TestAgyModelOverrideAndFallbackOn503(t *testing.T) {
	tmp := t.TempDir()
	argsLog := filepath.Join(tmp, "args.log")
	fakeAgy := filepath.Join(tmp, "fake-agy-503.sh")
	script := `#!/bin/sh
echo "$*" >> "` + argsLog + `"
MODEL=""
PREV=""
for arg in "$@"; do
  if [ "$PREV" = "--model" ]; then
    MODEL="$arg"
    PREV=""
    continue
  fi
  if [ "$arg" = "--model" ]; then
    PREV="--model"
  fi
done
if [ "$MODEL" = "gemini-4-carbon-medium" ]; then
  echo '{"type":"result","status":"SUCCESS","conversation_id":"conv_fb_ok","text":"ok"}'
  exit 0
fi
echo "API Error 503 UNAVAILABLE: No capacity available for model" >&2
echo '{"type":"result","status":"ERROR","error":"503 UNAVAILABLE: no capacity available"}'
exit 1
`
	if err := os.WriteFile(fakeAgy, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	nodeCfg := config.DefaultNodeConfig()
	nodeCfg.NodeID = "node-a"
	nodeCfg.WorkerBackend = "print"
	nodeCfg.StateDB = filepath.Join(tmp, "state.db")
	nodeCfg.RuntimeDir = filepath.Join(tmp, "runtime")
	nodeCfg.AgyBin = fakeAgy
	nodeCfg.AllowedPaths = []string{tmp}
	nodeCfg.DeniedPaths = []string{"/etc"}
	nodeCfg.FallbackModels = []string{"gemini-4-carbon-medium", "gemini-3.8-flash-medium"}

	st, err := state.Open(nodeCfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	pol := policy.New("node-a", 4, nodeCfg.AllowedPaths, nodeCfg.DeniedPaths, nil)
	capDef := config.CapabilityDef{
		Name:     "project.analyze",
		Handler:  "agy",
		Mode:     "plan",
		ReadOnly: true,
		Enabled:  true,
	}
	reg := registry.New([]config.CapabilityDef{capDef}, 30*time.Second)
	mgr := New(nodeCfg, st, pol, reg)
	mgr.SetKillGrace(200 * time.Millisecond)

	task := &state.Task{
		TaskID:      "tsk_503_fb",
		TraceID:     "trc_503_fb",
		HopChain:    []string{"node-a"},
		MaxHops:     4,
		Capability:  "project.analyze",
		Description: "test 503 fallback",
		Context:     json.RawMessage(`{"workspace":"` + tmp + `","prompt":"hello"}`),
		Status:      "queued",
	}
	if err := st.CreateTask(task); err != nil {
		t.Fatal(err)
	}

	cs, _ := reg.Get("project.analyze")
	if err := mgr.Dispatch(task, cs); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}

	got := waitForTaskTerminal(t, st, task.TaskID, 5*time.Second)
	if got.Status != "completed" {
		t.Fatalf("expected completed, got status=%s err=%q", got.Status, got.ErrorText)
	}

	var res map[string]any
	if err := json.Unmarshal(got.Result, &res); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if res["model_used"] != "gemini-4-carbon-medium" {
		t.Fatalf("expected model_used=gemini-4-carbon-medium, got %v", res["model_used"])
	}
	attempts, ok := res["attempts"].([]any)
	if !ok || len(attempts) != 2 {
		t.Fatalf("expected 2 attempts, got %v", res["attempts"])
	}

	// Verify model_fallback event recorded
	evts, err := st.ListTaskEvents(task.TaskID, 50)
	if err != nil {
		t.Fatal(err)
	}
	sawFallbackEvt := false
	for _, e := range evts {
		if e.EventType == "model_fallback" {
			sawFallbackEvt = true
			break
		}
	}
	if !sawFallbackEvt {
		t.Fatalf("expected model_fallback task event")
	}

	// Verify --disable-slash-commands was NOT passed when --mode plan
	argsBytes, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(argsBytes), "--disable-slash-commands") {
		t.Fatalf("did not expect --disable-slash-commands in plan mode, got:\n%s", string(argsBytes))
	}
}

func TestAgyEarlyStallFallbackOnErrorMessage(t *testing.T) {
	tmp := t.TempDir()
	fakeAgy := filepath.Join(tmp, "fake-agy-stall.sh")
	script := `#!/bin/sh
MODEL=""
PREV=""
for arg in "$@"; do
  if [ "$PREV" = "--model" ]; then
    MODEL="$arg"
    PREV=""
    continue
  fi
  if [ "$arg" = "--model" ]; then
    PREV="--model"
  fi
done
if [ "$MODEL" = "gemini-4-carbon-medium" ]; then
  echo '{"type":"result","status":"SUCCESS","conversation_id":"conv_stall_ok"}'
  exit 0
fi
echo '{"type":"step","step_update":{"step_type":"error_message","message":"503 capacity retry"}}'
sleep 30
`
	if err := os.WriteFile(fakeAgy, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	nodeCfg := config.DefaultNodeConfig()
	nodeCfg.NodeID = "node-a"
	nodeCfg.WorkerBackend = "print"
	nodeCfg.StateDB = filepath.Join(tmp, "state.db")
	nodeCfg.RuntimeDir = filepath.Join(tmp, "runtime")
	nodeCfg.AgyBin = fakeAgy
	nodeCfg.AllowedPaths = []string{tmp}
	nodeCfg.DeniedPaths = []string{"/etc"}
	nodeCfg.FallbackModels = []string{"gemini-4-carbon-medium"}

	st, err := state.Open(nodeCfg.StateDB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	pol := policy.New("node-a", 4, nodeCfg.AllowedPaths, nodeCfg.DeniedPaths, nil)
	capDef := config.CapabilityDef{
		Name:     "project.analyze",
		Handler:  "agy",
		Mode:     "plan",
		ReadOnly: true,
		Enabled:  true,
	}
	reg := registry.New([]config.CapabilityDef{capDef}, 30*time.Second)
	mgr := New(nodeCfg, st, pol, reg)
	mgr.SetKillGrace(200 * time.Millisecond)
	mgr.SetEarlyRetryGrace(200 * time.Millisecond)

	task := &state.Task{
		TaskID:      "tsk_stall_fb",
		TraceID:     "trc_stall_fb",
		HopChain:    []string{"node-a"},
		MaxHops:     4,
		Capability:  "project.analyze",
		Description: "test early stall fallback",
		Context:     json.RawMessage(`{"workspace":"` + tmp + `","prompt":"hello"}`),
		Status:      "queued",
	}
	if err := st.CreateTask(task); err != nil {
		t.Fatal(err)
	}

	cs, _ := reg.Get("project.analyze")
	if err := mgr.Dispatch(task, cs); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}

	got := waitForTaskTerminal(t, st, task.TaskID, 5*time.Second)
	if got.Status != "completed" {
		t.Fatalf("expected completed after early stall fallback, got status=%s err=%q", got.Status, got.ErrorText)
	}
	var res map[string]any
	_ = json.Unmarshal(got.Result, &res)
	if res["model_used"] != "gemini-4-carbon-medium" {
		t.Fatalf("expected model_used=gemini-4-carbon-medium, got %v", res["model_used"])
	}
}
