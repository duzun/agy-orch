package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// waitTestServer returns an httptest server that serves task status responses.
// The handler returns statuses from the provided sequence (last one repeated).
func waitTestServer(t *testing.T, statuses ...string) (*httptest.Server, func() int) {
	t.Helper()
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/tasks/tsk_wait" {
			http.NotFound(w, r)
			return
		}
		idx := calls
		if idx >= len(statuses) {
			idx = len(statuses) - 1
		}
		calls++
		task := map[string]any{"task_id": "tsk_wait", "status": statuses[idx]}
		if status := statuses[idx]; status == "failed" || status == "cancelled" || status == "rejected" || status == "timed_out" {
			task["error_text"] = "boom"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"task": task})
	}))
	return srv, func() int { return calls }
}

func TestCtlWaitCompleted(t *testing.T) {
	srv, calls := waitTestServer(t, "running", "completed")
	defer srv.Close()

	err := runCtlWait("http://"+srv.Listener.Addr().String(), "tok", []string{"--timeout", "2s", "--interval", "50ms", "tsk_wait"})
	if err != nil {
		t.Fatalf("expected nil error for completed task, got %v", err)
	}
	if n := calls(); n < 1 {
		t.Fatalf("expected at least one poll")
	}
}

func TestCtlWaitFailed(t *testing.T) {
	srv, _ := waitTestServer(t, "running", "failed")
	defer srv.Close()

	err := runCtlWait("http://"+srv.Listener.Addr().String(), "tok", []string{"--timeout", "2s", "--interval", "50ms", "tsk_wait"})
	if err == nil || !strings.Contains(err.Error(), "failed") {
		t.Fatalf("expected error mentioning failed status, got %v", err)
	}
}

func TestCtlWaitTimedOutIsTerminal(t *testing.T) {
	srv, calls := waitTestServer(t, "running", "timed_out")
	defer srv.Close()

	start := time.Now()
	err := runCtlWait("http://"+srv.Listener.Addr().String(), "tok", []string{"--timeout", "5s", "--interval", "50ms", "tsk_wait"})
	if err == nil || !strings.Contains(err.Error(), "timed_out") {
		t.Fatalf("expected error mentioning timed_out status, got %v", err)
	}
	// Must exit immediately on the terminal status instead of spinning until
	// the outer --timeout (5s here).
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("timed_out status did not terminate wait promptly: %v", elapsed)
	}
	if n := calls(); n < 2 {
		t.Fatalf("expected at least two polls, got %d", n)
	}
}

func TestCtlWaitTerminalStatusesIncludesTimedOut(t *testing.T) {
	for _, status := range []string{"completed", "failed", "cancelled", "rejected", "timed_out"} {
		if !ctlWaitTerminalStatuses[status] {
			t.Fatalf("expected %q to be a terminal status", status)
		}
	}
}

func TestCtlWaitTimeout(t *testing.T) {
	srv, _ := waitTestServer(t, "running", "running")
	defer srv.Close()

	start := time.Now()
	err := runCtlWait("http://"+srv.Listener.Addr().String(), "tok", []string{"--timeout", "200ms", "--interval", "50ms", "tsk_wait"})
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected timeout error, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("timeout took too long: %v", elapsed)
	}
}

func TestCtlWaitMissingTaskID(t *testing.T) {
	srv, _ := waitTestServer(t, "completed")
	defer srv.Close()
	if err := runCtlWait("http://"+srv.Listener.Addr().String(), "tok", []string{"--timeout", "1s"}); err == nil {
		t.Fatal("expected usage error when task id is missing")
	}
}

func TestCtlWaitInvalidDurations(t *testing.T) {
	if err := runCtlWait("http://127.0.0.1:0", "tok", []string{"--timeout", "0s", "tsk_wait"}); err == nil {
		t.Fatal("expected error for non-positive --timeout")
	}
	if err := runCtlWait("http://127.0.0.1:0", "tok", []string{"--interval", "0s", "tsk_wait"}); err == nil {
		t.Fatal("expected error for non-positive --interval")
	}
}
