package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// ctlWaitTerminalStatuses are task statuses considered terminal (done polling).
// Must stay in sync with server.isTerminalTaskStatus.
var ctlWaitTerminalStatuses = map[string]bool{
	"completed": true,
	"failed":    true,
	"cancelled": true,
	"rejected":  true,
	"timed_out": true,
}

// runCtlWait polls GET /v1/tasks/<task_id> until a terminal status is reached,
// printing the final status as JSON. Returns nil on "completed" (exit 0),
// and a non-nil error otherwise (non-zero exit).
func runCtlWait(baseURL, token string, args []string) error {
	fs := flag.NewFlagSet("wait", flag.ExitOnError)
	timeout := fs.Duration("timeout", 5*time.Minute, "maximum wait duration")
	interval := fs.Duration("interval", 5*time.Second, "polling interval")
	_ = fs.Parse(args)

	if fs.NArg() < 1 {
		return fmt.Errorf("usage: orchd ctl wait [--timeout <duration>] [--interval <duration>] <task_id>")
	}
	if *timeout <= 0 {
		return fmt.Errorf("--timeout must be positive")
	}
	if *interval <= 0 {
		return fmt.Errorf("--interval must be positive")
	}
	taskID := fs.Arg(0)

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	client := &http.Client{Timeout: 60 * time.Second}

	ticker := time.NewTicker(*interval)
	defer ticker.Stop()

	var lastTask map[string]any
	for {
		// Poll now, then tick.
		task, err := fetchTask(ctx, client, baseURL, token, taskID)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return fmt.Errorf("wait task %s timed out after %s (last status: %q)", taskID, *timeout, lastTaskStatus(lastTask))
			}
			return fmt.Errorf("wait task %s: %w", taskID, err)
		}
		lastTask = task

		if status := normalizeTaskStatus(task); status != "" && ctlWaitTerminalStatuses[status] {
			return printTaskResult(task, status)
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf("wait task %s timed out after %s (last status: %q)", taskID, *timeout, lastTaskStatus(lastTask))
		case <-ticker.C:
			continue
		}
	}
}

// fetchTask performs GET /v1/tasks/<task_id> and decodes the JSON body.
func fetchTask(ctx context.Context, client *http.Client, baseURL, token, taskID string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/v1/tasks/"+url.PathEscape(taskID), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(data))
	}

	var envelope map[string]any
	if err := json.Unmarshal(data, &envelope); err != nil {
		return nil, err
	}
	// Responses may be {"task": {...}, "events": [...], ...} or bare {...}.
	if task, ok := envelope["task"].(map[string]any); ok {
		return task, nil
	}
	return envelope, nil
}

// normalizeTaskStatus extracts the task status from a decoded task map.
func normalizeTaskStatus(task map[string]any) string {
	s, _ := task["status"].(string)
	return s
}

// lastTaskStatus returns the last known task status (or "unknown" if unavailable).
func lastTaskStatus(task map[string]any) string {
	s, _ := task["status"].(string)
	if s == "" {
		return "unknown"
	}
	return s
}

// printTaskResult prints the final task status as JSON and returns nil if
// completed, otherwise a non-nil error.
func printTaskResult(task map[string]any, status string) error {
	b, err := json.MarshalIndent(task, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal task: %w", err)
	}
	fmt.Println(string(b))
	if status == "completed" {
		return nil
	}
	return fmt.Errorf("task ended with terminal status: %s", status)
}
