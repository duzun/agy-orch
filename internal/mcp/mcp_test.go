package mcp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"agy-orch/internal/config"
)

func TestMCPStdioInitializeListAndCall(t *testing.T) {
	const token = "mcp-test-token"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/v1/health" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok","node_id":"node-a"}`))
			return
		}
		if r.URL.Path == "/v1/peers/node-a/remote-control" && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"node_id":"node-a","remote_control":{"health":"healthy"}}`))
			return
		}
		if r.URL.Path == "/v1/remote-control/restart" && r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"node_id":"node-b","remote_control":{"health":"healthy","manual_restarts":1}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"orch_health","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"orch_rc_status","arguments":{"node_id":"node-a"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"orch_rc_restart","arguments":{"reason":"test"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	bridge := NewBridge(ts.URL, token, "node-b")
	if err := bridge.ServeStdio(strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("expected 6 responses (notification produces none), got %d:\n%s", len(lines), out.String())
	}

	// 1. initialize
	var r1 map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &r1); err != nil {
		t.Fatal(err)
	}
	res1 := r1["result"].(map[string]any)
	if res1["protocolVersion"] != "2025-03-26" {
		t.Fatalf("unexpected protocolVersion: %v", res1["protocolVersion"])
	}
	srvInfo := res1["serverInfo"].(map[string]any)
	if srvInfo["name"] != "node-b-orch" {
		t.Fatalf("expected parameterized serverInfo.name=node-b-orch, got %v", srvInfo["name"])
	}

	// 3. tools/list
	var r3 map[string]any
	_ = json.Unmarshal([]byte(lines[2]), &r3)
	tools := r3["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 14 {
		t.Fatalf("expected 14 tools, got %d", len(tools))
	}

	// 4. tools/call orch_health
	var r4 map[string]any
	_ = json.Unmarshal([]byte(lines[3]), &r4)
	res4 := r4["result"].(map[string]any)
	if res4["isError"].(bool) {
		t.Fatalf("expected isError=false, got true: %v", res4)
	}
	content := res4["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(content, `"node_id":"node-a"`) {
		t.Fatalf("unexpected orch_health content: %s", content)
	}

	// 5. tools/call orch_rc_status & orch_rc_restart
	for idx, wantSub := range []string{`"health":"healthy"`, `"manual_restarts":1`} {
		var resp map[string]any
		_ = json.Unmarshal([]byte(lines[4+idx]), &resp)
		res := resp["result"].(map[string]any)
		if res["isError"].(bool) {
			t.Fatalf("call %d expected isError=false: %v", idx, res)
		}
		txt := res["content"].([]any)[0].(map[string]any)["text"].(string)
		if !strings.Contains(txt, wantSub) {
			t.Fatalf("call %d missing %q in %s", idx, wantSub, txt)
		}
	}
}

func TestMCPRefusesInsideIsolatedWorker(t *testing.T) {
	t.Setenv(config.EnvWorkerIsolated, "1")
	var out bytes.Buffer
	bridge := NewBridge("http://127.0.0.1:7420", "secret-token", "node-b")
	err := bridge.ServeStdio(strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`+"\n"), &out)
	if err == nil {
		t.Fatalf("expected ServeStdio to refuse when %s=1", config.EnvWorkerIsolated)
	}
	if out.Len() != 0 {
		t.Fatalf("expected no JSON-RPC response written when isolated, got %q", out.String())
	}
}

func TestMCPTaskSubmitPropagatesCoordinatorChainHeaders(t *testing.T) {
	const token = "mcp-chain-token"
	var gotChain, gotDepth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/tasks" && r.Method == http.MethodPost {
			gotChain = r.Header.Get("X-Orch-Chain-Conversations")
			gotDepth = r.Header.Get("X-Orch-Chain-Depth")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"task":{"task_id":"tsk_chain_1","status":"queued"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	t.Setenv(config.EnvWorkerIsolated, "")
	t.Setenv(config.EnvChainConversations, "conv-coord-1")
	t.Setenv(config.EnvChainDepth, "1")

	var out bytes.Buffer
	bridge := NewBridge(ts.URL, token, "node-a")
	req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"orch_task_submit","arguments":{"capability":"git.status"}}}` + "\n"
	if err := bridge.ServeStdio(strings.NewReader(req), &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	if gotChain != "conv-coord-1" || gotDepth != "1" {
		t.Fatalf("expected coordinator chain headers forwarded, got chain=%q depth=%q", gotChain, gotDepth)
	}
}
