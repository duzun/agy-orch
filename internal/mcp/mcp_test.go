package mcp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/duzun/agy-orch/internal/config"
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
		if r.URL.Path == "/v1/remote-control/wake" && r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"awake","action":"already_running","node_id":"node-b"}`))
			return
		}
		if r.URL.Path == "/v1/peers/node-a/remote-control/wake" && r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"awake","action":"started","node_id":"node-a"}`))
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
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"orch_rc_wake","arguments":{"reason":"local wake"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"orch_rc_wake","arguments":{"node_id":"node-a","reason":"remote wake"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	bridge := NewBridge(ts.URL, token, "node-b")
	if err := bridge.ServeStdio(strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 8 {
		t.Fatalf("expected 8 responses (notification produces none), got %d:\n%s", len(lines), out.String())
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
	if len(tools) != 20 {
		t.Fatalf("expected 20 tools, got %d", len(tools))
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

	// 5. tools/call orch_rc_status, orch_rc_restart, and orch_rc_wake (local + remote)
	for idx, wantSub := range []string{`"health":"healthy"`, `"manual_restarts":1`, `"action":"already_running"`, `"action":"started"`} {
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

func TestMCPMemoryToolsDispatch(t *testing.T) {
	const token = "mcp-mem-token"
	seen := make([]string, 0, 5)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		seen = append(seen, r.Method+" "+r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/memory/search":
			_, _ = w.Write([]byte(`{"count":1,"results":[{"id":"mem-1","content":"mtls rule"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/memory/put":
			_, _ = w.Write([]byte(`{"memory":{"id":"mem-1","content":"mtls rule"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/memory/relate":
			_, _ = w.Write([]byte(`{"relation":{"id":"rel-1","relation_type":"runs_on"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/memory/delete":
			_, _ = w.Write([]byte(`{"deleted":true,"id":"mem-1"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/memory/status":
			_, _ = w.Write([]byte(`{"enabled":true,"stats":{"memories_active":1}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"orch_memory_put","arguments":{"content":"mtls rule","kind":"decision","scope":"global","entity":"Gateway","tags":["sec"]}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"orch_memory_search","arguments":{"query":"mtls","scope":"global","kind":"decision","limit":5}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"orch_memory_relate","arguments":{"from_entity":"Gateway","relation_type":"runs_on","to_entity":"Router"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"orch_memory_sync_status","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"orch_memory_delete","arguments":{"id":"mem-1"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	bridge := NewBridge(ts.URL, token, "node-a")
	if err := bridge.ServeStdio(strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 responses, got %d:\n%s", len(lines), out.String())
	}
	for i, line := range lines {
		var resp map[string]any
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("line %d invalid json: %v", i, err)
		}
		res := resp["result"].(map[string]any)
		if res["isError"].(bool) {
			t.Fatalf("call %d returned isError=true: %v", i+1, res)
		}
	}
	if len(seen) != 5 || !strings.Contains(seen[1], "q=mtls") || !strings.Contains(seen[1], "limit=5") {
		t.Fatalf("unexpected dispatched HTTP requests: %v", seen)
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

func TestMCPTaskSubmitAutoApproveSchemaAndForwarding(t *testing.T) {
	const token = "mcp-auto-approve-token"
	var gotBody map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/tasks" && r.Method == http.MethodPost {
			_ = json.NewDecoder(r.Body).Decode(&gotBody)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"task":{"task_id":"tsk_auto_1","status":"queued"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	t.Setenv(config.EnvWorkerIsolated, "")
	bridge := NewBridge(ts.URL, token, "node-a")

	// 1. tools/list exposes auto_approve and approval_reason on orch_task_submit.
	listResp := bridge.HandleRequest(rpcRequest{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/list"})
	if listResp == nil || listResp.Error != nil {
		t.Fatalf("tools/list failed: %+v", listResp)
	}
	raw, _ := json.Marshal(listResp.Result)
	if !strings.Contains(string(raw), `"auto_approve"`) || !strings.Contains(string(raw), `"approval_reason"`) {
		t.Fatalf("expected auto_approve and approval_reason in tools/list schema: %s", string(raw))
	}

	// 2. tools/call forwards auto_approve and approval_reason to POST /v1/tasks.
	var out bytes.Buffer
	req := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"orch_task_submit","arguments":{"capability":"project.implement","auto_approve":true,"approval_reason":"user approved plan","context":{"workspace":"/tmp","prompt":"do it"}}}}` + "\n"
	if err := bridge.ServeStdio(strings.NewReader(req), &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	if gotBody["auto_approve"] != true || gotBody["approval_reason"] != "user approved plan" {
		t.Fatalf("expected auto_approve and approval_reason forwarded, got %+v", gotBody)
	}
}
