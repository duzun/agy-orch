package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/duzun/agy-orch/internal/config"
)

type Bridge struct {
	BaseURL    string
	Token      string
	ServerName string
	Client     *http.Client
}

func NewBridge(baseURL, token, nodeID string) *Bridge {
	name := "agy-orch"
	if strings.TrimSpace(nodeID) != "" {
		name = strings.TrimSpace(nodeID) + "-orch"
	}
	return &Bridge{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		Token:      token,
		ServerName: name,
		Client:     &http.Client{Timeout: 60 * time.Second},
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func allTools() []toolDef {
	return []toolDef{
		{
			Name:        "orch_health",
			Description: "Get local orchd daemon health, uptime, active worker count, and SQLite WAL status",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "orch_capabilities",
			Description: "List capabilities registered on this node and their runtime availability",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "orch_sessions",
			Description: "List active orchd workers and recent Antigravity CLI sessions",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"limit": map[string]any{"type": "integer", "description": "Maximum sessions to return"},
				},
			},
		},
		{
			Name:        "orch_peers",
			Description: "List configured peer nodes and probe their live mTLS health",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "orch_peer_capabilities",
			Description: "Fetch registered capabilities from a remote peer node over mTLS",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"node_id"},
				"properties": map[string]any{
					"node_id": map[string]any{"type": "string", "description": "Peer node ID (e.g. node-a, node-b)"},
				},
			},
		},
		{
			Name:        "orch_task_submit",
			Description: "Submit a task to orchd for local execution, approval, or remote peer delegation (via recipient_node)",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"capability"},
				"properties": map[string]any{
					"capability":      map[string]any{"type": "string"},
					"recipient_node":  map[string]any{"type": "string", "description": "Optional remote peer node_id to delegate this task to"},
					"description":     map[string]any{"type": "string"},
					"idempotency_key": map[string]any{"type": "string"},
					"hop_chain":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"max_hops":        map[string]any{"type": "integer"},
					"context": map[string]any{
						"type":        "object",
						"description": "Task context object. Supported keys for agy capabilities: workspace, prompt, conversation_id, project_id, mode, model, fallback_models. Supported keys for openhands capabilities: workspace, prompt, conversation_id (resume), agent_profile (name), agent_profile_id (uuid), worktree (bool), worktree_options (base, ref, branch_prefix), max_iterations, max_budget_per_run, runtime (local|docker), automation_id (openhands.automation)",
					},
					"constraints":     map[string]any{"type": "object"},
					"priority":        map[string]any{"type": "integer"},
					"auto_approve":    map[string]any{"type": "boolean", "description": "Local-only: atomically approve and dispatch an approval-required task on submit without entering awaiting_approval (forbidden for mTLS peers and never forwarded outbound)"},
					"approval_reason": map[string]any{"type": "string", "description": "Optional audit reason recorded when auto_approve is true"},
				},
			},
		},
		{
			Name:        "orch_task_status",
			Description: "Get full status, events, and approval details for a task",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"task_id"},
				"properties": map[string]any{
					"task_id": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "orch_task_list",
			Description: "List tasks in orchd, optionally filtered by status",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"status": map[string]any{"type": "string"},
					"limit":  map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "orch_task_approve",
			Description: "Approve or deny a task in awaiting_approval state",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"task_id", "decision"},
				"properties": map[string]any{
					"task_id":  map[string]any{"type": "string"},
					"decision": map[string]any{"type": "string", "enum": []string{"approved", "denied"}},
					"reason":   map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "orch_task_cancel",
			Description: "Cancel a running, queued, or awaiting_approval task",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"task_id"},
				"properties": map[string]any{
					"task_id": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "orch_stop_all",
			Description: "Emergency kill-switch: terminate all active workers and cancel pending tasks",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "orch_audit_log",
			Description: "Read recent orchd audit log entries",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"limit": map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "orch_rc_status",
			Description: "Inspect local or remote peer Antigravity Remote Control daemon and watchdog health",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"node_id": map[string]any{"type": "string", "description": "Optional peer node ID (e.g. node-a, node-b); omit for local node"},
				},
			},
		},
		{
			Name:        "orch_rc_restart",
			Description: "Restart local or remote peer Antigravity Remote Control daemon over mTLS (rate-limited, audited)",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"node_id": map[string]any{"type": "string", "description": "Optional peer node ID (e.g. node-a, node-b); omit for local node"},
					"reason":  map[string]any{"type": "string", "description": "Optional audit reason for restart"},
				},
			},
		},
		{
			Name:        "orch_rc_wake",
			Description: "Idempotently wake local or remote peer Antigravity Remote Control daemon out of standby over mTLS (refreshes idle timer if already active)",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"node_id": map[string]any{"type": "string", "description": "Optional peer node ID (e.g. node-a, node-b); omit for local node"},
					"reason":  map[string]any{"type": "string", "description": "Optional audit reason for wake"},
				},
			},
		},
		{
			Name:        "orch_memory_search",
			Description: "Search shared cross-node memory using FTS5 BM25 relevance and optional scope/entity/kind filters",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query":  map[string]any{"type": "string", "description": "Search query (omit to list recent active memories)"},
					"scope":  map[string]any{"type": "string", "description": "Optional scope filter (e.g. global, project:<name>, node:<name>)"},
					"entity": map[string]any{"type": "string", "description": "Optional entity name or UUID filter"},
					"kind":   map[string]any{"type": "string", "description": "Optional kind filter (fact, preference, decision, constraint)"},
					"limit":  map[string]any{"type": "integer", "description": "Maximum results to return (default 20)"},
				},
			},
		},
		{
			Name:        "orch_memory_put",
			Description: "Store or update a memory item in shared cross-node memory (triggers debounced Markdown export and peer sync)",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"content", "kind"},
				"properties": map[string]any{
					"id":          map[string]any{"type": "string", "description": "Optional existing memory UUID to update"},
					"content":     map[string]any{"type": "string", "description": "Memory content text"},
					"kind":        map[string]any{"type": "string", "description": "Memory kind (fact, preference, decision, constraint)"},
					"scope":       map[string]any{"type": "string", "description": "Optional scope (default global, e.g. project:<name>, node:<name>)"},
					"entity":      map[string]any{"type": "string", "description": "Optional linked entity name or UUID (auto-created if new)"},
					"entity_type": map[string]any{"type": "string", "description": "Optional entity type when creating an entity (e.g. service, host, project)"},
					"tags":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional list of tags"},
				},
			},
		},
		{
			Name:        "orch_memory_relate",
			Description: "Create or update a directed knowledge-graph relation between two entities in shared memory",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"from_entity", "relation_type", "to_entity"},
				"properties": map[string]any{
					"from_entity":   map[string]any{"type": "string", "description": "Source entity name or UUID"},
					"relation_type": map[string]any{"type": "string", "description": "Relation type (e.g. runs_on, uses, depends_on, owns)"},
					"to_entity":     map[string]any{"type": "string", "description": "Target entity name or UUID"},
				},
			},
		},
		{
			Name:        "orch_memory_delete",
			Description: "Delete (tombstone) a memory item by UUID in shared cross-node memory",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"id"},
				"properties": map[string]any{
					"id": map[string]any{"type": "string", "description": "Memory UUID to delete"},
				},
			},
		},
		{
			Name:        "orch_memory_sync_status",
			Description: "Inspect shared memory statistics and per-peer CRDT sync cursors",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
	}
}

func (b *Bridge) ServeStdio(r io.Reader, w io.Writer) error {
	if err := config.CheckNotIsolatedWorker("mcp"); err != nil {
		return err
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(w)

	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			continue
		}
		resp := b.HandleRequest(req)
		if resp == nil {
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func (b *Bridge) HandleRequest(req rpcRequest) *rpcResponse {
	if req.Method == "notifications/initialized" || strings.HasPrefix(req.Method, "notifications/") {
		return nil
	}

	switch req.Method {
	case "initialize":
		proto := "2024-11-05"
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if len(req.Params) > 0 && json.Unmarshal(req.Params, &p) == nil {
			if p.ProtocolVersion == "2024-11-05" || p.ProtocolVersion == "2025-03-26" {
				proto = p.ProtocolVersion
			}
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": proto,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    b.ServerName,
					"version": "0.2.0",
				},
			},
		}
	case "ping":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}
	case "tools/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": allTools(),
			},
		}
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid params: " + err.Error()},
			}
		}
		if p.Arguments == nil {
			p.Arguments = map[string]any{}
		}
		status, body, err := b.dispatchTool(p.Name, p.Arguments)
		if err != nil {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"content": []map[string]any{{"type": "text", "text": err.Error()}},
					"isError": true,
				},
			}
		}
		isErr := status >= 400
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": string(body)}},
				"isError": isErr,
			},
		}
	default:
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}

func (b *Bridge) dispatchTool(name string, args map[string]any) (int, []byte, error) {
	switch name {
	case "orch_health":
		return b.doHTTP("GET", "/v1/health", nil)
	case "orch_capabilities":
		return b.doHTTP("GET", "/v1/capabilities", nil)
	case "orch_sessions":
		path := "/v1/sessions"
		if lim := intArg(args, "limit"); lim > 0 {
			path += "?limit=" + strconv.Itoa(lim)
		}
		return b.doHTTP("GET", path, nil)
	case "orch_peers":
		return b.doHTTP("GET", "/v1/peers", nil)
	case "orch_peer_capabilities":
		nodeID := strArg(args, "node_id")
		if nodeID == "" {
			return 400, nil, fmt.Errorf("node_id is required")
		}
		return b.doHTTP("GET", "/v1/peers/"+url.PathEscape(nodeID)+"/capabilities", nil)
	case "orch_task_submit":
		headers := map[string]string{}
		if chain := strings.TrimSpace(os.Getenv(config.EnvChainConversations)); chain != "" {
			headers["X-Orch-Chain-Conversations"] = chain
		}
		if depth := strings.TrimSpace(os.Getenv(config.EnvChainDepth)); depth != "" {
			headers["X-Orch-Chain-Depth"] = depth
		}
		return b.doHTTPWithHeaders("POST", "/v1/tasks", args, headers)
	case "orch_task_status":
		id := strArg(args, "task_id")
		if id == "" {
			return 400, nil, fmt.Errorf("task_id is required")
		}
		return b.doHTTP("GET", "/v1/tasks/"+url.PathEscape(id), nil)
	case "orch_task_list":
		q := url.Values{}
		if st := strArg(args, "status"); st != "" {
			q.Set("status", st)
		}
		if lim := intArg(args, "limit"); lim > 0 {
			q.Set("limit", strconv.Itoa(lim))
		}
		path := "/v1/tasks"
		if enc := q.Encode(); enc != "" {
			path += "?" + enc
		}
		return b.doHTTP("GET", path, nil)
	case "orch_task_approve":
		id := strArg(args, "task_id")
		if id == "" {
			return 400, nil, fmt.Errorf("task_id is required")
		}
		body := map[string]any{
			"decision": strArg(args, "decision"),
			"reason":   strArg(args, "reason"),
		}
		return b.doHTTP("POST", "/v1/tasks/"+url.PathEscape(id)+"/approve", body)
	case "orch_task_cancel":
		id := strArg(args, "task_id")
		if id == "" {
			return 400, nil, fmt.Errorf("task_id is required")
		}
		return b.doHTTP("POST", "/v1/tasks/"+url.PathEscape(id)+"/cancel", map[string]any{})
	case "orch_stop_all":
		return b.doHTTP("POST", "/v1/stop-all", map[string]any{})
	case "orch_audit_log":
		path := "/v1/audit"
		if lim := intArg(args, "limit"); lim > 0 {
			path += "?limit=" + strconv.Itoa(lim)
		}
		return b.doHTTP("GET", path, nil)
	case "orch_rc_status":
		nodeID := strArg(args, "node_id")
		if nodeID == "" {
			return b.doHTTP("GET", "/v1/remote-control", nil)
		}
		return b.doHTTP("GET", "/v1/peers/"+url.PathEscape(nodeID)+"/remote-control", nil)
	case "orch_rc_restart":
		nodeID := strArg(args, "node_id")
		body := map[string]any{}
		if r := strArg(args, "reason"); r != "" {
			body["reason"] = r
		}
		if nodeID == "" {
			return b.doHTTP("POST", "/v1/remote-control/restart", body)
		}
		return b.doHTTP("POST", "/v1/peers/"+url.PathEscape(nodeID)+"/remote-control/restart", body)
	case "orch_rc_wake":
		nodeID := strArg(args, "node_id")
		body := map[string]any{}
		if r := strArg(args, "reason"); r != "" {
			body["reason"] = r
		}
		if nodeID == "" {
			return b.doHTTP("POST", "/v1/remote-control/wake", body)
		}
		return b.doHTTP("POST", "/v1/peers/"+url.PathEscape(nodeID)+"/remote-control/wake", body)
	case "orch_memory_search":
		q := url.Values{}
		if v := strArg(args, "query"); v != "" {
			q.Set("q", v)
		}
		if v := strArg(args, "scope"); v != "" {
			q.Set("scope", v)
		}
		if v := strArg(args, "entity"); v != "" {
			q.Set("entity", v)
		}
		if v := strArg(args, "kind"); v != "" {
			q.Set("kind", v)
		}
		if lim := intArg(args, "limit"); lim > 0 {
			q.Set("limit", strconv.Itoa(lim))
		}
		path := "/api/memory/search"
		if enc := q.Encode(); enc != "" {
			path += "?" + enc
		}
		return b.doHTTP("GET", path, nil)
	case "orch_memory_put":
		content := strArg(args, "content")
		if content == "" {
			return 400, nil, fmt.Errorf("content is required")
		}
		return b.doHTTP("POST", "/api/memory/put", args)
	case "orch_memory_relate":
		if strArg(args, "from_entity") == "" || strArg(args, "relation_type") == "" || strArg(args, "to_entity") == "" {
			return 400, nil, fmt.Errorf("from_entity, relation_type, and to_entity are required")
		}
		return b.doHTTP("POST", "/api/memory/relate", args)
	case "orch_memory_delete":
		id := strArg(args, "id")
		if id == "" {
			return 400, nil, fmt.Errorf("id is required")
		}
		return b.doHTTP("POST", "/api/memory/delete", map[string]any{"id": id})
	case "orch_memory_sync_status":
		return b.doHTTP("GET", "/api/memory/status", nil)
	default:
		return 404, nil, fmt.Errorf("unknown tool: %s", name)
	}
}

func (b *Bridge) doHTTP(method, path string, payload any) (int, []byte, error) {
	return b.doHTTPWithHeaders(method, path, payload, nil)
}

func (b *Bridge) doHTTPWithHeaders(method, path string, payload any, extraHeaders map[string]string) (int, []byte, error) {
	var bodyReader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, b.BaseURL+path, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+b.Token)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range extraHeaders {
		if strings.TrimSpace(v) != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := b.Client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, bytes.TrimSpace(data), nil
}

func strArg(m map[string]any, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func intArg(m map[string]any, key string) int {
	if v, ok := m[key]; ok {
		switch n := v.(type) {
		case float64:
			return int(n)
		case int:
			return n
		}
	}
	return 0
}
