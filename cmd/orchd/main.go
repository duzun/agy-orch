package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"agy-orch/internal/config"
	"agy-orch/internal/mcp"
	"agy-orch/internal/peer"
	"agy-orch/internal/policy"
	"agy-orch/internal/registry"
	"agy-orch/internal/remotecontrol"
	"agy-orch/internal/server"
	"agy-orch/internal/state"
	"agy-orch/internal/worker"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "serve":
		err = runServe(args)
	case "mcp":
		err = runMCP(args)
	case "ctl":
		err = runCtl(args)
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s\n", sub)
		usage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `Usage: orchd <subcommand> [args]

Subcommands:
  serve   Start the local HTTP JSON daemon (127.0.0.1:7420) and optional mTLS peer listener
  mcp     Start the stdio MCP server forwarding to local orchd
  ctl     Local control & emergency kill-switch CLI:
            health | capabilities | sessions | peers | peer-capabilities |
            rc-status | rc-restart | tasks | status | submit | approve |
            cancel | stop-all | audit | ca-init | cert-issue`)
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	configDir := fs.String("config-dir", "", "config directory (default ~/.config/orch)")
	_ = fs.Parse(args)

	bundle, err := config.Load(*configDir)
	if err != nil {
		return err
	}
	if err := server.ValidateLoopbackListen(bundle.Node.Listen); err != nil {
		return err
	}
	store, err := state.Open(bundle.Node.StateDB)
	if err != nil {
		return err
	}
	defer store.Close()

	// Recover any orphaned running tasks from prior crashes/restarts
	if recovered, err := store.RecoverOrphanedTasks(bundle.Node.NodeID); err != nil {
		log.Printf("warning: orphan task recovery failed: %v", err)
	} else if len(recovered) > 0 {
		log.Printf("recovered %d orphaned running task(s): %v", len(recovered), recovered)
	}

	// Seed peers from peers.yaml into SQLite
	for _, p := range bundle.Peers.Peers {
		st := "disabled"
		if p.Enabled {
			st = "configured"
		}
		_ = store.UpsertPeer(state.Peer{
			NodeID:       p.NodeID,
			PrimaryURL:   p.PrimaryURL,
			FallbackURL:  p.FallbackURL,
			Capabilities: p.Capabilities,
			Status:       st,
		})
	}

	pol := policy.New(
		bundle.Node.NodeID,
		bundle.Node.MaxHops,
		bundle.Node.AllowedPaths,
		bundle.Node.DeniedPaths,
		bundle.Node.ApprovalRequired,
	)
	server.ConfigurePolicy(pol, bundle)
	reg := registry.New(bundle.Capabilities.Capabilities, 30*time.Second)
	mgr := worker.New(bundle.Node, store, pol, reg)
	pc := peer.NewClient(bundle.Node.NodeID, bundle.SecretsDir, bundle.Peers.Peers)
	rcWatchdog := remotecontrol.New(bundle.Node.RemoteControlWatchdog, func(actor, action, target string, details any) {
		_ = store.AppendAudit(actor, action, target, details)
	})
	rcWatchdog.SetAgyBin(bundle.Node.AgyBin)
	mgr.SetRemoteControl(rcWatchdog)
	srv := server.New(bundle, store, pol, reg, mgr, pc)
	srv.SetRemoteControl(rcWatchdog)

	rcCtx, rcCancel := context.WithCancel(context.Background())
	defer rcCancel()
	go rcWatchdog.Start(rcCtx)

	httpSrv := &http.Server{
		Addr:              bundle.Node.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	// Optional mTLS peer listener(s) — managed dynamically and non-fatally so local
	// 127.0.0.1 API, /ui, MCP, and RC watchdog stay alive when optional interfaces (e.g. WireGuard) are down.
	var peerMgr *server.PeerListenerManager
	peerCtx, peerCancel := context.WithCancel(context.Background())
	defer peerCancel()
	if strings.TrimSpace(bundle.Node.PeerListen) != "" {
		addrs, err := server.ValidatePeerListenAddrs(bundle.Node.PeerListen)
		if err != nil {
			return err
		}
		tlsCfg, err := peer.NewServerTLSConfig(bundle.SecretsDir, bundle.Node.NodeID)
		if err != nil {
			return fmt.Errorf("load peer mTLS config: %w", err)
		}
		peerMgr = server.NewPeerListenerManager(
			addrs,
			tlsCfg,
			srv.PeerHandler(),
			bundle.Node.NodeID,
			func(actor, action, target string, details any) {
				_ = store.AppendAudit(actor, action, target, details)
			},
		)
		srv.SetPeerListenerManager(peerMgr)
		peerMgr.Reconcile(peerCtx)
		go peerMgr.Start(peerCtx)
	}

	_ = store.AppendAudit("system", "daemon.start", bundle.Node.NodeID, map[string]any{
		"listen":      bundle.Node.Listen,
		"peer_listen": bundle.Node.PeerListen,
	})

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Printf("shutting down orchd...")
		peerCancel()
		rcCancel()
		_, _ = mgr.StopAll()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if peerMgr != nil {
			_ = peerMgr.Shutdown(ctx)
		}
		_ = httpSrv.Shutdown(ctx)
	}()

	log.Printf("orchd listening on http://%s (node=%s)", bundle.Node.Listen, bundle.Node.NodeID)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func runMCP(args []string) error {
	if err := config.CheckNotIsolatedWorker("mcp"); err != nil {
		return err
	}
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	configDir := fs.String("config-dir", "", "config directory (default ~/.config/orch)")
	_ = fs.Parse(args)

	bundle, err := config.Load(*configDir)
	if err != nil {
		return err
	}
	bridge := mcp.NewBridge("http://"+bundle.Node.Listen, bundle.LocalToken, bundle.Node.NodeID)
	return bridge.ServeStdio(os.Stdin, os.Stdout)
}

func runCtl(args []string) error {
	if err := config.CheckNotIsolatedWorker("ctl"); err != nil {
		return err
	}
	if len(args) < 1 {
		return fmt.Errorf("ctl requires an action: health|capabilities|sessions|peers|peer-capabilities|rc-status|rc-restart|tasks|status|submit|approve|cancel|stop-all|audit|ca-init|cert-issue")
	}
	action := args[0]
	rest := args[1:]

	bundle, err := config.Load("")
	if err != nil {
		return err
	}
	baseURL := "http://" + bundle.Node.Listen

	if action == "ca-init" {
		paths, err := config.InitCA(bundle.SecretsDir, bundle.Node.NodeID)
		if err != nil {
			return err
		}
		return printPrettyJSON(map[string]any{
			"status":  "ok",
			"node_id": bundle.Node.NodeID,
			"files":   paths,
		})
	}

	if action == "cert-issue" {
		fs := flag.NewFlagSet("cert-issue", flag.ExitOnError)
		nodeID := fs.String("node", "", "target node ID (e.g. node-a, node-b)")
		ipCSV := fs.String("ip", "", "comma-separated IP SANs")
		dnsCSV := fs.String("dns", "", "comma-separated DNS SANs")
		outDir := fs.String("out", "", "output directory (default ~/.config/orch/secrets/issued)")
		_ = fs.Parse(rest)
		if strings.TrimSpace(*nodeID) == "" {
			return fmt.Errorf("--node is required")
		}
		targetOut := *outDir
		if targetOut == "" {
			targetOut = filepath.Join(bundle.SecretsDir, "issued")
		}
		ips := splitCSV(*ipCSV)
		dns := splitCSV(*dnsCSV)
		paths, err := config.IssueNodeCert(bundle.SecretsDir, targetOut, *nodeID, ips, dns)
		if err != nil {
			return err
		}
		return printPrettyJSON(map[string]any{
			"status":  "ok",
			"node_id": *nodeID,
			"ips":     ips,
			"dns":     dns,
			"files":   paths,
		})
	}

	switch action {
	case "health":
		return ctlCall(baseURL, bundle.LocalToken, "GET", "/v1/health", nil)
	case "capabilities":
		return ctlCall(baseURL, bundle.LocalToken, "GET", "/v1/capabilities", nil)
	case "sessions":
		return ctlCall(baseURL, bundle.LocalToken, "GET", "/v1/sessions", nil)
	case "peers":
		return ctlCall(baseURL, bundle.LocalToken, "GET", "/v1/peers", nil)
	case "peer-capabilities":
		if len(rest) < 1 {
			return fmt.Errorf("usage: orchd ctl peer-capabilities <node_id>")
		}
		return ctlCall(baseURL, bundle.LocalToken, "GET", "/v1/peers/"+url.PathEscape(rest[0])+"/capabilities", nil)
	case "rc-status":
		if len(rest) >= 1 && strings.TrimSpace(rest[0]) != "" && strings.TrimSpace(rest[0]) != bundle.Node.NodeID {
			return ctlCall(baseURL, bundle.LocalToken, "GET", "/v1/peers/"+url.PathEscape(strings.TrimSpace(rest[0]))+"/remote-control", nil)
		}
		return ctlCall(baseURL, bundle.LocalToken, "GET", "/v1/remote-control", nil)
	case "rc-restart":
		fs := flag.NewFlagSet("rc-restart", flag.ExitOnError)
		reason := fs.String("reason", "", "restart reason")
		_ = fs.Parse(rest)
		body := map[string]any{}
		if strings.TrimSpace(*reason) != "" {
			body["reason"] = strings.TrimSpace(*reason)
		}
		nodeID := ""
		if fs.NArg() >= 1 {
			nodeID = strings.TrimSpace(fs.Arg(0))
		}
		if nodeID != "" && nodeID != bundle.Node.NodeID {
			return ctlCall(baseURL, bundle.LocalToken, "POST", "/v1/peers/"+url.PathEscape(nodeID)+"/remote-control/restart", body)
		}
		return ctlCall(baseURL, bundle.LocalToken, "POST", "/v1/remote-control/restart", body)
	case "tasks":
		fs := flag.NewFlagSet("tasks", flag.ExitOnError)
		status := fs.String("status", "", "filter by status")
		limit := fs.Int("limit", 50, "max tasks")
		_ = fs.Parse(rest)
		q := url.Values{}
		if *status != "" {
			q.Set("status", *status)
		}
		if *limit > 0 {
			q.Set("limit", fmt.Sprintf("%d", *limit))
		}
		path := "/v1/tasks"
		if enc := q.Encode(); enc != "" {
			path += "?" + enc
		}
		return ctlCall(baseURL, bundle.LocalToken, "GET", path, nil)
	case "status":
		if len(rest) < 1 {
			return fmt.Errorf("usage: orchd ctl status <task_id>")
		}
		return ctlCall(baseURL, bundle.LocalToken, "GET", "/v1/tasks/"+url.PathEscape(rest[0]), nil)
	case "submit":
		fs := flag.NewFlagSet("submit", flag.ExitOnError)
		capability := fs.String("capability", "", "capability name")
		recipient := fs.String("recipient", "", "optional remote recipient_node")
		description := fs.String("description", "", "task description")
		idem := fs.String("idempotency-key", "", "idempotency key")
		ctxJSON := fs.String("context", "{}", "context JSON object")
		model := fs.String("model", "", "optional model override for agy capabilities")
		fallbackModels := fs.String("fallback-models", "", "optional comma-separated fallback models")
		hopChain := fs.String("hop-chain", "", "comma-separated hop_chain")
		maxHops := fs.Int("max-hops", 0, "max hops")
		_ = fs.Parse(rest)
		if *capability == "" {
			return fmt.Errorf("--capability is required")
		}
		var ctxMap map[string]any
		if err := json.Unmarshal([]byte(*ctxJSON), &ctxMap); err != nil {
			return fmt.Errorf("invalid --context JSON: %w", err)
		}
		if ctxMap == nil {
			ctxMap = map[string]any{}
		}
		if strings.TrimSpace(*model) != "" {
			ctxMap["model"] = strings.TrimSpace(*model)
		}
		if strings.TrimSpace(*fallbackModels) != "" {
			ctxMap["fallback_models"] = splitCSV(*fallbackModels)
		}
		body := map[string]any{
			"capability":  *capability,
			"description": *description,
			"context":     ctxMap,
		}
		if *recipient != "" {
			body["recipient_node"] = *recipient
		}
		if *idem != "" {
			body["idempotency_key"] = *idem
		}
		if *hopChain != "" {
			body["hop_chain"] = splitCSV(*hopChain)
		}
		if *maxHops > 0 {
			body["max_hops"] = *maxHops
		}
		return ctlCall(baseURL, bundle.LocalToken, "POST", "/v1/tasks", body)
	case "approve":
		fs := flag.NewFlagSet("approve", flag.ExitOnError)
		decision := fs.String("decision", "approved", "approved or denied")
		reason := fs.String("reason", "", "decision reason")
		_ = fs.Parse(rest)
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: orchd ctl approve [--decision approved|denied] [--reason ...] <task_id>")
		}
		id := fs.Arg(0)
		return ctlCall(baseURL, bundle.LocalToken, "POST", "/v1/tasks/"+url.PathEscape(id)+"/approve", map[string]any{
			"decision": *decision,
			"reason":   *reason,
		})
	case "cancel":
		if len(rest) < 1 {
			return fmt.Errorf("usage: orchd ctl cancel <task_id>")
		}
		return ctlCall(baseURL, bundle.LocalToken, "POST", "/v1/tasks/"+url.PathEscape(rest[0])+"/cancel", map[string]any{})
	case "stop-all":
		return ctlCall(baseURL, bundle.LocalToken, "POST", "/v1/stop-all", map[string]any{})
	case "audit":
		fs := flag.NewFlagSet("audit", flag.ExitOnError)
		limit := fs.Int("limit", 50, "max entries")
		_ = fs.Parse(rest)
		return ctlCall(baseURL, bundle.LocalToken, "GET", fmt.Sprintf("/v1/audit?limit=%d", *limit), nil)
	default:
		return fmt.Errorf("unknown ctl action: %s", action)
	}
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func ctlCall(baseURL, token, method, path string, payload any) error {
	var bodyReader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, data, "", "  ") == nil {
		fmt.Println(pretty.String())
	} else {
		fmt.Println(string(data))
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func printPrettyJSON(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}
