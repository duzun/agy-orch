package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agy-orch/internal/config"
)

func TestMCPAndCtlRefuseInsideIsolatedWorker(t *testing.T) {
	// Point ORCH_CONFIG_DIR to an unreadable/sentinel location to verify subcommands abort
	// BEFORE calling config.Load (which would otherwise read local.token).
	badCfg := filepath.Join(t.TempDir(), "missing-secrets")
	t.Setenv("ORCH_CONFIG_DIR", badCfg)
	t.Setenv(config.EnvWorkerIsolated, "1")

	if err := runMCP(nil); err == nil || !strings.Contains(err.Error(), config.EnvWorkerIsolated) {
		t.Fatalf("expected runMCP to refuse inside isolated worker before loading config, got %v", err)
	}
	if err := runCtl([]string{"approve", "--decision", "approved", "tsk_1"}); err == nil || !strings.Contains(err.Error(), config.EnvWorkerIsolated) {
		t.Fatalf("expected runCtl to refuse inside isolated worker before loading config, got %v", err)
	}
	if _, err := os.Stat(badCfg); !os.IsNotExist(err) {
		t.Fatalf("expected runMCP/runCtl to abort before touching secrets dir %s", badCfg)
	}
}
