package registry

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/duzun/agy-orch/internal/config"
)

func TestNewDefensiveCopyAndDefaultTTL(t *testing.T) {
	defs := []config.CapabilityDef{
		{Name: "alpha", Enabled: true},
	}
	reg := New(defs, 0)
	if reg.ttl != 30*time.Second {
		t.Fatalf("expected default ttl 30s, got %v", reg.ttl)
	}

	// Mutating caller slice must not affect registry.
	defs[0].Name = "mutated"
	got, ok := reg.Get("alpha")
	if !ok || got.Name != "alpha" {
		t.Fatalf("expected defensive copy of defs, got ok=%v status=%+v", ok, got)
	}
}

func TestListProbesAndDetails(t *testing.T) {
	tmpDir := t.TempDir()
	existingFile := filepath.Join(tmpDir, "present.txt")
	if err := os.WriteFile(existingFile, []byte("ok"), 0o600); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	missingFile := filepath.Join(tmpDir, "missing.txt")

	defs := []config.CapabilityDef{
		{
			Name:     "disabled",
			Enabled:  false,
			ProbeBin: "definitely-not-installed-binary-xyz",
		},
		{
			Name:    "plain-enabled",
			Enabled: true,
		},
		{
			Name:     "bin-ok",
			Enabled:  true,
			ProbeBin: "sh",
		},
		{
			Name:      "bin-missing",
			Enabled:   true,
			ProbeBin:  "definitely-not-installed-binary-xyz",
			ProbePath: missingFile,
		},
		{
			Name:      "path-ok",
			Enabled:   true,
			ProbePath: existingFile,
		},
		{
			Name:      "path-missing",
			Enabled:   true,
			ProbePath: missingFile,
		},
	}

	reg := New(defs, time.Minute)
	list := reg.List()
	if len(list) != len(defs) {
		t.Fatalf("expected %d capabilities, got %d", len(defs), len(list))
	}

	byName := make(map[string]CapabilityStatus, len(list))
	for _, st := range list {
		byName[st.Name] = st
	}

	if st := byName["disabled"]; st.Available || st.Detail != "disabled in config" {
		t.Errorf("disabled: unexpected status %+v", st)
	}
	if st := byName["plain-enabled"]; !st.Available || st.Detail != "" {
		t.Errorf("plain-enabled: unexpected status %+v", st)
	}
	if st := byName["bin-ok"]; !st.Available || st.Detail != "" {
		t.Errorf("bin-ok: unexpected status %+v", st)
	}
	if st := byName["bin-missing"]; st.Available || !strings.Contains(st.Detail, "binary not found:") {
		t.Errorf("bin-missing: unexpected status %+v", st)
	}
	if st := byName["path-ok"]; !st.Available || st.Detail != "" {
		t.Errorf("path-ok: unexpected status %+v", st)
	}
	if st := byName["path-missing"]; st.Available || !strings.Contains(st.Detail, "path not accessible:") {
		t.Errorf("path-missing: unexpected status %+v", st)
	}
}

func TestListCachingAndCopy(t *testing.T) {
	tmpDir := t.TempDir()
	probeFile := filepath.Join(tmpDir, "ephemeral")
	if err := os.WriteFile(probeFile, []byte("1"), 0o600); err != nil {
		t.Fatalf("write probe file: %v", err)
	}

	reg := New([]config.CapabilityDef{
		{Name: "ephemeral", Enabled: true, ProbePath: probeFile},
	}, 60*time.Millisecond)

	first := reg.List()
	if len(first) != 1 || !first[0].Available {
		t.Fatalf("expected initial probe available, got %+v", first)
	}

	// Mutating returned slice must not corrupt cache.
	first[0].Available = false

	// Remove file while cache is still warm.
	if err := os.Remove(probeFile); err != nil {
		t.Fatalf("remove probe file: %v", err)
	}
	cached := reg.List()
	if len(cached) != 1 || !cached[0].Available {
		t.Fatalf("expected cached available=true before TTL expiry, got %+v", cached)
	}

	// Wait for TTL to expire and verify re-probe detects removal.
	time.Sleep(80 * time.Millisecond)
	refreshed := reg.List()
	if len(refreshed) != 1 || refreshed[0].Available {
		t.Fatalf("expected refreshed available=false after TTL expiry, got %+v", refreshed)
	}
}

func TestGetAndConcurrency(t *testing.T) {
	reg := New([]config.CapabilityDef{
		{Name: "one", Enabled: true},
		{Name: "two", Enabled: false},
	}, 20*time.Millisecond)

	if st, ok := reg.Get("one"); !ok || !st.Available {
		t.Fatalf("expected Get(one) available, got ok=%v st=%+v", ok, st)
	}
	if _, ok := reg.Get("nonexistent"); ok {
		t.Fatalf("expected Get(nonexistent) to return false")
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				_ = reg.List()
				_, _ = reg.Get("one")
				_, _ = reg.Get("two")
			}
		}()
	}
	wg.Wait()
}
