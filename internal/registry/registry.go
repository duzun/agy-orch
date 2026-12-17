package registry

import (
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/duzun/agy-orch/internal/config"
)

type CapabilityStatus struct {
	config.CapabilityDef
	Available bool   `json:"available"`
	Detail    string `json:"detail,omitempty"`
}

type Registry struct {
	mu       sync.RWMutex
	defs     []config.CapabilityDef
	ttl      time.Duration
	cached   []CapabilityStatus
	cachedAt time.Time
}

func New(defs []config.CapabilityDef, ttl time.Duration) *Registry {
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	cp := make([]config.CapabilityDef, len(defs))
	copy(cp, defs)
	return &Registry{
		defs: cp,
		ttl:  ttl,
	}
}

func (r *Registry) List() []CapabilityStatus {
	r.mu.RLock()
	if len(r.cached) > 0 && time.Since(r.cachedAt) < r.ttl {
		out := make([]CapabilityStatus, len(r.cached))
		copy(out, r.cached)
		r.mu.RUnlock()
		return out
	}
	r.mu.RUnlock()

	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.cached) > 0 && time.Since(r.cachedAt) < r.ttl {
		out := make([]CapabilityStatus, len(r.cached))
		copy(out, r.cached)
		return out
	}

	probed := make([]CapabilityStatus, 0, len(r.defs))
	for _, d := range r.defs {
		st := CapabilityStatus{
			CapabilityDef: d,
			Available:     d.Enabled,
		}
		if !d.Enabled {
			st.Detail = "disabled in config"
			probed = append(probed, st)
			continue
		}
		if d.ProbeBin != "" {
			if _, err := exec.LookPath(d.ProbeBin); err != nil {
				st.Available = false
				st.Detail = "binary not found: " + d.ProbeBin
			}
		}
		if st.Available && d.ProbePath != "" {
			if _, err := os.Stat(config.ExpandPath(d.ProbePath)); err != nil {
				st.Available = false
				st.Detail = "path not accessible: " + d.ProbePath
			}
		}
		probed = append(probed, st)
	}
	r.cached = probed
	r.cachedAt = time.Now()
	out := make([]CapabilityStatus, len(probed))
	copy(out, probed)
	return out
}

func (r *Registry) Get(name string) (CapabilityStatus, bool) {
	for _, c := range r.List() {
		if c.Name == name {
			return c, true
		}
	}
	return CapabilityStatus{}, false
}
