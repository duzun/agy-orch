package registry

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/duzun/agy-orch/internal/config"
)

// HandlerProbeFunc checks live availability of a non-binary handler (e.g. an
// OpenHands Agent Server health endpoint). It must be fast and side-effect free.
type HandlerProbeFunc func(context.Context) error

const handlerProbeTimeout = 2 * time.Second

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

	probeMu sync.RWMutex
	probes  map[string]HandlerProbeFunc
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

// SetHandlerProbe registers a live-availability probe for a capability handler
// (e.g. "openhands"). Handlers with a probe fail closed: when no probe is
// registered or the probe fails, the capability reports available=false.
func (r *Registry) SetHandlerProbe(handler string, fn HandlerProbeFunc) {
	handler = strings.TrimSpace(handler)
	if handler == "" {
		return
	}
	r.probeMu.Lock()
	defer r.probeMu.Unlock()
	if r.probes == nil {
		r.probes = make(map[string]HandlerProbeFunc)
	}
	if fn == nil {
		delete(r.probes, handler)
		return
	}
	r.probes[handler] = fn
}

func (r *Registry) handlerProbe(handler string) (HandlerProbeFunc, bool) {
	r.probeMu.RLock()
	defer r.probeMu.RUnlock()
	fn, ok := r.probes[handler]
	return fn, ok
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
	handlerProbeResults := make(map[string]error)
	handlerProbeRan := make(map[string]bool)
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
		if st.Available && d.Handler == "openhands" {
			// Fail closed: openhands capabilities are only available when a
			// handler probe is registered (openhands.enabled) and healthy.
			probe, hasProbe := r.handlerProbe(d.Handler)
			if !hasProbe {
				st.Available = false
				st.Detail = "openhands disabled in node.yaml"
			} else {
				if !handlerProbeRan[d.Handler] {
					probeCtx, cancel := context.WithTimeout(context.Background(), handlerProbeTimeout)
					handlerProbeResults[d.Handler] = probe(probeCtx)
					cancel()
					handlerProbeRan[d.Handler] = true
				}
				if err := handlerProbeResults[d.Handler]; err != nil {
					st.Available = false
					st.Detail = "openhands unavailable: " + err.Error()
				}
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
