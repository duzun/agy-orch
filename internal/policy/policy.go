package policy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

var (
	ErrPathDenied               = errors.New("path explicitly denied by policy")
	ErrPathNotAllowed           = errors.New("path outside allowed_paths")
	ErrInvalidPath              = errors.New("path must be absolute")
	ErrLoopDetected             = errors.New("hop_chain already contains this node")
	ErrMaxHopsExceeded          = errors.New("hop_chain reached max_hops")
	ErrCapabilityForbidden      = errors.New("capability not authorized for caller")
	ErrRelayForbidden           = errors.New("peer relay not authorized")
	ErrHopProvenanceInvalid     = errors.New("hop_chain provenance does not match authenticated peer")
	ErrWorkspaceRequired        = errors.New("workspace is required")
	ErrWorkspaceNotDir          = errors.New("workspace must be an existing directory")
	ErrConversationForbidden    = errors.New("conversation_id not authorized for caller")
	ErrConversationLoopDetected = errors.New("conversation chain loop detected")
)

type PeerPolicy struct {
	Enabled              bool
	AllowRelay           bool
	AllowLocalOnly       bool
	AllowedCapabilities  map[string]bool
	AllowedPaths         []string
	AllowedConversations map[string]bool
}

type Engine struct {
	mu                       sync.RWMutex
	NodeID                   string
	MaxHops                  int
	AllowedPaths             []string
	DeniedPaths              []string
	ApprovalRequired         map[string]bool
	AllowPeerRelay           bool
	Peers                    map[string]PeerPolicy
	CoordinatorConversations map[string]bool
}

func (e *Engine) SetCoordinatorConversations(convs []string) {
	cp := make(map[string]bool, len(convs))
	for _, raw := range convs {
		if cid := strings.TrimSpace(raw); cid != "" {
			cp[cid] = true
		}
	}
	e.mu.Lock()
	e.CoordinatorConversations = cp
	e.mu.Unlock()
}

func (e *Engine) IsCoordinatorConversation(convID string) bool {
	cid := strings.TrimSpace(convID)
	if cid == "" {
		return false
	}
	e.mu.RLock()
	ok := e.CoordinatorConversations[cid]
	e.mu.RUnlock()
	return ok
}

func (e *Engine) SetRelayPolicy(allowPeerRelay bool) {
	e.mu.Lock()
	e.AllowPeerRelay = allowPeerRelay
	e.mu.Unlock()
}

func (e *Engine) SetPeerPolicies(peers map[string]PeerPolicy) {
	cp := make(map[string]PeerPolicy, len(peers))
	for id, pp := range peers {
		caps := make(map[string]bool, len(pp.AllowedCapabilities))
		for k, v := range pp.AllowedCapabilities {
			if v {
				caps[k] = true
			}
		}
		convs := make(map[string]bool, len(pp.AllowedConversations))
		for k, v := range pp.AllowedConversations {
			if v {
				if cid := strings.TrimSpace(k); cid != "" {
					convs[cid] = true
				}
			}
		}
		cp[id] = PeerPolicy{
			Enabled:              pp.Enabled,
			AllowRelay:           pp.AllowRelay,
			AllowLocalOnly:       pp.AllowLocalOnly,
			AllowedCapabilities:  caps,
			AllowedPaths:         normalizeList(pp.AllowedPaths),
			AllowedConversations: convs,
		}
	}
	e.mu.Lock()
	e.Peers = cp
	e.mu.Unlock()
}

func (e *Engine) EffectiveMaxHops(reqMaxHops int) int {
	if reqMaxHops <= 0 || reqMaxHops > e.MaxHops {
		return e.MaxHops
	}
	return reqMaxHops
}

func New(nodeID string, maxHops int, allowed, denied, approvalRequired []string) *Engine {
	if maxHops <= 0 {
		maxHops = 4
	}
	appMap := make(map[string]bool, len(approvalRequired))
	for _, c := range approvalRequired {
		appMap[c] = true
	}
	return &Engine{
		NodeID:           nodeID,
		MaxHops:          maxHops,
		AllowedPaths:     normalizeList(allowed),
		DeniedPaths:      normalizeList(denied),
		ApprovalRequired: appMap,
	}
}

func normalizeList(paths []string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if p == "" {
			continue
		}
		cleaned := filepath.Clean(p)
		if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
			cleaned = resolved
		}
		out = append(out, cleaned)
	}
	return out
}

// resolveBestEffort resolves symlinks for existing paths or the deepest existing ancestor.
func resolveBestEffort(cleaned string) (string, error) {
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		return resolved, nil
	}
	// Walk up until we find an existing ancestor so symlinks in parent dirs are still resolved.
	var tail []string
	cur := cleaned
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return cleaned, nil
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{resolved}, tail...)
			return filepath.Join(parts...), nil
		}
	}
}

func hasPathPrefix(path, prefix string) bool {
	if path == prefix {
		return true
	}
	if prefix == string(os.PathSeparator) {
		return strings.HasPrefix(path, prefix)
	}
	return strings.HasPrefix(path, prefix+string(os.PathSeparator))
}

func (e *Engine) ValidatePath(rawPath string) (string, error) {
	if strings.TrimSpace(rawPath) == "" || !filepath.IsAbs(rawPath) {
		return "", fmt.Errorf("%w: %q", ErrInvalidPath, rawPath)
	}
	cleaned := filepath.Clean(rawPath)
	resolved, err := resolveBestEffort(cleaned)
	if err != nil {
		return "", err
	}

	// Check denylist against both cleaned and resolved paths.
	for _, denied := range e.DeniedPaths {
		if hasPathPrefix(cleaned, denied) || hasPathPrefix(resolved, denied) {
			return "", fmt.Errorf("%w: %s", ErrPathDenied, resolved)
		}
	}

	// Check allowlist against resolved path.
	for _, allowed := range e.AllowedPaths {
		if hasPathPrefix(resolved, allowed) {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("%w: %s", ErrPathNotAllowed, resolved)
}

func (e *Engine) ValidateHops(hopChain []string, maxHops int) error {
	if maxHops > e.MaxHops {
		return fmt.Errorf("%w: requested max_hops=%d exceeds configured limit=%d", ErrMaxHopsExceeded, maxHops, e.MaxHops)
	}
	limit := e.EffectiveMaxHops(maxHops)
	seen := make(map[string]bool, len(hopChain))
	for _, raw := range hopChain {
		h := strings.TrimSpace(raw)
		if h == "" {
			return fmt.Errorf("%w: empty node entry in hop_chain", ErrHopProvenanceInvalid)
		}
		if h == e.NodeID {
			return fmt.Errorf("%w: %s in %v", ErrLoopDetected, e.NodeID, hopChain)
		}
		if seen[h] {
			return fmt.Errorf("%w: duplicate hop %q in %v", ErrLoopDetected, h, hopChain)
		}
		seen[h] = true
	}
	if len(hopChain) >= limit {
		return fmt.Errorf("%w: len=%d max=%d", ErrMaxHopsExceeded, len(hopChain), limit)
	}
	return nil
}

// ValidateConversationChain prevents infinite recursion and self-targeting when coordinator
// conversations chain tasks through orchd. It enforces bounded depth against MaxHops and
// rejects cycles (including a coordinator targeting its own conversation_id).
func (e *Engine) ValidateConversationChain(chain []string, chainDepth int, targetConvID string, reqMaxHops int) error {
	if reqMaxHops > e.MaxHops {
		return fmt.Errorf("%w: requested max_hops=%d exceeds configured limit=%d", ErrMaxHopsExceeded, reqMaxHops, e.MaxHops)
	}
	limit := e.EffectiveMaxHops(reqMaxHops)
	seen := make(map[string]bool, len(chain))
	for _, raw := range chain {
		cid := strings.TrimSpace(raw)
		if cid == "" {
			continue
		}
		if seen[cid] {
			return fmt.Errorf("%w: duplicate conversation %q in chain %v", ErrConversationLoopDetected, cid, chain)
		}
		seen[cid] = true
	}
	effectiveDepth := chainDepth
	if len(seen) > effectiveDepth {
		effectiveDepth = len(seen)
	}
	if target := strings.TrimSpace(targetConvID); target != "" && seen[target] {
		return fmt.Errorf("%w: target conversation %q already in caller chain %v", ErrConversationLoopDetected, target, chain)
	}
	if effectiveDepth >= limit {
		return fmt.Errorf("%w: conversation chain depth=%d reached max_hops=%d", ErrMaxHopsExceeded, effectiveDepth, limit)
	}
	return nil
}

// ValidatePeerHopProvenance ensures a peer mTLS submission includes a well-formed, duplicate-free
// hop_chain whose immediate previous hop matches the authenticated peer certificate CN, and returns originNode.
func (e *Engine) ValidatePeerHopProvenance(peerCN string, hopChain []string) (string, error) {
	peer := strings.TrimSpace(peerCN)
	if peer == "" {
		return "", fmt.Errorf("%w: empty peer CN", ErrHopProvenanceInvalid)
	}
	if len(hopChain) == 0 {
		return "", fmt.Errorf("%w: peer request requires non-empty hop_chain", ErrHopProvenanceInvalid)
	}
	seen := make(map[string]bool, len(hopChain))
	for _, raw := range hopChain {
		h := strings.TrimSpace(raw)
		if h == "" {
			return "", fmt.Errorf("%w: empty node in hop_chain", ErrHopProvenanceInvalid)
		}
		if seen[h] {
			return "", fmt.Errorf("%w: duplicate node %q in hop_chain", ErrHopProvenanceInvalid, h)
		}
		seen[h] = true
	}
	last := strings.TrimSpace(hopChain[len(hopChain)-1])
	if last != peer {
		return "", fmt.Errorf("%w: terminal hop %q != peer CN %q", ErrHopProvenanceInvalid, last, peer)
	}
	return strings.TrimSpace(hopChain[0]), nil
}

func (e *Engine) RequiresApproval(capability string, capRequiresApproval bool) bool {
	if capRequiresApproval {
		return true
	}
	return e.ApprovalRequired[capability]
}
