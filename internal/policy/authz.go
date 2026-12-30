package policy

import (
	"fmt"
	"os"
	"strings"
)

type PrincipalKind string

const (
	PrincipalLocal PrincipalKind = "local"
	PrincipalPeer  PrincipalKind = "peer"
)

// Principal identifies the authenticated caller of an orchd API or worker operation.
type Principal struct {
	Kind   PrincipalKind
	NodeID string
}

// LocalPrincipal returns the authenticated local operator/daemon principal for nodeID.
func LocalPrincipal(nodeID string) Principal {
	return Principal{Kind: PrincipalLocal, NodeID: strings.TrimSpace(nodeID)}
}

// PeerPrincipal returns the authenticated mTLS peer principal for peerCN.
func PeerPrincipal(peerCN string) Principal {
	return Principal{Kind: PrincipalPeer, NodeID: strings.TrimSpace(peerCN)}
}

// CanonicalID returns the durable principal identifier stored in SQLite ("local" or "peer:<cn>").
func (p Principal) CanonicalID() string {
	if p.Kind == PrincipalPeer {
		return "peer:" + p.NodeID
	}
	return "local"
}

func (p Principal) IsLocal() bool {
	return p.Kind == PrincipalLocal
}

func (p Principal) IsPeer() bool {
	return p.Kind == PrincipalPeer
}

// TaskAuthInfo captures the ownership and provenance attributes of a task record.
type TaskAuthInfo struct {
	OwnerPrincipal string
	OriginNode     string
	SenderNode     string
	RecipientNode  string
	HopChain       []string
}

// PrincipalFromTask reconstructs the owning Principal from persisted task fields,
// failing safe to a peer principal whenever senderNode is non-local.
func (e *Engine) PrincipalFromTask(ownerPrincipal, senderNode string) Principal {
	op := strings.TrimSpace(ownerPrincipal)
	if op == "local" {
		return LocalPrincipal(e.NodeID)
	}
	if strings.HasPrefix(op, "peer:") {
		cn := strings.TrimSpace(strings.TrimPrefix(op, "peer:"))
		if cn != "" {
			return PeerPrincipal(cn)
		}
		return PeerPrincipal("")
	}
	if op != "" {
		return PeerPrincipal("")
	}
	sn := strings.TrimSpace(senderNode)
	if sn == "" || sn == e.NodeID {
		return LocalPrincipal(e.NodeID)
	}
	return PeerPrincipal(sn)
}

// CanAccessTask enforces strict ownership on task read/cancel/context/status operations.
func (e *Engine) CanAccessTask(caller Principal, info TaskAuthInfo) bool {
	if caller.IsLocal() {
		return true
	}
	if !caller.IsPeer() || strings.TrimSpace(caller.NodeID) == "" {
		return false
	}
	if strings.TrimSpace(info.OwnerPrincipal) == "" || info.OwnerPrincipal != caller.CanonicalID() {
		return false
	}
	if info.SenderNode != "" && info.SenderNode != caller.NodeID {
		return false
	}
	return true
}

// DefaultLocalOnlyCapabilities lists built-in capabilities restricted to local callers by default
// even if older capabilities.yaml files omit local_only: true.
var DefaultLocalOnlyCapabilities = map[string]bool{
	"antigravity.session.list": true,
}

func IsDefaultLocalOnly(capability string) bool {
	return DefaultLocalOnlyCapabilities[strings.TrimSpace(capability)]
}

// AuthorizeCapability enforces per-principal and per-peer capability access at both
// HTTP submission and worker dispatch boundaries.
func (e *Engine) AuthorizeCapability(caller Principal, capability string, capLocalOnly bool) error {
	if caller.IsLocal() {
		return nil
	}
	if !caller.IsPeer() || strings.TrimSpace(caller.NodeID) == "" {
		return fmt.Errorf("%w: unauthenticated peer identity", ErrCapabilityForbidden)
	}
	capName := strings.TrimSpace(capability)
	isLocalOnly := capLocalOnly || IsDefaultLocalOnly(capName)

	e.mu.RLock()
	peerCount := len(e.Peers)
	pp, hasPeer := e.Peers[caller.NodeID]
	e.mu.RUnlock()

	if peerCount > 0 && (!hasPeer || !pp.Enabled) {
		return fmt.Errorf("%w: peer %q is not enabled", ErrCapabilityForbidden, caller.NodeID)
	}
	if hasPeer && !pp.Enabled {
		return fmt.Errorf("%w: peer %q is disabled", ErrCapabilityForbidden, caller.NodeID)
	}
	if hasPeer && len(pp.AllowedCapabilities) > 0 {
		if !pp.AllowedCapabilities[capName] {
			return fmt.Errorf("%w: %q is not in allowed_capabilities for peer %q", ErrCapabilityForbidden, capName, caller.NodeID)
		}
		return nil
	}
	if isLocalOnly && !(hasPeer && pp.AllowLocalOnly) {
		return fmt.Errorf("%w: %q is local-only", ErrCapabilityForbidden, capName)
	}
	return nil
}

// AuthorizeRelay rejects peer-initiated cross-node relays unless both node and peer policies opt in.
func (e *Engine) AuthorizeRelay(caller Principal) error {
	if caller.IsLocal() {
		return nil
	}
	if !caller.IsPeer() || strings.TrimSpace(caller.NodeID) == "" {
		return fmt.Errorf("%w: invalid peer identity", ErrRelayForbidden)
	}
	e.mu.RLock()
	nodeAllows := e.AllowPeerRelay
	pp, hasPeer := e.Peers[caller.NodeID]
	e.mu.RUnlock()

	if !nodeAllows || !hasPeer || !pp.Enabled || !pp.AllowRelay {
		return fmt.Errorf("%w: peer %q is not authorized to relay tasks", ErrRelayForbidden, caller.NodeID)
	}
	return nil
}

// ValidatePathForCaller validates rawPath against node allowed/denied policies and,
// for peer callers with an explicit per-peer path allowlist, constrains within those prefixes.
func (e *Engine) ValidatePathForCaller(caller Principal, rawPath string) (string, error) {
	resolved, err := e.ValidatePath(rawPath)
	if err != nil {
		return "", err
	}
	if caller.IsPeer() {
		e.mu.RLock()
		pp, hasPeer := e.Peers[caller.NodeID]
		var peerAllowed []string
		if hasPeer && len(pp.AllowedPaths) > 0 {
			peerAllowed = append([]string(nil), pp.AllowedPaths...)
		}
		e.mu.RUnlock()

		if len(peerAllowed) > 0 {
			matched := false
			for _, prefix := range peerAllowed {
				if hasPathPrefix(resolved, prefix) {
					matched = true
					break
				}
			}
			if !matched {
				return "", fmt.Errorf("%w: %s outside allowed_paths for peer %q", ErrPathNotAllowed, resolved, caller.NodeID)
			}
		}
	}
	return resolved, nil
}

// ValidateWorkspace requires a non-empty existing directory within caller and node path policies.
func (e *Engine) ValidateWorkspace(caller Principal, rawPath string) (string, error) {
	if strings.TrimSpace(rawPath) == "" {
		return "", ErrWorkspaceRequired
	}
	resolved, err := e.ValidatePathForCaller(caller, rawPath)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("%w: %s", ErrWorkspaceNotDir, resolved)
	}
	return resolved, nil
}

// ValidateConversationIDFormat rejects path traversal or malformed characters in conversation IDs.
func ValidateConversationIDFormat(convID string) error {
	s := strings.TrimSpace(convID)
	if s == "" {
		return fmt.Errorf("%w: empty conversation_id", ErrConversationForbidden)
	}
	if strings.ContainsRune(s, 0) || strings.Contains(s, "..") || strings.ContainsAny(s, "/\\") {
		return fmt.Errorf("%w: invalid characters in conversation_id", ErrConversationForbidden)
	}
	return nil
}

// IsConversationAllowlisted reports whether convID is explicitly listed in an enabled peer's
// allowed_conversations allowlist.
func (e *Engine) IsConversationAllowlisted(caller Principal, convID string) bool {
	if !caller.IsPeer() || strings.TrimSpace(caller.NodeID) == "" {
		return false
	}
	cid := strings.TrimSpace(convID)
	if cid == "" {
		return false
	}
	e.mu.RLock()
	pp, hasPeer := e.Peers[caller.NodeID]
	allowed := hasPeer && pp.Enabled && pp.AllowedConversations[cid]
	e.mu.RUnlock()
	return allowed
}

// AuthorizeConversation verifies whether caller may target convID in resolvedWorkspace.
// Local callers are always allowed (after format validation). Authenticated mTLS peers are
// allowed when they already own the persisted session OR when convID is explicitly listed in
// that peer's allowed_conversations (for local or not-yet-persisted local CLI conversations),
// while still enforcing workspace consistency when a persisted workspace exists.
func (e *Engine) AuthorizeConversation(caller Principal, convID, resolvedWorkspace, sessionOwner, sessionWorkspace string, sessionExists bool) error {
	if err := ValidateConversationIDFormat(convID); err != nil {
		return err
	}
	if caller.IsLocal() {
		return nil
	}
	if !caller.IsPeer() || strings.TrimSpace(caller.NodeID) == "" {
		return fmt.Errorf("%w: unauthenticated peer identity", ErrConversationForbidden)
	}
	owner := strings.TrimSpace(sessionOwner)
	sessWS := strings.TrimSpace(sessionWorkspace)
	if sessionExists && sessWS != "" && sessWS != resolvedWorkspace {
		return fmt.Errorf("%w: workspace mismatch for %s", ErrConversationForbidden, convID)
	}
	if sessionExists && owner != "" && owner == caller.CanonicalID() {
		return nil
	}
	if e.IsConversationAllowlisted(caller, convID) {
		// Allowlisted sharing applies to local conversations (including local CLI conversations
		// not yet recorded in orchd's sessions table) and configured coordinator conversations,
		// never another peer's private session.
		if !sessionExists || owner == "" || owner == "local" || e.IsCoordinatorConversation(convID) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrConversationForbidden, convID)
}
