package policy

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPolicyPathValidationAndSymlinks(t *testing.T) {
	base := t.TempDir()
	allowedDir := filepath.Join(base, "git")
	deniedDir := filepath.Join(base, ".ssh")
	outsideDir := filepath.Join(base, "other")
	for _, d := range []string{allowedDir, deniedDir, outsideDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Symlink inside allowedDir pointing into deniedDir
	escapeLink := filepath.Join(allowedDir, "sneaky")
	if err := os.Symlink(deniedDir, escapeLink); err != nil {
		t.Fatal(err)
	}

	eng := New("node-a", 4, []string{allowedDir}, []string{deniedDir, "/etc"}, nil)

	// Allowed path passes
	validFile := filepath.Join(allowedDir, "repo", "README.md")
	if _, err := eng.ValidatePath(validFile); err != nil {
		t.Fatalf("expected allowed path to pass, got %v", err)
	}

	// Denied path rejected
	if _, err := eng.ValidatePath(filepath.Join(deniedDir, "id_rsa")); !errors.Is(err, ErrPathDenied) {
		t.Fatalf("expected ErrPathDenied for .ssh, got %v", err)
	}

	// /etc rejected
	if _, err := eng.ValidatePath("/etc/passwd"); !errors.Is(err, ErrPathDenied) {
		t.Fatalf("expected ErrPathDenied for /etc/passwd, got %v", err)
	}

	// Symlink escape to denied dir rejected (existing & non-existent child)
	if _, err := eng.ValidatePath(filepath.Join(escapeLink, "id_ed25519")); !errors.Is(err, ErrPathDenied) {
		t.Fatalf("expected ErrPathDenied for symlink escape, got %v", err)
	}

	// Outside allowed_paths rejected
	if _, err := eng.ValidatePath(filepath.Join(outsideDir, "file.txt")); !errors.Is(err, ErrPathNotAllowed) {
		t.Fatalf("expected ErrPathNotAllowed, got %v", err)
	}

	// Relative path rejected
	if _, err := eng.ValidatePath("relative/path"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath, got %v", err)
	}
}

func TestPolicyHopChainPrevention(t *testing.T) {
	eng := New("node-a", 4, nil, nil, nil)

	if err := eng.ValidateHops([]string{"node-b"}, 4); err != nil {
		t.Fatalf("expected valid hop chain, got %v", err)
	}
	if err := eng.ValidateHops([]string{"node-b", "node-a"}, 4); !errors.Is(err, ErrLoopDetected) {
		t.Fatalf("expected ErrLoopDetected, got %v", err)
	}
	if err := eng.ValidateHops([]string{"n1", "n2", "n3", "n4"}, 4); !errors.Is(err, ErrMaxHopsExceeded) {
		t.Fatalf("expected ErrMaxHopsExceeded, got %v", err)
	}
	// Caller cannot raise max_hops beyond configured hard cap (4)
	if err := eng.ValidateHops([]string{"node-b"}, 9999); !errors.Is(err, ErrMaxHopsExceeded) {
		t.Fatalf("expected ErrMaxHopsExceeded when req max_hops exceeds Engine.MaxHops, got %v", err)
	}
	if eff := eng.EffectiveMaxHops(9999); eff != 4 {
		t.Fatalf("expected EffectiveMaxHops(9999)=4, got %d", eff)
	}
	// Duplicate or empty hops rejected
	if err := eng.ValidateHops([]string{"node-b", "node-b"}, 4); !errors.Is(err, ErrLoopDetected) {
		t.Fatalf("expected ErrLoopDetected on duplicate hop, got %v", err)
	}
	if err := eng.ValidateHops([]string{" "}, 4); !errors.Is(err, ErrHopProvenanceInvalid) {
		t.Fatalf("expected ErrHopProvenanceInvalid on empty hop, got %v", err)
	}
}

func TestPeerHopProvenanceAndAuthzModel(t *testing.T) {
	base := t.TempDir()
	allowedGlobal := filepath.Join(base, "allowed")
	allowedPeerA := filepath.Join(allowedGlobal, "peer-a")
	filePath := filepath.Join(allowedGlobal, "notadir.txt")
	if err := os.MkdirAll(allowedPeerA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filePath, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	eng := New("node-b", 4, []string{allowedGlobal}, []string{"/etc"}, nil)
	eng.SetPeerPolicies(map[string]PeerPolicy{
		"peer-a": {
			Enabled:             true,
			AllowRelay:          false,
			AllowedCapabilities: map[string]bool{"filesystem.read": true, "project.analyze": true},
			AllowedPaths:        []string{allowedPeerA},
		},
		"peer-b": {
			Enabled:    true,
			AllowRelay: true,
		},
	})

	// Hop provenance validation
	origin, err := eng.ValidatePeerHopProvenance("peer-a", []string{"origin-x", "peer-a"})
	if err != nil || origin != "origin-x" {
		t.Fatalf("expected origin-x, got %q err=%v", origin, err)
	}
	if _, err := eng.ValidatePeerHopProvenance("peer-a", nil); !errors.Is(err, ErrHopProvenanceInvalid) {
		t.Fatalf("expected ErrHopProvenanceInvalid on empty hop_chain, got %v", err)
	}
	if _, err := eng.ValidatePeerHopProvenance("peer-a", []string{"peer-b"}); !errors.Is(err, ErrHopProvenanceInvalid) {
		t.Fatalf("expected ErrHopProvenanceInvalid on mismatched terminal hop, got %v", err)
	}

	// Ownership separation across local, peer-a, peer-b, and empty legacy tasks
	local := LocalPrincipal("node-b")
	peerA := PeerPrincipal("peer-a")
	peerB := PeerPrincipal("peer-b")

	peerATask := TaskAuthInfo{
		OwnerPrincipal: "peer:peer-a",
		OriginNode:     "origin-x",
		SenderNode:     "peer-a",
	}
	if !eng.CanAccessTask(local, peerATask) || !eng.CanAccessTask(peerA, peerATask) {
		t.Fatalf("local and peer-a should access peer-a task")
	}
	if eng.CanAccessTask(peerB, peerATask) {
		t.Fatalf("peer-b must NOT access peer-a task")
	}
	legacyEmpty := TaskAuthInfo{OwnerPrincipal: "", SenderNode: "peer-a"}
	if eng.CanAccessTask(peerA, legacyEmpty) {
		t.Fatalf("legacy task with empty owner_principal must fail closed for peer")
	}

	// Capability authorization
	if err := eng.AuthorizeCapability(local, "antigravity.session.list", true); err != nil {
		t.Fatalf("local caller should access local-only capability: %v", err)
	}
	if err := eng.AuthorizeCapability(peerB, "antigravity.session.list", false); !errors.Is(err, ErrCapabilityForbidden) {
		t.Fatalf("peer-b should be blocked from default local-only capability, got %v", err)
	}
	if err := eng.AuthorizeCapability(peerA, "git.status", false); !errors.Is(err, ErrCapabilityForbidden) {
		t.Fatalf("peer-a with explicit allowlist should reject unlisted capability, got %v", err)
	}
	if err := eng.AuthorizeCapability(peerA, "filesystem.read", false); err != nil {
		t.Fatalf("peer-a should permit listed capability: %v", err)
	}

	// Relay authorization requires BOTH node.AllowPeerRelay and peer.AllowRelay
	if err := eng.AuthorizeRelay(peerB); !errors.Is(err, ErrRelayForbidden) {
		t.Fatalf("expected ErrRelayForbidden while node AllowPeerRelay=false, got %v", err)
	}
	eng.SetRelayPolicy(true)
	if err := eng.AuthorizeRelay(peerA); !errors.Is(err, ErrRelayForbidden) {
		t.Fatalf("expected ErrRelayForbidden for peer-a AllowRelay=false, got %v", err)
	}
	if err := eng.AuthorizeRelay(peerB); err != nil {
		t.Fatalf("expected peer-b relay allowed when node+peer opt in, got %v", err)
	}

	// Workspace validation: non-empty existing directory + per-peer AllowedPaths
	if _, err := eng.ValidateWorkspace(peerA, ""); !errors.Is(err, ErrWorkspaceRequired) {
		t.Fatalf("expected ErrWorkspaceRequired, got %v", err)
	}
	if _, err := eng.ValidateWorkspace(local, filePath); !errors.Is(err, ErrWorkspaceNotDir) {
		t.Fatalf("expected ErrWorkspaceNotDir on file, got %v", err)
	}
	if _, err := eng.ValidateWorkspace(peerA, allowedGlobal); !errors.Is(err, ErrPathNotAllowed) {
		t.Fatalf("expected ErrPathNotAllowed outside peer-a AllowedPaths, got %v", err)
	}
	if ws, err := eng.ValidateWorkspace(peerA, allowedPeerA); err != nil || ws != allowedPeerA {
		t.Fatalf("expected peer-a allowed workspace, got %q err=%v", ws, err)
	}
}

func TestAuthorizeConversationAllowlistAndOwnership(t *testing.T) {
	eng := New("node-a", 4, nil, nil, nil)
	eng.SetPeerPolicies(map[string]PeerPolicy{
		"peer-a": {
			Enabled:              true,
			AllowedConversations: map[string]bool{"conv-shared-local": true, "conv-cli-only": true},
		},
		"peer-b": {
			Enabled: true,
		},
		"peer-disabled": {
			Enabled:              false,
			AllowedConversations: map[string]bool{"conv-shared-local": true},
		},
	})

	local := LocalPrincipal("node-a")
	peerA := PeerPrincipal("peer-a")
	peerB := PeerPrincipal("peer-b")
	peerDisabled := PeerPrincipal("peer-disabled")

	// Local caller allowed for any valid conversation_id
	if err := eng.AuthorizeConversation(local, "conv-any", "/ws", "local", "/ws", true); err != nil {
		t.Fatalf("local caller should be allowed: %v", err)
	}
	// Peer owner allowed for its own session
	if err := eng.AuthorizeConversation(peerB, "conv-b-own", "/ws", "peer:peer-b", "/ws", true); err != nil {
		t.Fatalf("peer owner should access own conversation: %v", err)
	}
	// Non-allowlisted local conversation denied
	if err := eng.AuthorizeConversation(peerA, "conv-private-local", "/ws", "local", "/ws", true); !errors.Is(err, ErrConversationForbidden) {
		t.Fatalf("expected ErrConversationForbidden for non-allowlisted local conv, got %v", err)
	}
	// Allowlisted local conversation allowed for peer-a (persisted local session AND not-yet-persisted local CLI session)
	if err := eng.AuthorizeConversation(peerA, "conv-shared-local", "/ws", "local", "/ws", true); err != nil {
		t.Fatalf("expected peer-a allowed on allowlisted local conv, got %v", err)
	}
	if err := eng.AuthorizeConversation(peerA, "conv-cli-only", "/ws", "", "", false); err != nil {
		t.Fatalf("expected peer-a allowed on allowlisted unpersisted local CLI conv, got %v", err)
	}
	// Workspace mismatch still denied even when allowlisted
	if err := eng.AuthorizeConversation(peerA, "conv-shared-local", "/other-ws", "local", "/ws", true); !errors.Is(err, ErrConversationForbidden) {
		t.Fatalf("expected ErrConversationForbidden on workspace mismatch, got %v", err)
	}
	// Different peer not in allowlist denied
	if err := eng.AuthorizeConversation(peerB, "conv-shared-local", "/ws", "local", "/ws", true); !errors.Is(err, ErrConversationForbidden) {
		t.Fatalf("expected ErrConversationForbidden for peer-b not in allowlist, got %v", err)
	}
	// Disabled peer denied even if listed
	if err := eng.AuthorizeConversation(peerDisabled, "conv-shared-local", "/ws", "local", "/ws", true); !errors.Is(err, ErrConversationForbidden) {
		t.Fatalf("expected ErrConversationForbidden for disabled peer, got %v", err)
	}
	// Allowlist must NOT allow stealing another peer's private session
	if err := eng.AuthorizeConversation(peerA, "conv-shared-local", "/ws", "peer:peer-b", "/ws", true); !errors.Is(err, ErrConversationForbidden) {
		t.Fatalf("expected ErrConversationForbidden when session is owned by another peer, got %v", err)
	}
}

func TestAuthorizeConversationCoordinatorConversations(t *testing.T) {
	eng := New("node-a", 4, nil, nil, nil)
	eng.SetCoordinatorConversations([]string{"  conv-coord-boss  ", "", "   "})
	if !eng.IsCoordinatorConversation("conv-coord-boss") || !eng.IsCoordinatorConversation(" conv-coord-boss ") {
		t.Fatalf("expected trimmed coordinator conversation ID to match")
	}
	if eng.IsCoordinatorConversation("conv-peer-private") || eng.IsCoordinatorConversation("") {
		t.Fatalf("expected non-coordinator or empty ID not to match")
	}

	eng.SetPeerPolicies(map[string]PeerPolicy{
		"peer-a": {
			Enabled: true,
			AllowedConversations: map[string]bool{
				"conv-coord-boss":   true,
				"conv-peer-private": true,
			},
		},
		"peer-c": {
			Enabled: true,
		},
		"peer-disabled": {
			Enabled:              false,
			AllowedConversations: map[string]bool{"conv-coord-boss": true},
		},
	})

	peerA := PeerPrincipal("peer-a")
	peerC := PeerPrincipal("peer-c")
	peerDisabled := PeerPrincipal("peer-disabled")

	// Allowlisted peer succeeds on a CoordinatorConversations ID even if legacy sessionOwner == "peer:peer-b"
	if err := eng.AuthorizeConversation(peerA, "conv-coord-boss", "/ws", "peer:peer-b", "/ws", true); err != nil {
		t.Fatalf("expected allowlisted peer-a to succeed on coordinator conversation with legacy peer owner, got %v", err)
	}
	// Allowlisted peer also succeeds when coordinator conversation is unpersisted or local
	if err := eng.AuthorizeConversation(peerA, "conv-coord-boss", "/ws", "", "", false); err != nil {
		t.Fatalf("expected allowlisted peer-a to succeed on unpersisted coordinator conversation, got %v", err)
	}
	if err := eng.AuthorizeConversation(peerA, "conv-coord-boss", "/ws", "local", "/ws", true); err != nil {
		t.Fatalf("expected allowlisted peer-a to succeed on local coordinator conversation, got %v", err)
	}

	// Non-allowlisted peer remains rejected on coordinator conversation
	if err := eng.AuthorizeConversation(peerC, "conv-coord-boss", "/ws", "local", "/ws", true); !errors.Is(err, ErrConversationForbidden) {
		t.Fatalf("expected ErrConversationForbidden for non-allowlisted peer-c, got %v", err)
	}
	if err := eng.AuthorizeConversation(peerC, "conv-coord-boss", "/ws", "peer:peer-b", "/ws", true); !errors.Is(err, ErrConversationForbidden) {
		t.Fatalf("expected ErrConversationForbidden for non-allowlisted peer-c on legacy peer-b coordinator row, got %v", err)
	}

	// Disabled peer remains rejected even if listed in AllowedConversations
	if err := eng.AuthorizeConversation(peerDisabled, "conv-coord-boss", "/ws", "local", "/ws", true); !errors.Is(err, ErrConversationForbidden) {
		t.Fatalf("expected ErrConversationForbidden for disabled peer on coordinator conversation, got %v", err)
	}

	// Workspace mismatch remains rejected BEFORE coordinator allowlist permit
	if err := eng.AuthorizeConversation(peerA, "conv-coord-boss", "/other-ws", "peer:peer-b", "/ws", true); !errors.Is(err, ErrConversationForbidden) {
		t.Fatalf("expected ErrConversationForbidden on workspace mismatch for coordinator conversation, got %v", err)
	}

	// Non-coordinator peer-owned session remains strictly rejected even if listed in peer-a's AllowedConversations
	if err := eng.AuthorizeConversation(peerA, "conv-peer-private", "/ws", "peer:peer-b", "/ws", true); !errors.Is(err, ErrConversationForbidden) {
		t.Fatalf("expected ErrConversationForbidden for non-coordinator peer-owned session, got %v", err)
	}
}

func TestValidateConversationChainGuards(t *testing.T) {
	eng := New("node-a", 3, nil, nil, nil)

	// Valid depth 1 -> new child conversation
	if err := eng.ValidateConversationChain([]string{"conv-coord-1"}, 1, "conv-worker-1", 3); err != nil {
		t.Fatalf("expected valid chain to pass, got %v", err)
	}
	// Self-targeting rejected
	if err := eng.ValidateConversationChain([]string{"conv-coord-1"}, 1, "conv-coord-1", 3); !errors.Is(err, ErrConversationLoopDetected) {
		t.Fatalf("expected ErrConversationLoopDetected on self-target, got %v", err)
	}
	// Multi-hop cycle (A -> B -> A) rejected
	if err := eng.ValidateConversationChain([]string{"conv-a", "conv-b"}, 2, "conv-a", 3); !errors.Is(err, ErrConversationLoopDetected) {
		t.Fatalf("expected ErrConversationLoopDetected on cycle, got %v", err)
	}
	// Duplicate entry already in chain rejected
	if err := eng.ValidateConversationChain([]string{"conv-a", "conv-a"}, 2, "conv-c", 3); !errors.Is(err, ErrConversationLoopDetected) {
		t.Fatalf("expected ErrConversationLoopDetected on duplicate chain entry, got %v", err)
	}
	// Max hops exceeded (depth == max_hops) rejected
	if err := eng.ValidateConversationChain([]string{"conv-a", "conv-b", "conv-c"}, 3, "conv-d", 3); !errors.Is(err, ErrMaxHopsExceeded) {
		t.Fatalf("expected ErrMaxHopsExceeded at depth=3 max=3, got %v", err)
	}
	// Caller cannot raise max_hops beyond configured hard cap
	if err := eng.ValidateConversationChain([]string{"conv-a"}, 1, "conv-b", 99); !errors.Is(err, ErrMaxHopsExceeded) {
		t.Fatalf("expected ErrMaxHopsExceeded when reqMaxHops > Engine.MaxHops, got %v", err)
	}
}
