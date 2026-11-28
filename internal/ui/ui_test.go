package ui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUIHandler(t *testing.T) {
	h := Handler()

	for _, path := range []string{"/ui", "/ui/"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: expected 200, got %d", path, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Fatalf("GET %s: expected text/html Content-Type, got %q", path, ct)
		}
		if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
			t.Fatalf("GET %s: expected X-Frame-Options DENY, got %q", path, got)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("GET %s: expected X-Content-Type-Options nosniff, got %q", path, got)
		}
		if got := rec.Header().Get("Content-Security-Policy"); !strings.Contains(got, "connect-src 'self'") {
			t.Fatalf("GET %s: expected strict CSP with connect-src 'self', got %q", path, got)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("GET %s: expected Cache-Control no-store, got %q", path, got)
		}

		body := rec.Body.String()
		if !strings.Contains(body, "cat ~/.config/orch/secrets/local.token") {
			t.Fatalf("GET %s: expected local.token hint in HTML", path)
		}
		if !strings.Contains(body, "Authorization") || !strings.Contains(body, "Bearer ") {
			t.Fatalf("GET %s: expected Bearer auth handling in HTML", path)
		}
		if !strings.Contains(body, "@keyframes spin") {
			t.Fatalf("GET %s: expected animated CSS spinner in HTML", path)
		}
		for _, needle := range []string{
			"response_text", "last_event", "acp_permission", "acp_session_reloaded", "step_update", "sessionUpdate",
			"/v1/events/stream", "agent_message_chunk", "Notification", "Threads", "/v1/tasks",
			"parseDeepLink", "buildDeepLinkHash", "buildDeepLinkUrl", "syncUrlForRoute", "applyRouteFromUrl",
			"#thread/", "#task/", "prefix === 'conv'", "params.get('thread')", "params.get('task')",
			"hashchange", "popstate", "pushState", "replaceState",
			"btnCopyThreadLink", "btnCopyTaskLink", "Copied thread link", "Copied task link",
			"peerListenersBadge", "peer_listeners", "renderNodeFilters",
			"/v1/sessions/profile", "Token Leaderboard", "btnOpenLeaderboard", "btnThreadProfile",
			"openProfileLeaderboard", "openSessionProfile", "renderProfileLeaderboardView", "renderSessionProfileView",
			"renderContextSparklineHtml", "sparkline", "chkProfileSubagents",
		} {
			if !strings.Contains(body, needle) {
				t.Fatalf("GET %s: expected %q handling in HTML", path, needle)
			}
		}
		// Zero external CDN check and generic multi-node UI checks
		for _, forbidden := range []string{"https://", "http://", "cdn.jsdelivr", "unpkg.com", "cdnjs.cloudflare"} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("GET %s: unexpected external URL/CDN reference %q in embedded UI", path, forbidden)
			}
		}
		for _, genericMarker := range []string{"badge-node-0", "badge-node-1", `placeholder="/path/to/workspace"`} {
			if !strings.Contains(body, genericMarker) {
				t.Fatalf("GET %s: expected generic marker %q in embedded UI", path, genericMarker)
			}
		}
	}

	// HEAD /ui returns 200 with empty body
	headReq := httptest.NewRequest(http.MethodHead, "/ui", nil)
	headRec := httptest.NewRecorder()
	h.ServeHTTP(headRec, headReq)
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD /ui: expected 200 empty body, got %d len=%d", headRec.Code, headRec.Body.Len())
	}

	// POST /ui returns 405
	postReq := httptest.NewRequest(http.MethodPost, "/ui", nil)
	postRec := httptest.NewRecorder()
	h.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /ui: expected 405, got %d", postRec.Code)
	}

	// Unknown subpath returns 404
	nfReq := httptest.NewRequest(http.MethodGet, "/ui/nonexistent", nil)
	nfRec := httptest.NewRecorder()
	h.ServeHTTP(nfRec, nfReq)
	if nfRec.Code != http.StatusNotFound {
		t.Fatalf("GET /ui/nonexistent: expected 404, got %d", nfRec.Code)
	}
}
