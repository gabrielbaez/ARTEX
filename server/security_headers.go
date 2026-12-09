package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
)

// Content-Security-Policy, three tiers:
//
//   - API (/api/*) is JSON, never rendered, so it gets a policy that allows
//     nothing and forbids framing.
//   - Console documents in the embedded build (webuiHandler) get consoleCSP: a
//     script-src of 'self' plus the sha256 of each inline script the Next export
//     emits, no 'unsafe-inline' and no 'unsafe-eval'. The session token lives in
//     localStorage, so an injected script would own the session; this is what
//     stops one from running.
//   - Anything else (the non-embedded dev build, which serves no UI) keeps the
//     image/framing policy below.
const (
	apiCSP    = "default-src 'none'; frame-ancestors 'none'"
	legacyCSP = "frame-ancestors 'self'; img-src 'self' data: blob:"
)

// cspManifestName is written next to the exported HTML by web/scripts/csp-hashes.mjs
// (part of `npm run build:static`) and embedded with the UI.
const cspManifestName = "csp-manifest.json"

var scriptHashRE = regexp.MustCompile(`^sha256-[A-Za-z0-9+/]{43}=$`)

// parseCSPManifest returns the script hashes listed in the build manifest. Every
// entry is checked against the sha256 source shape so a corrupt or hand-edited
// manifest cannot smuggle another directive or source into the header.
func parseCSPManifest(b []byte) ([]string, error) {
	var m struct {
		Version      int      `json:"version"`
		ScriptHashes []string `json:"scriptHashes"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("csp manifest: %w", err)
	}
	if m.Version != 1 || len(m.ScriptHashes) == 0 {
		return nil, fmt.Errorf("csp manifest: unsupported version %d or no script hashes", m.Version)
	}
	for _, h := range m.ScriptHashes {
		if !scriptHashRE.MatchString(h) {
			return nil, fmt.Errorf("csp manifest: bad hash %q", h)
		}
	}
	return m.ScriptHashes, nil
}

// consoleCSP builds the policy for embedded console documents.
//
// style-src keeps 'unsafe-inline': the UI injects <style> elements at runtime,
// virtualised lists) set style attributes on elements, and style-src-attr has no
// hash form that covers them. Style injection can restyle a page but cannot run
// script, and script-src is what protects the session.
func consoleCSP(scriptHashes []string) string {
	var script strings.Builder
	script.WriteString("script-src 'self'")
	for _, h := range scriptHashes {
		script.WriteString(" '" + h + "'")
	}
	return strings.Join([]string{
		"default-src 'self'",
		script.String(),
		"style-src 'self' 'unsafe-inline'",
		"img-src 'self' data: blob:",
		"connect-src 'self'",
		"object-src 'none'",
		"base-uri 'self'",
		"form-action 'self'",
		"frame-ancestors 'self'",
	}, "; ")
}

// Security headers are split in two layers so the API and the operator console
// each get what applies to them.

// securityHeaders applies the response headers that are safe for every response,
// including the JSON API. It wraps the whole handler tree so no route can forget
// them: a missing nosniff on a JSON reply is exactly the kind of gap that only
// shows up on the one route nobody remembered.
func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		// Do not leak workspace paths and task ids to third parties.
		h.Set("Referrer-Policy", "same-origin")
		// The API is JSON, but a proxied error page must still not be framed.
		h.Set("X-Frame-Options", "SAMEORIGIN")
		// img-src keeps the browser from fetching images off-origin: Markdown from agent
		// and target text could otherwise beacon data out with an image URL.
		// The embedded console replaces this with consoleCSP (webui_embed.go).
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Content-Security-Policy", apiCSP)
		} else {
			h.Set("Content-Security-Policy", legacyCSP)
		}
		if s.isHTTPS(r) {
			// Ignored by browsers over plain HTTP, so it only takes effect behind
			// the TLS-terminating proxy this deployment is documented to use.
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// consoleHeaders applies the headers that only make sense on documents, on top of
// the ones securityHeaders already set. Called from the console route.
func consoleHeaders(h http.Header) {
	// The console needs no device APIs; keep them from being promptable.
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
	// Separate the console's browsing context from the tabs it opens.
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}

// isHTTPS reports whether the request reached us over TLS, either directly or
// through a trusted proxy that says so. X-Forwarded-Proto is only believed when
// the peer is in ARTEX_TRUSTED_PROXIES, the same rule clientIP uses: a direct
// client could otherwise claim HTTPS and get a header it cannot back up.
func (s *Server) isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if r.Header.Get("X-Forwarded-Proto") != "https" {
		return false
	}
	peer, err := netip.ParseAddr(peerIP(r))
	if err != nil {
		return false
	}
	return isTrusted(peer, s.trustedProxies)
}
