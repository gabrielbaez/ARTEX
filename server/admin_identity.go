package server

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// The identity provider admin API (all perm.Admin, under /api/admin/identity):
// read the configuration, edit a draft, test its connection, test a sign-in
// with it and activate it. See oidc_draft.go for the test sign-in.
//
// There is no way back to password sign-in from here: that is the host command
// (artex -identity-recover). Replacing the active provider with a draft that
// passed a test is allowed.
//
// The client secret is written and never read: no response, log line or audit
// event holds it.
const (
	auditEventDraftSaved     = "identity.draft_saved"
	auditEventDraftDiscarded = "identity.draft_discarded"
	auditEventTestConnection = "identity.test_connection"
	auditEventTestLogin      = "identity.test_login"
	auditEventActivated      = db.AuditEventActivated

	// oidcCallbackPath is the one path the provider redirects to; the provider
	// accepts only the registered address.
	oidcCallbackPath = "/api/auth/oidc/callback"

	// Bounds of the session lifetimes a provider may set. The idle limit has
	// at least oidcMinIdle (see issueSession) and at most the absolute one.
	oidcMinSessionTTL = 15 * time.Minute
	oidcMaxSessionTTL = 30 * 24 * time.Hour

	errNoDraft = "There is no draft"
)

// providerJSON is a provider as the admin API shows it: every column but the
// client secret.
type providerJSON struct {
	ID                string    `json:"id"`
	State             string    `json:"state"`
	Issuer            string    `json:"issuer"`
	ClientID          string    `json:"client_id"`
	ClientSecretSet   bool      `json:"client_secret_set"`
	RedirectURL       string    `json:"redirect_url"`
	Scopes            string    `json:"scopes"`
	GroupsClaim       string    `json:"groups_claim"`
	AdminGroup        string    `json:"admin_group"`
	OperatorGroup     string    `json:"operator_group"`
	ApproverGroup     string    `json:"approver_group"`
	SessionTTLSeconds int       `json:"session_ttl_seconds"`
	IdleTTLSeconds    int       `json:"idle_ttl_seconds"`
	Revision          int64     `json:"revision"`
	TestedRevision    *int64    `json:"tested_revision"`
	TestedByUserID    *int64    `json:"tested_by_user_id"`
	Tested            bool      `json:"tested"`    // tested_revision is the current revision
	TestedBy          *string   `json:"tested_by"` // username of who tested it, null when unknown
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// providerView returns p as providerJSON, or nil for no provider.
func providerView(pg *db.DB, p *db.IdentityProvider) (*providerJSON, error) {
	if p == nil {
		return nil, nil
	}
	v := &providerJSON{ID: p.ID, State: p.State, Issuer: p.Issuer, ClientID: p.ClientID, ClientSecretSet: p.ClientSecret != "",
		RedirectURL: p.RedirectURL, Scopes: p.Scopes, GroupsClaim: p.GroupsClaim, AdminGroup: p.AdminGroup,
		OperatorGroup: p.OperatorGroup, ApproverGroup: p.ApproverGroup, SessionTTLSeconds: p.SessionTTLSeconds,
		IdleTTLSeconds: p.IdleTTLSeconds, Revision: p.Revision, TestedRevision: p.TestedRevision, TestedByUserID: p.TestedByUserID,
		Tested: p.TestedRevision != nil && *p.TestedRevision == p.Revision, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt}
	if p.TestedByUserID != nil {
		u, err := pg.GetUserByID(*p.TestedByUserID)
		if err != nil {
			return nil, err
		}
		if u != nil {
			v.TestedBy = &u.Username
		}
	}
	return v, nil
}

// writeStale answers 409 for a draft that is not the one the caller saw.
func writeStale(w http.ResponseWriter) {
	writeJSON(w, 409, map[string]any{"error": "The draft changed since you loaded it; reload it and try again", "reason": "stale"})
}

// draftAt returns the draft when it is at revision, else answers 404 (no
// draft), 409 (another revision) or 503 and returns false.
func (s *Server) draftAt(w http.ResponseWriter, pg *db.DB, revision int64) (*db.IdentityProvider, bool) {
	draft, err := pg.GetDraftProvider()
	if err != nil {
		logSessionStoreError("identity provider lookup", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return nil, false
	}
	if draft == nil {
		writeErr(w, 404, errNoDraft)
		return nil, false
	}
	if draft.Revision != revision {
		writeStale(w)
		return nil, false
	}
	return draft, true
}

// callbackURL is the address to register at the provider: the redirect URL of
// the draft, else of the active provider, else the configured public base URL
// (the notification setting) with the callback path, else "". It is never built
// from the request.
func (s *Server) callbackURL(pg *db.DB, active, draft *db.IdentityProvider) string {
	for _, p := range []*db.IdentityProvider{draft, active} {
		if p != nil && p.RedirectURL != "" {
			return p.RedirectURL
		}
	}
	if base := notifyPublicBaseURL(pg); base != "" {
		return strings.TrimRight(base, "/") + oidcCallbackPath
	}
	return ""
}

// GET /api/admin/identity — the sign-in mode, the active and the draft
// provider (never with a secret) and the address to register at the provider.
func (s *Server) adminIdentityGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	active, err1 := pg.GetActiveProvider()
	draft, err2 := pg.GetDraftProvider()
	if err := errors.Join(err1, err2); err != nil {
		logSessionStoreError("identity provider lookup", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	activeView, err1 := providerView(pg, active)
	draftView, err2 := providerView(pg, draft)
	if err := errors.Join(err1, err2); err != nil {
		logSessionStoreError("identity provider lookup", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	mode := "local"
	if active != nil {
		mode = "oidc"
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"mode": mode, "active": activeView, "draft": draftView, "callback_url": s.callbackURL(pg, active, draft)})
}

// draftRequest is the body of PUT /api/admin/identity/draft: every editable
// field, and the revision of the draft the caller saw (0 for none). An absent or
// empty client_secret keeps the stored one.
type draftRequest struct {
	Revision          int64  `json:"revision"`
	Issuer            string `json:"issuer"`
	ClientID          string `json:"client_id"`
	ClientSecret      string `json:"client_secret"`
	RedirectURL       string `json:"redirect_url"`
	Scopes            string `json:"scopes"`
	GroupsClaim       string `json:"groups_claim"`
	AdminGroup        string `json:"admin_group"`
	OperatorGroup     string `json:"operator_group"`
	ApproverGroup     string `json:"approver_group"`
	SessionTTLSeconds int    `json:"session_ttl_seconds"`
	IdleTTLSeconds    int    `json:"idle_ttl_seconds"`
}

// plainText reports whether s is valid UTF-8 without control, format or line
// separator characters.
func plainText(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, func(c rune) bool {
		return unicode.In(c, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp)
	}) < 0
}

// bareURL parses raw as an absolute URL with one of schemes, a host, and no
// credentials, query or fragment.
func bareURL(raw string, schemes ...string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return nil, false
	}
	for _, s := range schemes {
		if u.Scheme == s {
			return u, true
		}
	}
	return nil, false
}

// validate cleans the request's text fields (white space around them goes, the
// scopes are separated by single spaces) and returns the settings, or the name
// of the first invalid field and a fixed message.
func (q *draftRequest) validate() (in db.ProviderSettings, field, msg string) {
	in = db.ProviderSettings{
		Issuer: strings.TrimSpace(q.Issuer), ClientID: strings.TrimSpace(q.ClientID), RedirectURL: strings.TrimSpace(q.RedirectURL),
		Scopes: strings.Join(strings.Fields(q.Scopes), " "), GroupsClaim: strings.TrimSpace(q.GroupsClaim),
		AdminGroup: strings.TrimSpace(q.AdminGroup), OperatorGroup: strings.TrimSpace(q.OperatorGroup),
		ApproverGroup: strings.TrimSpace(q.ApproverGroup), SessionTTLSeconds: q.SessionTTLSeconds, IdleTTLSeconds: q.IdleTTLSeconds,
	}
	switch {
	case len(in.Issuer) > 2048 || !httpsIssuer(in.Issuer):
		return in, "issuer", "The issuer must be an absolute https URL without credentials, query or fragment"
	case in.ClientID == "" || len(in.ClientID) > 256 || !plainText(in.ClientID):
		return in, "client_id", "The client ID is required (at most 256 characters)"
	case len(q.ClientSecret) > 4096 || !plainText(q.ClientSecret):
		return in, "client_secret", "The client secret is not valid text (at most 4096 characters)"
	case !validCallback(in.RedirectURL):
		return in, "redirect_url", "The redirect URL must be an https URL (http only for localhost) whose path is exactly " + oidcCallbackPath
	case !validScopes(in.Scopes):
		return in, "scopes", "The scopes must include openid (at most 1024 characters)"
	case in.GroupsClaim == "" || len(in.GroupsClaim) > 128 || !plainText(in.GroupsClaim):
		return in, "groups_claim", "The groups claim name is required (at most 128 characters)"
	case in.AdminGroup == "" || len(in.AdminGroup) > 256 || !plainText(in.AdminGroup):
		return in, "admin_group", "The admin group is required: without it no one could administer ARTEX after activation"
	case len(in.OperatorGroup) > 256 || !plainText(in.OperatorGroup):
		return in, "operator_group", "The operator group is not valid text (at most 256 characters)"
	case len(in.ApproverGroup) > 256 || !plainText(in.ApproverGroup):
		return in, "approver_group", "The approver group is not valid text (at most 256 characters)"
	case time.Duration(in.SessionTTLSeconds)*time.Second < oidcMinSessionTTL || time.Duration(in.SessionTTLSeconds)*time.Second > oidcMaxSessionTTL:
		return in, "session_ttl_seconds", "The session lifetime must be between 15 minutes and 30 days"
	case time.Duration(in.IdleTTLSeconds)*time.Second < oidcMinIdle || in.IdleTTLSeconds > in.SessionTTLSeconds:
		return in, "idle_ttl_seconds", "The idle limit must be at least 5 minutes and no longer than the session lifetime"
	}
	return in, "", ""
}

func httpsIssuer(raw string) bool {
	_, ok := bareURL(raw, "https")
	return ok
}

// validCallback: the redirect URL is https, or http only for a loopback host
// (the code and state travel in it), and its path is the callback path.
func validCallback(raw string) bool {
	u, ok := bareURL(raw, "http", "https")
	if !ok || u.Path != oidcCallbackPath {
		return false
	}
	if u.Scheme == "http" {
		switch u.Hostname() {
		case "localhost", "127.0.0.1", "::1":
		default:
			return false
		}
	}
	return true
}

// validScopes: scopes (already separated by single spaces) include openid and
// are plain tokens.
func validScopes(scopes string) bool {
	if len(scopes) > 1024 || !plainText(scopes) || strings.ContainsAny(scopes, `"\`) {
		return false
	}
	for _, sc := range strings.Fields(scopes) {
		if sc == "openid" {
			return true
		}
	}
	return false
}

// PUT /api/admin/identity/draft — creates the draft (seeded from the active
// provider, its secret included) or updates it, from the full body. 400 names
// the field that is invalid, 409 means the draft is not at the revision the
// caller saw. Every save clears the test.
func (s *Server) adminIdentityDraftPut(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p, ok := s.signedInCaller(w, r)
	if !ok {
		return
	}
	var req draftRequest
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	in, field, msg := req.validate()
	if field != "" {
		writeJSON(w, 400, map[string]any{"error": msg, "field": field})
		return
	}
	saved, changed, err := pg.SaveDraft(req.Revision, in, req.ClientSecret)
	if errors.Is(err, db.ErrDraftStale) {
		writeStale(w)
		return
	}
	if errors.Is(err, db.ErrSecretRequired) {
		writeJSON(w, 400, map[string]any{"error": "Enter the client secret again when the issuer or client ID changes", "field": "client_secret"})
		return
	}
	if err != nil {
		logSessionStoreError("saving the identity draft", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	s.audit(r, p.actor(db.AuditEvent{Event: auditEventDraftSaved, Outcome: db.AuditSuccess,
		Detail: map[string]any{"revision": saved.Revision, "changed": changed}}))
	view, err := providerView(pg, saved)
	if err != nil {
		logSessionStoreError("identity provider lookup", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, view)
}

// DELETE /api/admin/identity/draft — discards the draft. 404 when there is none.
func (s *Server) adminIdentityDraftDelete(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p, ok := s.signedInCaller(w, r)
	if !ok {
		return
	}
	found, err := pg.DiscardDraft()
	if err != nil {
		logSessionStoreError("discarding the identity draft", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !found {
		writeErr(w, 404, errNoDraft)
		return
	}
	s.audit(r, p.actor(db.AuditEvent{Event: auditEventDraftDiscarded, Outcome: db.AuditSuccess}))
	writeJSON(w, 200, map[string]any{"discarded": true})
}

// POST /api/admin/identity/draft/test — checks that the draft's provider can
// be reached and used: discovery through the same guard as a sign-in (only
// public https addresses), the issuer the provider reports, and the endpoints
// it names. The answer is {ok, reason, detail} with a fixed reason code and a
// sentence that says what to fix; it never repeats what the provider sent. It
// does not mark the draft tested: only a test sign-in does.
func (s *Server) adminIdentityDraftTest(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p, ok := s.signedInCaller(w, r)
	if !ok {
		return
	}
	draft, err := pg.GetDraftProvider()
	if err != nil {
		logSessionStoreError("identity provider lookup", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if draft == nil {
		writeErr(w, 404, errNoDraft)
		return
	}
	reason, detail, outcome := "ok", "The provider answered: the issuer matches and the authorization, token and keys endpoints are https.", db.AuditSuccess
	if _, err := s.oidcDraftSetup(r.Context(), draft); err != nil {
		reason, detail = classifyDiscoveryError(err)
		outcome = db.AuditFailure
	}
	auditReason := reason
	if outcome == db.AuditSuccess {
		auditReason = ""
	}
	s.audit(r, p.actor(db.AuditEvent{Event: auditEventTestConnection, Outcome: outcome, Reason: auditReason,
		Detail: map[string]any{"revision": draft.Revision}}))
	writeJSON(w, 200, map[string]any{"ok": outcome == db.AuditSuccess, "reason": reason, "detail": detail})
}

// POST /api/admin/identity/activate {"revision": n} — makes the draft the
// active provider when it is at revision n and the calling admin passed a test
// sign-in for exactly that revision; else 409 with a fixed body and nothing
// changes. Activation revokes no session: it closes the password paths (an
// active provider does that), and existing sessions, the caller's and everyone
// else's, run until they expire or an admin revokes them.
func (s *Server) adminIdentityActivate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p, ok := s.signedInCaller(w, r)
	if !ok {
		return
	}
	var req struct {
		Revision int64 `json:"revision"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	err := pg.ActivateDraft(req.Revision, p.UserID)
	if errors.Is(err, db.ErrNotTested) {
		s.audit(r, p.actor(db.AuditEvent{Event: auditEventActivated, Outcome: db.AuditFailure, Reason: "not_tested",
			Detail: map[string]any{"revision": req.Revision}}))
		writeJSON(w, 409, map[string]any{"error": "The draft must pass a test sign-in by you, at its current revision, before it can be activated", "reason": "not_tested"})
		return
	}
	if err != nil {
		logSessionStoreError("activating the identity provider", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	// No session is revoked. This process forgets the old provider's discovery.
	s.oidc.dropCached()
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"mode": "oidc"})
}
