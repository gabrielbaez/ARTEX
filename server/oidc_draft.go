package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/Autumn-27/artex/db"
)

// Test sign-in of the draft identity provider (POST
// /api/admin/identity/draft/test-login, then the callback). An admin proves
// that the draft works and that an account the provider maps to the admin role
// can sign in, before the draft may replace the active provider.
//
// It runs like a sign-in (state, nonce, PKCE, the binding cookie, the same
// callback URL, since the provider accepts only the registered one) with
// prompt=login, but ends differently: the callback never provisions or links a
// user, writes a role binding, creates a session or issues a handoff code. A
// pass records tested_revision and tested_by_user_id on the draft, and the
// browser goes to /system/identity/?test=<ok|reason>. Nothing the provider sends
// reaches that URL, a response or a log: the reason is one of the fixed codes
// below.
const oidcTestPage = "/system/identity/?test="

// The codes of ?test=<code> besides "ok". The first four are the ssoErr codes
// of a failed sign-in.
const (
	testErrState       = ssoErrState       // not the browser or attempt that started it
	testErrProvider    = ssoErrProvider    // the provider refused, or could not be reached or used
	testErrToken       = ssoErrToken       // the ID token or its nonce did not verify
	testErrUnavailable = ssoErrUnavailable // a store of this server failed
	testErrRateLimited = ssoErrRateLimited
	testErrStale       = "stale"     // the draft changed, or was discarded, since the test began
	testErrGroups      = "groups"    // the groups claim is not a list of strings
	testErrNotAdmin    = "not_admin" // the account maps to no admin role
	testErrSession     = "session"   // the admin who started the test no longer holds an admin session
)

// oidcDraftSetup discovers the draft provider p for a test. It is not cached:
// a draft is tested rarely, and its revision changes with every edit.
func (s *Server) oidcDraftSetup(ctx context.Context, p *db.IdentityProvider) (*oidcProvider, error) {
	c := &oidcProvider{id: p.ID, revision: p.Revision, issuer: p.Issuer, clientID: p.ClientID, at: time.Now()}
	var err error
	c.provider, c.verifier, c.client, err = s.oidcDiscover(ctx, p)
	return c, err
}

// POST /api/admin/identity/draft/test-login {"revision": n} — starts a test
// sign-in of the draft at revision n by the calling admin and returns the URL
// the page goes to (a full-page redirect, not a popup). 409 when the draft is
// not at that revision.
func (s *Server) adminIdentityTestLogin(w http.ResponseWriter, r *http.Request) {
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
	draft, ok := s.draftAt(w, pg, req.Revision)
	if !ok {
		return
	}
	pc, err := s.oidcDraftSetup(r.Context(), draft)
	if err != nil {
		reason, detail := classifyDiscoveryError(err)
		writeJSON(w, 502, map[string]any{"error": "The provider could not be used", "reason": reason, "detail": detail})
		return
	}
	conf, ok := oidcOAuth(draft, pc)
	if !ok {
		writeJSON(w, 400, map[string]any{"error": "The scopes must include openid", "field": "scopes"})
		return
	}
	state, err1 := oidcRandom()
	nonce, err2 := oidcRandom()
	binding, err3 := oidcRandom()
	if err := errors.Join(err1, err2, err3); err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	verifier := oauth2.GenerateVerifier()
	cookie := s.oidcCookieFor(r, draft)
	now := time.Now()
	if !s.oidc.putTx(state, &oidcTx{
		nonce: nonce, verifier: verifier, providerID: draft.ID, revision: draft.Revision, purpose: oidcPurposeTest, userID: p.UserID,
		cookie: cookie, ip: clientIP(r, s.trustedProxies), created: now, binding: sha256.Sum256([]byte(binding)),
	}, now) {
		writeErr(w, 429, "Too many sign-ins in progress, try again shortly")
		return
	}
	oidcSetCookie(w, cookie, binding, int(oidcTxTTL/time.Second))
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"authorize_url": conf.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier),
		oidc.Nonce(nonce), oauth2.SetAuthURLParam("prompt", "login"))})
}

// oidcTestEnd finishes a test sign-in: it clears the binding cookie, audits the
// outcome as identity.test_login and redirects the browser to the identity
// page with the code (reason "" is a pass). The audit event names the admin who
// started the test and, once the ID token verified, the name and email the
// provider gave the account (cleaned and cut by db.AppendAudit), never a token.
func (s *Server) oidcTestEnd(w http.ResponseWriter, r *http.Request, tx *oidcTx, revision int64, reason string, idp map[string]any) {
	oidcSetCookie(w, tx.cookie, "", -1)
	detail := map[string]any{"revision": revision}
	for k, v := range idp {
		detail[k] = v
	}
	e := db.AuditEvent{Event: auditEventTestLogin, Outcome: db.AuditSuccess, Reason: reason, Detail: detail, ActorUserID: &tx.userID}
	code := "ok"
	if reason != "" {
		e.Outcome, code = db.AuditFailure, reason
		oidcDenied("test sign-in: " + reason)
	}
	s.audit(r, e)
	redirectTo(w, oidcTestPage+code)
}

// oidcTestCallback is the callback of a test sign-in (oidcPurposeTest); see
// the comment at the top of this file. The state is taken once, the browser
// must be the one that started it, and the draft must still be the one tested.
// The admin who started it must still hold an admin session, checked in the
// database, as only the page that started the test holds the token.
func (s *Server) oidcTestCallback(w http.ResponseWriter, r *http.Request) {
	pg := s.m.pg
	ip := clientIP(r, s.trustedProxies)
	if wait := s.loginLimit.allow(ip); wait > 0 {
		setRetryAfter(w, wait)
		oidcDenied("test sign-in: rate limited")
		redirectTo(w, oidcTestPage+testErrRateLimited)
		return
	}
	q := r.URL.Query()
	tx, ok := s.oidc.takeTx(q.Get("state"), time.Now())
	if !ok || tx.purpose != oidcPurposeTest {
		s.oidcDeny(w, ssoErrState, "unknown, expired or replayed state")
		return
	}
	c, err := r.Cookie(tx.cookie)
	if err != nil || subtle.ConstantTimeCompare(tx.binding[:], bindingHash(c.Value)) != 1 {
		// A test sign-in ends on the identity page and writes no sign-in audit
		// row: this was never a sign-in.
		s.oidcTestEnd(w, r, tx, tx.revision, testErrState, nil)
		return
	}
	draft, err := pg.GetDraftProvider()
	if err != nil {
		logSessionStoreError("identity provider lookup", err)
		s.oidcTestEnd(w, r, tx, tx.revision, testErrUnavailable, nil)
		return
	}
	if draft == nil || draft.ID != tx.providerID || draft.Revision != tx.revision {
		s.oidcTestEnd(w, r, tx, tx.revision, testErrStale, nil)
		return
	}
	end := func(reason string, idp map[string]any) { s.oidcTestEnd(w, r, tx, draft.Revision, reason, idp) }
	if q.Get("error") != "" || q.Get("code") == "" {
		end(testErrProvider, nil)
		return
	}
	pc, err := s.oidcDraftSetup(r.Context(), draft)
	if err != nil {
		end(testErrProvider, nil)
		return
	}
	_, claims, failCode, reason := s.oidcRedeem(r, draft, pc, tx, q.Get("code"))
	if failCode != "" {
		oidcDenied(reason)
		end(failCode, nil)
		return
	}
	idp := map[string]any{"idp_name": claimString(claims, "name"), "idp_email": claimString(claims, "email")}
	roles, ok := oidcRoles(draft, claims)
	switch {
	case !ok:
		end(testErrGroups, idp)
		return
	case !slices.Contains(roles, db.RoleAdmin):
		end(testErrNotAdmin, idp)
		return
	}
	live, err := pg.IsLiveAdmin(tx.userID)
	if err != nil {
		logSessionStoreError("admin session lookup", err)
		end(testErrUnavailable, idp)
		return
	}
	if !live {
		end(testErrSession, idp)
		return
	}
	marked, err := pg.MarkDraftTested(draft.ID, draft.Revision, tx.userID)
	switch {
	case err != nil:
		logSessionStoreError("recording a test sign-in", err)
		end(testErrUnavailable, idp)
	case !marked:
		end(testErrStale, idp)
	default:
		end("", idp)
	}
}

// classifyDiscoveryError turns the error of a discovery (oidcDiscover) into a
// fixed reason code and an actionable sentence. It never returns the error's
// text: go-oidc puts the body of an error response, which the provider wrote,
// in it, and a dial error can name an address.
func classifyDiscoveryError(err error) (reason, detail string) {
	var refused *modelURLRefusalError
	var mismatch *oidc.IssuerMismatchError
	var netErr net.Error
	switch {
	case errors.As(err, &refused):
		// The guard's messages are fixed sentences without addresses.
		return "refused", "The issuer was refused: " + refused.Error() + ". It must be an https address that resolves to a public host."
	case errors.Is(err, errOIDCEndpoint):
		return "endpoint", "The discovery document lacks the authorization, token or keys endpoint, or names one that is not https."
	case errors.As(err, &mismatch):
		return "issuer_mismatch", "The issuer the provider reports is not the issuer entered. Copy it exactly from the provider, trailing slash included."
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
		return "unreachable", "The provider did not answer in time. Check the issuer address and that this server can reach it."
	case isNetworkError(err):
		return "unreachable", "The provider could not be reached (name lookup, connection or certificate failed). Check the issuer address and its certificate."
	}
	return "discovery_failed", "The provider's discovery document could not be read (an error response or not valid JSON). Check that the issuer is the base address of an OpenID Connect provider."
}

// isNetworkError reports whether err comes from the network layer rather than
// from what the provider answered.
func isNetworkError(err error) bool {
	var opErr *net.OpError
	var dnsErr *net.DNSError
	return errors.As(err, &opErr) || errors.As(err, &dnsErr) || strings.Contains(err.Error(), "x509:") || strings.Contains(err.Error(), "tls:")
}
