package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/Autumn-27/artex/db"
)

// Single sign-on through OpenID Connect: Authorization Code with PKCE (S256)
// against the active identity provider (db.GetActiveProvider).
//
//   - GET /api/auth/oidc/login makes a transaction (state, nonce, PKCE verifier)
//     kept in memory, binds the browser to it with a cookie, and redirects to
//     the provider.
//   - GET /api/auth/oidc/callback takes the transaction (once), checks the
//     cookie, exchanges the code on the server, verifies the ID token and its
//     nonce, maps the groups claim to roles, provisions the user, issues the
//     same bearer session a password login does, and redirects to
//     /login/#handoff=<one-time code>.
//   - POST /api/auth/oidc/exchange trades that code, from the same browser, for
//     the session token. The token never travels in a URL, and the fragment is
//     never sent to a server.
//
// State lives in this process only: a restart or a second instance drops the
// pending sign-ins, and the user starts again. Nothing the provider sends (an
// error, a code, a token, the callback query) is put in a response or a log
// line: a failure redirects to /login/#sso_error=<fixed code> and logs a fixed
// reason.
const (
	// The binding cookie. Over HTTPS it is __Host-artex_oidc (Secure, Path=/,
	// no Domain), which a browser accepts only from this exact host, so a
	// sibling subdomain cannot plant one; over plain HTTP, where that prefix is
	// refused, it is artex_oidc scoped to the sign-in routes.
	oidcCookieName = "artex_oidc"
	oidcCookieHost = "__Host-" + oidcCookieName
	oidcCookiePath = "/api/auth/oidc"
	oidcLoginPage  = "/login/"

	oidcTxTTL      = 10 * time.Minute // from /login to the callback
	oidcTxMax      = 2048             // live pending transactions; a start past it is refused
	oidcTxPerIP    = 16               // live ones of one client address; its oldest goes first
	oidcHandoffTTL = time.Minute      // from the callback to the exchange
	oidcHandoffMax = 1024
	// oidcRetryAfter is how long a failed discovery is remembered, so an
	// unreachable provider is not asked again by every request.
	oidcRetryAfter  = 10 * time.Second
	oidcHTTPTimeout = 15 * time.Second
	// oidcMinIdle is the shortest idle limit a session gets. last_seen_at is
	// written at most once per sessionTouchInterval, so a limit near that would
	// end sessions that are in use.
	oidcMinIdle = 5 * time.Minute

	oidcPurposeLogin = "login"
	// oidcPurposeTest is a test sign-in of the draft provider by an admin: it
	// proves a provider works and who may sign in, and creates nothing
	// (oidcTestCallback).
	oidcPurposeTest = "test"
)

// The codes of /login/#sso_error=<code>, the only thing a failure tells the
// browser. The login page shows a fixed message for each.
const (
	ssoErrState       = "state"        // no valid sign-in attempt: unknown, expired, replayed or another browser's
	ssoErrProvider    = "provider"     // the provider refused, or could not be reached or used
	ssoErrToken       = "token"        // the ID token or its nonce did not verify
	ssoErrGroups      = "groups"       // the groups claim grants no role
	ssoErrDisabled    = "disabled"     // the account is disabled
	ssoErrRateLimited = "rate_limited" // too many attempts from this address
	ssoErrUnavailable = "unavailable"  // a store or the clock of this server failed
)

const (
	errSSONotConfigured = "Single sign-on is not configured"
	errHandoffInvalid   = "Invalid or expired sign-in"
)

// oidcTx is one sign-in attempt, from /login to the callback.
type oidcTx struct {
	nonce      string
	verifier   string // the PKCE code verifier; only its S256 challenge leaves this server
	providerID string
	revision   int64 // of the provider when it started; a change ends the attempt
	purpose    string
	userID     int64  // the admin who started a test sign-in (oidcPurposeTest); 0 for a login
	cookie     string // name of the binding cookie this attempt set
	ip         string // client address that started it, for the per-address cap
	created    time.Time
	binding    [sha256.Size]byte // SHA-256 of the cookie value that binds the browser
}

// oidcHandoff is a finished sign-in waiting for the exchange.
type oidcHandoff struct {
	token   string
	cookie  string // name of the binding cookie
	binding [sha256.Size]byte
	expires time.Time
}

// oidcProvider is the discovered provider for one revision of its settings.
type oidcProvider struct {
	id               string
	revision         int64
	issuer, clientID string
	provider         *oidc.Provider
	verifier         *oidc.IDTokenVerifier
	client           *http.Client
	err              error // the discovery failure, kept for oidcRetryAfter
	at               time.Time
}

func (c *oidcProvider) matches(p *db.IdentityProvider) bool {
	return c.id == p.ID && c.revision == p.Revision && c.issuer == p.Issuer && c.clientID == p.ClientID
}

// oidcState is the zero-value-ready state of single sign-on in a Server. The
// maps are keyed by the SHA-256 of the secret (the state, the handoff code), so
// a lookup does not compare the secret itself.
type oidcState struct {
	mu       sync.Mutex
	txs      map[[sha256.Size]byte]*oidcTx
	handoffs map[[sha256.Size]byte]*oidcHandoff

	buildMu sync.Mutex    // one discovery at a time
	cached  *oidcProvider // guarded by buildMu
}

// putTx stores tx under state and reports whether it fit. A client address
// keeps at most oidcTxPerIP live transactions: past that its own oldest goes,
// so a flood of starts from one address only costs that address. The map as a
// whole holds at most oidcTxMax live ones; when it is full of them the new
// start is refused, and nobody else's sign-in is dropped. Expired ones are
// removed on the way.
//
// ponytail: one scan of the map per start (at most oidcTxMax entries); an index
// per address if that ever shows up in a profile.
func (o *oidcState) putTx(state string, tx *oidcTx, now time.Time) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.txs == nil {
		o.txs = map[[sha256.Size]byte]*oidcTx{}
	}
	var oldest [sha256.Size]byte
	var at time.Time
	mine := 0
	for k, t := range o.txs {
		switch {
		case now.Sub(t.created) >= oidcTxTTL:
			delete(o.txs, k)
		case t.ip == tx.ip:
			mine++
			if at.IsZero() || t.created.Before(at) {
				oldest, at = k, t.created
			}
		}
	}
	if mine >= oidcTxPerIP {
		delete(o.txs, oldest)
	}
	if len(o.txs) >= oidcTxMax {
		return false
	}
	o.txs[sha256.Sum256([]byte(state))] = tx
	return true
}

// takeTx removes and returns the transaction for state, if it exists and has
// not expired. It removes it either way and under the lock, so of any number of
// callbacks with one state at most one gets it.
func (o *oidcState) takeTx(state string, now time.Time) (*oidcTx, bool) {
	k := sha256.Sum256([]byte(state))
	o.mu.Lock()
	defer o.mu.Unlock()
	tx, ok := o.txs[k]
	if !ok {
		return nil, false
	}
	delete(o.txs, k)
	return tx, now.Sub(tx.created) < oidcTxTTL
}

// dropCached forgets the discovered active provider, after the active provider
// was replaced.
func (o *oidcState) dropCached() {
	o.buildMu.Lock()
	defer o.buildMu.Unlock()
	o.cached = nil
}

// peekPurpose returns the purpose of the live transaction for state, "" when
// there is none, without taking it.
func (o *oidcState) peekPurpose(state string, now time.Time) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	if tx, ok := o.txs[sha256.Sum256([]byte(state))]; ok && now.Sub(tx.created) < oidcTxTTL {
		return tx.purpose
	}
	return ""
}

// putHandoff stores h under code, and reports false when the map is full of
// codes that have not expired.
func (o *oidcState) putHandoff(code string, h *oidcHandoff, now time.Time) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.handoffs == nil {
		o.handoffs = map[[sha256.Size]byte]*oidcHandoff{}
	}
	if len(o.handoffs) >= oidcHandoffMax {
		for k, e := range o.handoffs {
			if !now.Before(e.expires) {
				delete(o.handoffs, k)
			}
		}
		if len(o.handoffs) >= oidcHandoffMax {
			return false
		}
	}
	o.handoffs[sha256.Sum256([]byte(code))] = h
	return true
}

// takeHandoff removes and returns the token of the handoff code, if it exists,
// has not expired and belongs to the browser whose cookie has this name and
// hash. The check and the removal are one step under the lock, so a code is
// used once even by concurrent requests. A code that fails the cookie check is
// kept: whoever holds only the code cannot spend the user's sign-in.
func (o *oidcState) takeHandoff(code, cookie string, binding [sha256.Size]byte, now time.Time) (string, bool) {
	k := sha256.Sum256([]byte(code))
	o.mu.Lock()
	defer o.mu.Unlock()
	h, ok := o.handoffs[k]
	if !ok {
		return "", false
	}
	if !now.Before(h.expires) {
		delete(o.handoffs, k)
		return "", false
	}
	if h.cookie != cookie || subtle.ConstantTimeCompare(binding[:], h.binding[:]) != 1 {
		return "", false
	}
	delete(o.handoffs, k)
	return h.token, true
}

// oidcRandom returns 256 random bits, base64url encoded.
func oidcRandom() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// oidcDenied logs why a sign-in failed. reason is always a fixed string from
// this file, never text that came from the provider or the request.
func oidcDenied(reason string) {
	log.Printf("[auth] single sign-on sign-in denied: %s", reason)
}

// redirectTo answers 302 with no body, so a code in the location is not
// repeated in HTML.
func redirectTo(w http.ResponseWriter, location string) {
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusFound)
}

// oidcDeny sends the browser to the login page with the fixed error code. It
// leaves the binding cookie alone, for a request that is not tied to the
// attempt the cookie belongs to: anyone can make a browser request the callback
// with a made-up state, and that must not end the sign-in the browser has open.
func (s *Server) oidcDeny(w http.ResponseWriter, code, reason string) {
	oidcDenied(reason)
	redirectTo(w, oidcLoginPage+"#sso_error="+code)
}

// oidcFail ends the sign-in attempt of a request that named one: the cookie
// (the one named cookie) goes too.
func (s *Server) oidcFail(w http.ResponseWriter, cookie, code, reason string) {
	oidcSetCookie(w, cookie, "", -1)
	s.oidcDeny(w, code, reason)
}

// oidcCookieFor is the name of the binding cookie for a sign-in with provider
// p: the __Host- one when the request came over HTTPS or the provider will send
// the browser back to an https redirect URL, else the plain one.
func (s *Server) oidcCookieFor(r *http.Request, p *db.IdentityProvider) string {
	if s.isHTTPS(r) || httpsURL(p.RedirectURL) {
		return oidcCookieHost
	}
	return oidcCookieName
}

// oidcSetCookie sets, or with maxAge < 0 clears, the cookie that binds the
// browser to its sign-in. It is HttpOnly and never sent cross-site except on a
// top-level navigation (SameSite=Lax, which the callback is). The __Host- name
// is Secure with Path=/ as the prefix requires; the plain name is scoped to the
// single sign-on routes.
func oidcSetCookie(w http.ResponseWriter, name, value string, maxAge int) {
	c := &http.Cookie{
		Name: name, Value: value, Path: oidcCookiePath, MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
	}
	if name == oidcCookieHost {
		c.Path, c.Secure = "/", true
	}
	http.SetCookie(w, c)
}

// oidcActive returns the active provider, or answers and returns nil: 404 when
// single sign-on is not configured, 503 when the provider cannot be read.
func (s *Server) oidcActive(w http.ResponseWriter) *db.IdentityProvider {
	pg := s.pg(w)
	if pg == nil {
		return nil
	}
	p, err := pg.GetActiveProvider()
	if err != nil {
		logSessionStoreError("identity provider lookup", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return nil
	}
	if p == nil {
		writeErr(w, 404, errSSONotConfigured)
	}
	return p
}

// oidcClient returns the HTTP client for every call to the identity provider
// (discovery, token, keys). It goes through the same guard as the model
// endpoints: only http and https URLs whose names resolve to public addresses,
// checked again on the address each connection dials and on every redirect,
// which must also stay on the origin of the request (the client secret is not
// sent anywhere else). Hosts listed in ARTEX_LLM_PRIVATE_ENDPOINTS are allowed
// as there.
func (s *Server) oidcClient(guard *modelURLGuard) *http.Client {
	return &http.Client{
		Transport:     &guardedModelTransport{guard: guard, base: s.modelTransport(guard, nil), checkURL: true},
		CheckRedirect: sameOriginModelRedirects{guard}.CheckRedirect,
		Timeout:       oidcHTTPTimeout,
	}
}

func httpsURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

// errOIDCEndpoint: the discovery document lacks an endpoint or names one that
// is not https.
var errOIDCEndpoint = errors.New("the discovery document names an endpoint that is missing or not https")

// oidcDiscover reads the provider's discovery document and builds its ID token
// verifier (issuer, audience = the client id, signature, expiry). The issuer
// and every endpoint the document names must be https.
func (s *Server) oidcDiscover(ctx context.Context, p *db.IdentityProvider) (*oidc.Provider, *oidc.IDTokenVerifier, *http.Client, error) {
	if p.ClientID == "" || p.RedirectURL == "" || !httpsURL(p.Issuer) {
		return nil, nil, nil, errors.New("the provider needs an https issuer, a client id and a redirect URL")
	}
	guard := newModelURLGuard(s)
	if _, err := guard.validateURL(ctx, p.Issuer, "issuer"); err != nil {
		return nil, nil, nil, err
	}
	client := s.oidcClient(guard)
	// The caller's cancellation does not apply: the result is shared.
	ctx, cancel := context.WithTimeout(oidc.ClientContext(context.WithoutCancel(ctx), client), oidcHTTPTimeout)
	defer cancel()
	provider, err := oidc.NewProvider(ctx, p.Issuer)
	if err != nil {
		return nil, nil, nil, err
	}
	var meta struct {
		JWKSURI string `json:"jwks_uri"`
	}
	if err := provider.Claims(&meta); err != nil {
		return nil, nil, nil, err
	}
	if ep := provider.Endpoint(); !httpsURL(ep.AuthURL) || !httpsURL(ep.TokenURL) || !httpsURL(meta.JWKSURI) {
		return nil, nil, nil, errOIDCEndpoint
	}
	return provider, provider.Verifier(&oidc.Config{ClientID: p.ClientID}), client, nil
}

// oidcSetup returns the discovered provider for p's revision, discovering it
// again when the revision, issuer or client id changed. A failed discovery is
// remembered for oidcRetryAfter and is an error, never a panic.
func (s *Server) oidcSetup(ctx context.Context, p *db.IdentityProvider) (*oidcProvider, error) {
	o := &s.oidc
	o.buildMu.Lock()
	defer o.buildMu.Unlock()
	if c := o.cached; c != nil && c.matches(p) && (c.err == nil || time.Since(c.at) < oidcRetryAfter) {
		return c, c.err
	}
	c := &oidcProvider{id: p.ID, revision: p.Revision, issuer: p.Issuer, clientID: p.ClientID, at: time.Now()}
	c.provider, c.verifier, c.client, c.err = s.oidcDiscover(ctx, p)
	o.cached = c
	return c, c.err
}

// oidcOAuth is the OAuth client of provider p. ok is false when the provider's
// scopes leave out openid: that is a bad provider configuration, refused like an
// undiscoverable one, since without it no ID token comes back.
func oidcOAuth(p *db.IdentityProvider, pc *oidcProvider) (conf *oauth2.Config, ok bool) {
	scopes := strings.Fields(p.Scopes)
	if !slices.Contains(scopes, oidc.ScopeOpenID) {
		return nil, false
	}
	return &oauth2.Config{
		ClientID: p.ClientID, ClientSecret: p.ClientSecret, Endpoint: pc.provider.Endpoint(),
		RedirectURL: p.RedirectURL, Scopes: scopes,
	}, true
}

// GET /api/auth/oidc/login — starts a sign-in: stores the transaction, sets
// the binding cookie and redirects to the provider. 404 when single sign-on is
// not configured; a provider that cannot be used sends the browser to the login
// page with an error code.
func (s *Server) oidcLogin(w http.ResponseWriter, r *http.Request) {
	p := s.oidcActive(w)
	if p == nil {
		return
	}
	cookie := s.oidcCookieFor(r, p)
	pc, err := s.oidcSetup(r.Context(), p)
	if err != nil {
		s.oidcFail(w, cookie, ssoErrProvider, "the provider could not be discovered")
		return
	}
	conf, ok := oidcOAuth(p, pc)
	if !ok {
		s.oidcFail(w, cookie, ssoErrProvider, "the provider's scopes do not include openid")
		return
	}
	state, err1 := oidcRandom()
	nonce, err2 := oidcRandom()
	binding, err3 := oidcRandom()
	if err := errors.Join(err1, err2, err3); err != nil {
		s.oidcFail(w, cookie, ssoErrUnavailable, "no random bytes")
		return
	}
	verifier := oauth2.GenerateVerifier()
	now := time.Now()
	if !s.oidc.putTx(state, &oidcTx{
		nonce: nonce, verifier: verifier, providerID: p.ID, revision: p.Revision, purpose: oidcPurposeLogin,
		cookie: cookie, ip: clientIP(r, s.trustedProxies), created: now, binding: sha256.Sum256([]byte(binding)),
	}, now) {
		s.oidcDeny(w, ssoErrRateLimited, "too many sign-ins in progress")
		return
	}
	oidcSetCookie(w, cookie, binding, int(oidcTxTTL/time.Second))
	redirectTo(w, conf.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce)))
}

// oidcRoles maps the groups claim to roles: one per slot whose group the user
// is in, most privileged first. ok is false unless the claim is a JSON array of
// strings; a missing claim, a string, a number or an array with anything else
// in it grants nothing. An empty slot matches no group.
func oidcRoles(p *db.IdentityProvider, claims map[string]json.RawMessage) (roles []string, ok bool) {
	var groups []any
	if json.Unmarshal(claims[p.GroupsClaim], &groups) != nil || groups == nil {
		return nil, false
	}
	member := map[string]bool{}
	for _, g := range groups {
		name, isString := g.(string)
		if !isString {
			return nil, false
		}
		member[name] = true
	}
	for _, role := range db.RoleOrder {
		if g := p.GroupFor(role); g != "" && member[g] {
			roles = append(roles, role)
		}
	}
	return roles, true
}

// claimString returns the string claim name, or "" when it is absent or not a string.
func claimString(claims map[string]json.RawMessage, name string) string {
	var v string
	if json.Unmarshal(claims[name], &v) != nil {
		return ""
	}
	return v
}

// GET /api/auth/oidc/callback — the provider's redirect. Every failure
// redirects to /login/#sso_error=<code>, whether or not single sign-on is still
// active: this is a browser navigation, which would show a JSON body as text.
// See the file comment. The attempt is taken from the store first, so a state
// works once whatever else is wrong with the request.
func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	// Every outcome of this handler is a redirect to the login page; the audit
	// event is written from it when the handler is done (auditOIDCCallback).
	var subject int64 // the user the sign-in is about, once known
	var counted bool  // the attempt was counted by the login limiter, which bounds what follows
	defer func() { s.auditOIDCCallback(r, w.Header().Get("Location"), subject, counted) }()
	if s.m.pg == nil {
		s.oidcDeny(w, ssoErrUnavailable, "no data source")
		return
	}
	// A test sign-in of the draft provider has its own handler: it does not
	// need an active provider, and never signs anyone in.
	if s.oidc.peekPurpose(r.URL.Query().Get("state"), time.Now()) == oidcPurposeTest {
		s.oidcTestCallback(w, r)
		return
	}
	p, err := s.m.pg.GetActiveProvider()
	if err != nil {
		logSessionStoreError("identity provider lookup", err)
		s.oidcDeny(w, ssoErrUnavailable, "the provider could not be read")
		return
	}
	if p == nil {
		s.oidcDeny(w, ssoErrProvider, "single sign-on is not configured")
		return
	}
	ip := clientIP(r, s.trustedProxies)
	if wait := s.loginLimit.allow(ip); wait > 0 {
		setRetryAfter(w, wait)
		s.oidcDeny(w, ssoErrRateLimited, "rate limited")
		return
	}
	counted = true
	q := r.URL.Query()
	now := time.Now()
	tx, ok := s.oidc.takeTx(q.Get("state"), now)
	if !ok {
		// The limiter counted this, but no attempt of ours is behind it: the
		// audit row is throttled like any other that a client can repeat.
		counted = false
		s.oidcDeny(w, ssoErrState, "unknown, expired or replayed state")
		return
	}
	// Only the cookie the attempt set, by name: a cookie of another name, or a
	// plain one planted next to a __Host- one, is not the browser's.
	cookie := tx.cookie
	c, err := r.Cookie(cookie)
	if err != nil || subtle.ConstantTimeCompare(tx.binding[:], bindingHash(c.Value)) != 1 {
		s.oidcFail(w, cookie, ssoErrState, "the browser is not the one that started the sign-in")
		return
	}
	if tx.purpose != oidcPurposeLogin || tx.providerID != p.ID || tx.revision != p.Revision {
		s.oidcFail(w, cookie, ssoErrState, "the provider changed during the sign-in")
		return
	}
	if q.Get("error") != "" || q.Get("code") == "" {
		s.oidcFail(w, cookie, ssoErrProvider, "the provider returned an error")
		return
	}
	pc, err := s.oidcSetup(r.Context(), p)
	if err != nil {
		s.oidcFail(w, cookie, ssoErrProvider, "the provider could not be discovered")
		return
	}
	idt, claims, failCode, reason := s.oidcRedeem(r, p, pc, tx, q.Get("code"))
	if failCode != "" {
		s.oidcFail(w, cookie, failCode, reason)
		return
	}
	pg := s.m.pg
	// Everything below that writes happens under the provider this callback
	// began with (pin), in one transaction: a provider replaced meanwhile
	// leaves no user, role or session behind.
	pin := db.ProviderPin{ID: p.ID, Revision: p.Revision}
	roles, ok := oidcRoles(p, claims)
	if !ok || len(roles) == 0 {
		// A user the groups no longer allow loses the roles an earlier
		// sign-in gave, and the sessions that rest on them, so nothing already
		// open keeps working.
		id, err := pg.DenyOIDCSignIn(pin, idt.Issuer, idt.Subject)
		if errors.Is(err, db.ErrProviderChanged) {
			s.oidcFail(w, cookie, ssoErrUnavailable, "the provider changed during the sign-in")
			return
		}
		if err != nil {
			logSessionStoreError("dropping the roles of a denied sign-in", err)
		} else if id != 0 {
			subject = id
			s.sessCache.revokedUser(id)
		}
		s.oidcFail(w, cookie, ssoErrGroups, "the groups claim grants no role")
		return
	}
	version, ok := s.sessionVersion()
	if !ok {
		s.oidcFail(w, cookie, ssoErrUnavailable, "the password version could not be read")
		return
	}
	seed, err := s.newSessionSeed(r, pg, time.Duration(p.SessionTTLSeconds)*time.Second)
	if err != nil {
		logSessionStoreError("creating a single sign-on session", err)
		s.oidcFail(w, cookie, ssoErrUnavailable, "the session could not be created")
		return
	}
	user, err := pg.SignInOIDC(pin, idt.Issuer, idt.Subject, db.OIDCClaims{
		PreferredUsername: claimString(claims, "preferred_username"),
		Email:             claimString(claims, "email"),
		Name:              claimString(claims, "name"),
	}, roles, seed)
	if errors.Is(err, db.ErrProviderChanged) {
		s.oidcFail(w, cookie, ssoErrUnavailable, "the provider changed during the sign-in")
		return
	}
	if errors.Is(err, db.ErrUserDisabled) { // disabled since it was read
		s.oidcFail(w, cookie, ssoErrDisabled, "the account is disabled")
		return
	}
	if err != nil {
		logSessionStoreError("signing a single sign-on user in", err)
		s.oidcFail(w, cookie, ssoErrUnavailable, "the user could not be signed in")
		return
	}
	// The sign-in replaced the user's provider roles: the sessions the user
	// already has see them now, not after sessionRecheck.
	subject = user.ID
	s.sessCache.revokedUser(user.ID)
	if user.DisabledAt != nil {
		s.oidcFail(w, cookie, ssoErrDisabled, "the account is disabled")
		return
	}
	idle := max(time.Duration(p.IdleTTLSeconds)*time.Second, oidcMinIdle)
	session, err := s.signNewSession(pg, version, user.ID, seed, idle)
	if err != nil {
		logSessionStoreError("creating a single sign-on session", err)
		s.oidcFail(w, cookie, ssoErrUnavailable, "the session could not be created")
		return
	}
	code, err := oidcRandom()
	if err != nil || !s.oidc.putHandoff(code, &oidcHandoff{token: session, cookie: cookie, binding: tx.binding, expires: now.Add(oidcHandoffTTL)}, now) {
		s.oidcFail(w, cookie, ssoErrUnavailable, "no room for the handoff")
		return
	}
	log.Printf("[auth] signed in through single sign-on: user %d", user.ID)
	// The cookie must outlive the handoff, which can be later than the
	// transaction's own 10 minutes were meant to cover.
	oidcSetCookie(w, cookie, c.Value, int(oidcHandoffTTL/time.Second)+30)
	redirectTo(w, oidcLoginPage+"#handoff="+code)
}

// oidcRedeem exchanges the authorization code of a callback for the ID token
// of the sign-in tx, with provider p (discovered as pc), and checks the token:
// signature, issuer, audience, expiry, the nonce of tx and, with several
// audiences, the authorized party. It returns the token and its claims. A
// failure is the ssoErr code the browser is told and a fixed reason for the
// log, and the code is empty on success. A test sign-in uses it too
// (oidcTestCallback), so both check a token the same way.
func (s *Server) oidcRedeem(r *http.Request, p *db.IdentityProvider, pc *oidcProvider, tx *oidcTx, code string) (idt *oidc.IDToken, claims map[string]json.RawMessage, failCode, reason string) {
	ctx, cancel := context.WithTimeout(oidc.ClientContext(r.Context(), pc.client), oidcHTTPTimeout)
	defer cancel()
	conf, ok := oidcOAuth(p, pc)
	if !ok {
		return nil, nil, ssoErrProvider, "the provider's scopes do not include openid"
	}
	tok, err := conf.Exchange(ctx, code, oauth2.VerifierOption(tx.verifier))
	if err != nil {
		return nil, nil, ssoErrProvider, "the code exchange failed"
	}
	rawID, _ := tok.Extra("id_token").(string)
	if rawID == "" {
		return nil, nil, ssoErrToken, "the token response has no ID token"
	}
	idt, err = pc.verifier.Verify(ctx, rawID)
	if err != nil {
		var expired *oidc.TokenExpiredError
		if errors.As(err, &expired) {
			return nil, nil, ssoErrToken, "the ID token has expired"
		}
		return nil, nil, ssoErrToken, "the ID token did not verify"
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(tx.nonce)) != 1 || idt.Subject == "" {
		return nil, nil, ssoErrToken, "the ID token does not match the sign-in"
	}
	if err := idt.Claims(&claims); err != nil {
		return nil, nil, ssoErrToken, "the ID token claims could not be read"
	}
	// With several audiences the token must say which party it was issued to
	// (OpenID Connect Core 3.1.3.7), and that is this client.
	if len(idt.Audience) > 1 && claimString(claims, "azp") != p.ClientID {
		return nil, nil, ssoErrToken, "the ID token has several audiences and is not authorized for this client"
	}
	return idt, claims, "", ""
}

func bindingHash(value string) []byte {
	h := sha256.Sum256([]byte(value))
	return h[:]
}

// POST /api/auth/oidc/exchange {"handoff": code} — trades the one-time code
// from the callback for the session token, once, and only from the browser the
// sign-in started in. A code that is wrong, expired, already used or from
// another browser gets the same 401.
func (s *Server) oidcExchange(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	// Whether single sign-on is on needs no client secret, so a secret that
	// cannot be opened does not stop a sign-in that already succeeded.
	on, err := s.ssoActive()
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !on {
		writeErr(w, 404, errSSONotConfigured)
		return
	}
	ip := clientIP(r, s.trustedProxies)
	if wait := s.loginLimit.allow(ip); wait > 0 {
		secs := setRetryAfter(w, wait)
		writeErr(w, 429, "Too many sign-in attempts, try again in "+strconv.Itoa(secs)+" seconds")
		return
	}
	var req struct {
		Handoff string `json:"handoff"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	// Whichever binding cookie the browser sends, the handoff accepts only the
	// one of the name it was made with.
	for _, name := range []string{oidcCookieHost, oidcCookieName} {
		c, err := r.Cookie(name)
		if err != nil {
			continue
		}
		var binding [sha256.Size]byte
		copy(binding[:], bindingHash(c.Value))
		if token, ok := s.oidc.takeHandoff(req.Handoff, name, binding, time.Now()); ok {
			oidcSetCookie(w, name, "", -1)
			s.loginLimit.reset(ip)
			writeJSON(w, 200, map[string]any{"token": token})
			return
		}
	}
	writeErr(w, 401, errHandoffInvalid)
}
