package server

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/server/perm"
)

const (
	idpClientID     = "artex-client"
	idpClientSecret = "idp-secret-value"
	idpProviderID   = "okta-test"
	ssoRedirectURL  = "https://artex.example/api/auth/oidc/callback"
	// idpSentinel stands for text only the provider could have written: it must
	// reach neither a response nor a log line.
	idpSentinel = "SENTINEL-FROM-THE-PROVIDER"
)

// idpBehavior is what the mock provider does on its next request. A test sets
// it before the flow it checks.
type idpBehavior struct {
	failDiscovery  bool
	discoveryIss   string // issuer the discovery document claims, when not its own URL
	httpEndpoint   bool   // discovery names an http token endpoint
	mutate         func(claims map[string]any)
	signWithOther  bool   // sign the ID token with a key the JWKS does not list
	forgeAlg       string // "none", or "HS256" keyed with the client secret, instead of RS256
	noIDToken      bool   // answer the code exchange without an ID token
	tokenRedirect  string // answer the code exchange with a redirect there
	tokenErrorText string // answer the code exchange with this error description
	onToken        func() // runs when the token endpoint is called, before it answers
}

type idpGrant struct {
	nonce, challenge, redirect string
	claims                     map[string]any
}

// mockIdP is an OpenID Connect provider over TLS on a loopback port: discovery,
// keys, and a token endpoint that checks the client, the redirect URI and the
// PKCE verifier. The test plays the user's browser.
type mockIdP struct {
	srv           *httptest.Server
	key, otherKey *rsa.PrivateKey
	discoveryHits atomic.Int32
	tokenHits     atomic.Int32

	mu          sync.Mutex
	behavior    idpBehavior
	codes       map[string]*idpGrant
	lastIDToken string
}

var idpKeys struct {
	once       sync.Once
	good, evil *rsa.PrivateKey
	err        error
}

func idpTestKeys(t *testing.T) (good, evil *rsa.PrivateKey) {
	t.Helper()
	idpKeys.once.Do(func() {
		idpKeys.good, idpKeys.err = rsa.GenerateKey(rand.Reader, 2048)
		if idpKeys.err == nil {
			idpKeys.evil, idpKeys.err = rsa.GenerateKey(rand.Reader, 2048)
		}
	})
	if idpKeys.err != nil {
		t.Fatalf("generate keys: %v", idpKeys.err)
	}
	return idpKeys.good, idpKeys.evil
}

func signRS256(key *rsa.PrivateKey, claims map[string]any) (string, error) {
	enc := base64.RawURLEncoding
	head, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "k1"})
	body, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	in := enc.EncodeToString(head) + "." + enc.EncodeToString(body)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	return in + "." + enc.EncodeToString(sig), err
}

// forgeJWT signs claims as someone without the provider's key would: not at
// all ("none"), or HS256 with a secret they know (the client secret).
func forgeJWT(alg string, key []byte, claims map[string]any) (string, error) {
	enc := base64.RawURLEncoding
	head, _ := json.Marshal(map[string]string{"alg": alg, "typ": "JWT", "kid": "k1"})
	body, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	in := enc.EncodeToString(head) + "." + enc.EncodeToString(body)
	if alg == "none" {
		return in + ".", nil
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(in))
	return in + "." + enc.EncodeToString(mac.Sum(nil)), nil
}

func newMockIdP(t *testing.T) *mockIdP {
	t.Helper()
	good, evil := idpTestKeys(t)
	i := &mockIdP{key: good, otherKey: evil, codes: map[string]*idpGrant{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", i.discovery)
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		enc := base64.RawURLEncoding
		writeJSON(w, 200, map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k1",
			"n": enc.EncodeToString(good.N.Bytes()), "e": enc.EncodeToString(big.NewInt(int64(good.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/token", i.token)
	i.srv = httptest.NewTLSServer(mux)
	t.Cleanup(i.srv.Close)
	return i
}

func (i *mockIdP) behave(f func(b *idpBehavior)) {
	i.mu.Lock()
	defer i.mu.Unlock()
	f(&i.behavior)
}

func (i *mockIdP) current() idpBehavior {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.behavior
}

func (i *mockIdP) discovery(w http.ResponseWriter, _ *http.Request) {
	i.discoveryHits.Add(1)
	b := i.current()
	if b.failDiscovery {
		http.Error(w, idpSentinel, 500)
		return
	}
	iss, tokenURL := i.srv.URL, i.srv.URL+"/token"
	if b.discoveryIss != "" {
		iss = b.discoveryIss
	}
	if b.httpEndpoint {
		tokenURL = "http://idp.example/token"
	}
	writeJSON(w, 200, map[string]any{
		"issuer": iss, "authorization_endpoint": i.srv.URL + "/authorize", "token_endpoint": tokenURL,
		"jwks_uri": i.srv.URL + "/keys", "response_types_supported": []string{"code"},
		"subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"},
	})
}

func (i *mockIdP) token(w http.ResponseWriter, r *http.Request) {
	i.tokenHits.Add(1)
	b := i.current()
	if b.onToken != nil {
		b.onToken()
	}
	if b.tokenRedirect != "" {
		http.Redirect(w, r, b.tokenRedirect, http.StatusFound)
		return
	}
	reject := func(code int, e string) {
		desc := idpSentinel
		if b.tokenErrorText != "" {
			desc = b.tokenErrorText
		}
		writeJSON(w, code, map[string]string{"error": e, "error_description": desc})
	}
	if err := r.ParseForm(); err != nil {
		reject(400, "invalid_request")
		return
	}
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id != idpClientID || secret != idpClientSecret {
		reject(401, "invalid_client")
		return
	}
	code := r.PostForm.Get("code")
	i.mu.Lock()
	g := i.codes[code]
	delete(i.codes, code) // a code works once
	i.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if g == nil || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("redirect_uri") != g.redirect ||
		base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		reject(400, "invalid_grant")
		return
	}
	out := map[string]any{"access_token": "idp-access-token-value", "token_type": "Bearer", "expires_in": 300}
	if !b.noIDToken {
		now := time.Now()
		claims := map[string]any{"iss": i.srv.URL, "aud": idpClientID, "iat": now.Unix(),
			"exp": now.Add(5 * time.Minute).Unix(), "nonce": g.nonce}
		maps.Copy(claims, g.claims)
		if b.mutate != nil {
			b.mutate(claims)
		}
		key := i.key
		if b.signWithOther {
			key = i.otherKey
		}
		var idt string
		var err error
		if b.forgeAlg != "" {
			idt, err = forgeJWT(b.forgeAlg, []byte(idpClientSecret), claims)
		} else {
			idt, err = signRS256(key, claims)
		}
		if err != nil {
			reject(500, "server_error")
			return
		}
		i.mu.Lock()
		i.lastIDToken = idt
		i.mu.Unlock()
		out["id_token"] = idt
	}
	writeJSON(w, 200, out)
}

// authorize plays the user's visit to the provider: it checks the
// authorization request in loc and returns the query of the callback the
// provider would redirect to, with a code that stands for claims.
func (i *mockIdP) authorize(t *testing.T, loc string, claims map[string]any) string {
	t.Helper()
	u, err := url.Parse(loc)
	if err != nil || !strings.HasPrefix(loc, i.srv.URL+"/authorize?") {
		t.Fatalf("login redirects to %q, want the provider's authorization endpoint", loc)
	}
	q := u.Query()
	for k, want := range map[string]string{"response_type": "code", "client_id": idpClientID,
		"redirect_uri": ssoRedirectURL, "code_challenge_method": "S256"} {
		if q.Get(k) != want {
			t.Fatalf("authorization request %s = %q, want %q", k, q.Get(k), want)
		}
	}
	if !slices.Contains(strings.Fields(q.Get("scope")), "openid") {
		t.Fatalf("authorization request scope = %q, want openid in it", q.Get("scope"))
	}
	for _, k := range []string{"state", "nonce", "code_challenge"} {
		if len(q.Get(k)) < 40 {
			t.Fatalf("authorization request %s = %q, want 256 random bits", k, q.Get(k))
		}
	}
	if strings.Contains(loc, idpClientSecret) {
		t.Fatalf("the client secret is in the authorization URL")
	}
	code := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("code-%d-%d", time.Now().UnixNano(), len(i.codes))))
	i.mu.Lock()
	i.codes[code] = &idpGrant{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), claims: claims}
	i.mu.Unlock()
	return url.Values{"code": {code}, "state": {q.Get("state")}}.Encode()
}

// ssoClaims is the identity a user presents: the claims the ID token carries
// besides the standard ones. Without groups the claim is absent.
func ssoClaims(sub string, groups ...string) map[string]any {
	c := map[string]any{"sub": sub, "preferred_username": sub, "email": sub + "@example.com", "name": "User " + sub}
	if groups != nil {
		c["groups"] = groups
	}
	return c
}

// ssoEnv is a Server with a PostgreSQL store, a mock provider the guard lets
// it reach, and a provider row for it.
type ssoEnv struct {
	t     *testing.T
	s     *Server
	h     http.Handler
	idp   *mockIdP
	login func() string // password login of ARTEX, in local mode
	n     atomic.Int32
}

func newSSOEnv(t *testing.T, active bool) *ssoEnv {
	t.Helper()
	s, login := sessionTestServer(t)
	idp := newMockIdP(t)
	pool := x509.NewCertPool()
	pool.AddCert(idp.srv.Certificate())
	s.allowLoopbackModels, s.modelRootCAs = true, pool
	pg := s.m.pg
	state := "draft"
	if active {
		state = "active"
	}
	if _, err := pg.Exec(`DELETE FROM identity_providers`); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`INSERT INTO identity_providers (id, state, issuer, client_id, client_secret, redirect_url,
admin_group, operator_group, session_ttl_seconds, idle_ttl_seconds)
VALUES ($1, $2, $3, $4, $5, $6, 'artex-admins', 'artex-ops', 7200, 600)`,
		idpProviderID, state, idp.srv.URL, idpClientID, idpClientSecret, ssoRedirectURL); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM users WHERE id IN (SELECT user_id FROM user_identities WHERE provider_id=$1)`, idp.srv.URL)
		_, _ = pg.Exec(`DELETE FROM identity_providers WHERE id=$1`, idpProviderID)
	})
	return &ssoEnv{t: t, s: s, h: s.Handler(), idp: idp, login: login}
}

func (e *ssoEnv) exec(query string, args ...any) {
	e.t.Helper()
	if _, err := e.s.m.pg.Exec(query, args...); err != nil {
		e.t.Fatalf("%s: %v", query, err)
	}
}

// do sends a request through the production handler. Every call comes from a
// different address unless ip is set, so the login limiter does not mix tests.
func (e *ssoEnv) do(method, target, body, ip string, c *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if ip == "" {
		n := e.n.Add(1)
		ip = fmt.Sprintf("198.51.%d.%d", n/250, n%250+1)
	}
	r.RemoteAddr = ip + ":4000"
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if c != nil {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func cookieNamed(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// start is the browser's visit to /api/auth/oidc/login: the provider URL it is
// sent to, and the cookie it is given.
func (e *ssoEnv) start() (string, *http.Cookie) {
	e.t.Helper()
	w := e.do("GET", "/api/auth/oidc/login", "", "", nil)
	c := cookieNamed(w, oidcCookieHost)
	if w.Code != 302 || c == nil || c.Value == "" {
		e.t.Fatalf("login = %d %q cookie %v, want a redirect and the binding cookie", w.Code, w.Header().Get("Location"), c)
	}
	return w.Header().Get("Location"), c
}

func (e *ssoEnv) callback(query string, c *http.Cookie) *httptest.ResponseRecorder {
	return e.do("GET", "/api/auth/oidc/callback?"+query, "", "", c)
}

// signIn runs a whole sign-in up to the callback and returns its response, the
// browser's cookie and the callback query.
func (e *ssoEnv) signIn(claims map[string]any) (*httptest.ResponseRecorder, *http.Cookie, string) {
	e.t.Helper()
	loc, c := e.start()
	q := e.idp.authorize(e.t, loc, claims)
	return e.callback(q, c), c, q
}

func (e *ssoEnv) exchange(code string, c *http.Cookie) *httptest.ResponseRecorder {
	return e.do("POST", "/api/auth/oidc/exchange", `{"handoff":"`+code+`"}`, "", c)
}

// token signs in and exchanges the handoff: the session token.
func (e *ssoEnv) token(claims map[string]any) string {
	e.t.Helper()
	cb, c, _ := e.signIn(claims)
	return tokenOf(e.t, e.exchange(handoffOf(e.t, cb), c))
}

func (e *ssoEnv) get(path, token string) *httptest.ResponseRecorder {
	r := requestWithToken("GET", path, token)
	r.RemoteAddr = "203.0.113.5:4000"
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func (e *ssoEnv) identities() int {
	e.t.Helper()
	var n int
	if err := e.s.m.pg.QueryRow(`SELECT count(*) FROM user_identities WHERE provider_id=$1`, e.idp.srv.URL).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *ssoEnv) sessions() int {
	e.t.Helper()
	var n int
	if err := e.s.m.pg.QueryRow(`SELECT count(*) FROM user_sessions s JOIN user_identities i ON i.user_id = s.user_id
WHERE i.provider_id=$1`, e.idp.srv.URL).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func handoffOf(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	code, ok := strings.CutPrefix(w.Header().Get("Location"), "/login/#handoff=")
	if w.Code != 302 || !ok || code == "" {
		t.Fatalf("callback = %d %q, want a redirect with a handoff code", w.Code, w.Header().Get("Location"))
	}
	return code
}

func isHandoff(w *httptest.ResponseRecorder) bool {
	return w.Code == 302 && strings.HasPrefix(w.Header().Get("Location"), "/login/#handoff=")
}

// wantSSOError checks that a callback ended in exactly the fixed redirect for
// code, with no body.
func wantSSOError(t *testing.T, w *httptest.ResponseRecorder, code string) {
	t.Helper()
	if loc := w.Header().Get("Location"); w.Code != 302 || loc != "/login/#sso_error="+code || w.Body.Len() != 0 {
		t.Fatalf("callback = %d %q body %q, want a redirect to /login/#sso_error=%s and no body", w.Code, loc, w.Body.String(), code)
	}
}

func tokenOf(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var out struct {
		Token string `json:"token"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Token == "" {
		t.Fatalf("exchange = %d, want 200 and a token", w.Code)
	}
	return out.Token
}

// sinkLog collects the standard logger's output for the rest of the test.
func sinkLog(t *testing.T) *lockedBuffer {
	t.Helper()
	b := &lockedBuffer{}
	prev := log.Writer()
	log.SetOutput(b)
	t.Cleanup(func() { log.SetOutput(prev) })
	return b
}

// wantNoneOf fails when text holds any of the values.
func wantNoneOf(t *testing.T, what, text string, values ...string) {
	t.Helper()
	for _, v := range values {
		if v != "" && strings.Contains(text, v) {
			t.Fatalf("%s contains %q", what, v)
		}
	}
}

func parallel(n int, f func(i int)) {
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f(i)
		}()
	}
	wg.Wait()
}

// A sign-in runs from the login redirect through the callback and the handoff
// exchange to a session that works, carries the roles of the groups, lives as
// long as the provider says, and leaves no secret in a response or a log line.
func TestOIDCSignInEndToEnd(t *testing.T) {
	e := newSSOEnv(t, true)
	logs := sinkLog(t)

	loc, c := e.start()
	if c.Name != "__Host-artex_oidc" || c.Path != "/" || c.Domain != "" || !c.Secure || !c.HttpOnly ||
		c.SameSite != http.SameSiteLaxMode || c.MaxAge <= 0 {
		t.Errorf("binding cookie = %+v, want __Host-artex_oidc, Path=/, no Domain, Secure, HttpOnly, SameSite=Lax", c)
	}
	q := e.idp.authorize(t, loc, ssoClaims("sub-e2e", "artex-admins", "other"))
	cb := e.callback(q, c)
	code := handoffOf(t, cb)
	if cb.Body.Len() != 0 || cb.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("callback body %q cache-control %q, want no body and no-store", cb.Body.String(), cb.Header().Get("Cache-Control"))
	}
	ex := e.exchange(code, c)
	token := tokenOf(t, ex)

	if got := protectedStatus(e.s, token); got != 200 {
		t.Fatalf("the session token: status %d, want 200", got)
	}
	var me struct {
		Username string     `json:"username"`
		Source   string     `json:"source"`
		Roles    []roleJSON `json:"roles"`
	}
	if w := e.get("/api/auth/me", token); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &me) != nil {
		t.Fatalf("me = %d %s", w.Code, w.Body.String())
	}
	if me.Username != "sub-e2e" || me.Source != "oidc" || len(me.Roles) != 1 || me.Roles[0] != (roleJSON{Role: "admin", Source: "oidc"}) {
		t.Errorf("me = %+v, want user sub-e2e from oidc with the admin role", me)
	}

	claims, _ := parseSessionJWT(token, e.s.jwtKey)
	row, err := e.s.m.pg.GetSession(claims.ID)
	if err != nil || row == nil {
		t.Fatalf("session row: %v, %v", row, err)
	}
	if d := time.Until(row.ExpiresAt); d < 7190*time.Second || d > 7200*time.Second {
		t.Errorf("session lives %v, want the provider's 7200s", d)
	}
	if claims.Idle != 600 {
		t.Errorf("idle limit = %d, want the provider's 600s", claims.Idle)
	}

	e.idp.mu.Lock()
	idToken := e.idp.lastIDToken
	e.idp.mu.Unlock()
	everything := logs.String() + cb.Body.String() + ex.Header().Get("Set-Cookie") + loc
	wantNoneOf(t, "logs, callback and login responses", everything, code, token, idToken, idpClientSecret, "idp-access-token-value", q)
	if !strings.Contains(logs.String(), "signed in through single sign-on") {
		t.Errorf("logs = %q, want the sign-in recorded", logs.String())
	}
}

// Of any number of callbacks with one state at most one gets through, and the
// provider is asked for the code once.
func TestOIDCStateIsSingleUseUnderConcurrency(t *testing.T) {
	e := newSSOEnv(t, true)
	loc, c := e.start()
	q := e.idp.authorize(t, loc, ssoClaims("sub-race", "artex-admins"))
	results := make([]*httptest.ResponseRecorder, 16)
	parallel(len(results), func(i int) { results[i] = e.callback(q, c) })
	won := 0
	for _, w := range results {
		if isHandoff(w) {
			won++
		} else {
			wantSSOError(t, w, "state")
		}
	}
	if won != 1 || e.idp.tokenHits.Load() != 1 || e.identities() != 1 {
		t.Fatalf("%d of 16 callbacks signed in, %d code exchanges, %d identities; want 1, 1, 1", won, e.idp.tokenHits.Load(), e.identities())
	}
}

// A callback only counts in the browser that started the sign-in; any other
// request with the state, and a state that is unknown, expired or from before
// a settings change, ends in the same error, and a state is spent by the first
// request that names it.
func TestOIDCStateIsBoundToTheBrowser(t *testing.T) {
	e := newSSOEnv(t, true)
	claims := ssoClaims("sub-bind", "artex-admins")

	loc, c := e.start()
	q := e.idp.authorize(t, loc, claims)
	wantSSOError(t, e.callback(q, nil), "state")
	// The state is spent: the right browser cannot use it now either.
	wantSSOError(t, e.callback(q, c), "state")

	// Another browser's cookie.
	loc, c = e.start()
	q = e.idp.authorize(t, loc, claims)
	_, other := e.start()
	wantSSOError(t, e.callback(q, other), "state")
	wantSSOError(t, e.callback(q, c), "state")

	// A cookie that is not the binding value, a state that was never issued.
	loc, c = e.start()
	q = e.idp.authorize(t, loc, claims)
	wantSSOError(t, e.callback(q, &http.Cookie{Name: oidcCookieHost, Value: "guess"}), "state")
	stray := e.callback("code=x&state=never-issued", c)
	wantSSOError(t, stray, "state")
	if got := cookieNamed(stray, oidcCookieHost); got != nil {
		t.Errorf("a callback with a made-up state set the binding cookie %+v: it must not end the open sign-in", got)
	}
	wantSSOError(t, e.callback("", c), "state")

	// A sign-in left for longer than the transaction lives.
	loc, c = e.start()
	q = e.idp.authorize(t, loc, claims)
	e.s.oidc.mu.Lock()
	for _, tx := range e.s.oidc.txs {
		tx.created = tx.created.Add(-oidcTxTTL - time.Second)
	}
	e.s.oidc.mu.Unlock()
	wantSSOError(t, e.callback(q, c), "state")

	// A provider changed between the redirect and the callback.
	loc, c = e.start()
	q = e.idp.authorize(t, loc, claims)
	e.exec(`UPDATE identity_providers SET revision = revision + 1 WHERE id=$1`, idpProviderID)
	wantSSOError(t, e.callback(q, c), "state")

	if e.idp.tokenHits.Load() != 0 || e.identities() != 0 {
		t.Fatalf("%d code exchanges and %d identities after refused callbacks, want none", e.idp.tokenHits.Load(), e.identities())
	}

	// None of that spoiled the next sign-in.
	cb, _, _ := e.signIn(claims)
	handoffOf(t, cb)
}

// An ID token that is not the one this sign-in asked for is refused: another
// nonce, none, another audience, issuer or key, an expired one, no subject,
// and no ID token at all. Nothing is provisioned for them.
func TestOIDCIDTokenIsVerified(t *testing.T) {
	for name, b := range map[string]idpBehavior{
		"nonce of another sign-in":     {mutate: func(c map[string]any) { c["nonce"] = "the-nonce-of-another-sign-in-0123456789" }},
		"no nonce":                     {mutate: func(c map[string]any) { delete(c, "nonce") }},
		"another audience":             {mutate: func(c map[string]any) { c["aud"] = "another-client" }},
		"another issuer":               {mutate: func(c map[string]any) { c["iss"] = "https://evil.example" }},
		"expired":                      {mutate: func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }},
		"no subject":                   {mutate: func(c map[string]any) { delete(c, "sub") }},
		"another key":                  {signWithOther: true},
		"alg none":                     {forgeAlg: "none"},
		"HS256 with the client secret": {forgeAlg: "HS256"},
		"several audiences, no authorized party": {mutate: func(c map[string]any) {
			c["aud"] = []string{idpClientID, "another-client"}
		}},
		"several audiences, another authorized party": {mutate: func(c map[string]any) {
			c["aud"] = []string{idpClientID, "another-client"}
			c["azp"] = "another-client"
		}},
		"no ID token": {noIDToken: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newSSOEnv(t, true)
			e.idp.behave(func(x *idpBehavior) { *x = b })
			cb, _, _ := e.signIn(ssoClaims("sub-token", "artex-admins"))
			wantSSOError(t, cb, "token")
			if e.idp.tokenHits.Load() != 1 || e.identities() != 0 || e.sessions() != 0 {
				t.Fatalf("%d code exchanges, %d identities, %d sessions, want 1, 0, 0", e.idp.tokenHits.Load(), e.identities(), e.sessions())
			}
		})
	}
}

// The groups claim decides the roles, and only a claim that is an array of
// strings and names a configured group grants anything. A user it no longer
// allows loses the roles an earlier sign-in gave, and gets no session.
func TestOIDCGroupsDecideTheRoles(t *testing.T) {
	roles := func(e *ssoEnv, sub string) string {
		t.Helper()
		var id int64
		if err := e.s.m.pg.QueryRow(`SELECT user_id FROM user_identities WHERE provider_id=$1 AND subject=$2`, e.idp.srv.URL, sub).Scan(&id); err != nil {
			t.Fatalf("identity of %s: %v", sub, err)
		}
		bs, err := e.s.m.pg.ListRoles(id)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, b := range bs {
			out = append(out, b.Role+"/"+b.Source)
		}
		return strings.Join(out, ",")
	}

	t.Run("granted", func(t *testing.T) {
		e := newSSOEnv(t, true)
		for _, tc := range []struct {
			sub    string
			groups []string
			want   string
		}{
			{"u-admin", []string{"artex-admins"}, "admin/oidc"},
			{"u-ops", []string{"x", "artex-ops"}, "operator/oidc"},
			{"u-both", []string{"artex-ops", "artex-admins"}, "admin/oidc,operator/oidc"},
		} {
			cb, _, _ := e.signIn(ssoClaims(tc.sub, tc.groups...))
			handoffOf(t, cb)
			if got := roles(e, tc.sub); got != tc.want {
				t.Errorf("roles of %s = %q, want %q", tc.sub, got, tc.want)
			}
		}
		// The claim name is the provider's setting.
		e.exec(`UPDATE identity_providers SET groups_claim='roles' WHERE id=$1`, idpProviderID)
		c := ssoClaims("u-custom")
		c["roles"] = []string{"artex-ops"}
		c["groups"] = []string{"artex-admins"}
		cb, _, _ := e.signIn(c)
		handoffOf(t, cb)
		if got := roles(e, "u-custom"); got != "operator/oidc" {
			t.Errorf("roles from the configured claim = %q, want operator/oidc", got)
		}
	})

	t.Run("denied", func(t *testing.T) {
		e := newSSOEnv(t, true)
		for name, c := range map[string]map[string]any{
			"no groups claim":     ssoClaims("d1"),
			"empty array":         func() map[string]any { c := ssoClaims("d2"); c["groups"] = []string{}; return c }(),
			"a group of no role":  ssoClaims("d3", "everyone"),
			"a string, not array": func() map[string]any { c := ssoClaims("d4"); c["groups"] = "artex-admins"; return c }(),
			"a number in array":   func() map[string]any { c := ssoClaims("d5"); c["groups"] = []any{"artex-admins", 5}; return c }(),
			"an object": func() map[string]any {
				c := ssoClaims("d6")
				c["groups"] = map[string]bool{"artex-admins": true}
				return c
			}(),
			"a null claim":         func() map[string]any { c := ssoClaims("d7"); c["groups"] = nil; return c }(),
			"a case-different one": ssoClaims("d8", "ARTEX-ADMINS"),
		} {
			cb, _, _ := e.signIn(c)
			if loc := cb.Header().Get("Location"); loc != "/login/#sso_error=groups" {
				t.Errorf("%s: callback goes to %q, want #sso_error=groups", name, loc)
			}
		}
		// An empty slot grants nothing, even to the empty group name.
		e.exec(`UPDATE identity_providers SET admin_group='', operator_group='' WHERE id=$1`, idpProviderID)
		cb, _, _ := e.signIn(ssoClaims("d9", ""))
		wantSSOError(t, cb, "groups")
		if e.identities() != 0 || e.sessions() != 0 {
			t.Fatalf("%d identities and %d sessions after denied sign-ins, want none", e.identities(), e.sessions())
		}
	})

	t.Run("revoked", func(t *testing.T) {
		e := newSSOEnv(t, true)
		cb, _, _ := e.signIn(ssoClaims("u-gone", "artex-admins"))
		handoffOf(t, cb)
		var id int64
		if err := e.s.m.pg.QueryRow(`SELECT user_id FROM user_identities WHERE subject='u-gone'`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		// A role an operator set by hand is not the provider's to take away.
		e.exec(`INSERT INTO role_bindings (user_id, role, source) VALUES ($1, 'approver', 'local')`, id)
		sessions := e.sessions()
		cb, _, _ = e.signIn(ssoClaims("u-gone", "everyone"))
		wantSSOError(t, cb, "groups")
		if got := roles(e, "u-gone"); got != "approver/local" {
			t.Errorf("roles after losing the group = %q, want only approver/local", got)
		}
		if e.sessions() != sessions {
			t.Errorf("a denied sign-in opened a session")
		}
	})
}

// A disabled account can be signed in at the provider and still gets no
// session.
func TestOIDCDisabledAccountGetsNoSession(t *testing.T) {
	e := newSSOEnv(t, true)
	e.token(ssoClaims("sub-off", "artex-admins"))
	e.exec(`UPDATE users SET disabled_at=now() WHERE id=(SELECT user_id FROM user_identities WHERE subject='sub-off')`)
	sessions := e.sessions()
	cb, _, _ := e.signIn(ssoClaims("sub-off", "artex-admins"))
	wantSSOError(t, cb, "disabled")
	if e.sessions() != sessions {
		t.Fatalf("sessions %d -> %d, want no new session for a disabled account", sessions, e.sessions())
	}
}

// A handoff code is the session token's only way out of the server: it works
// once, only in the browser that signed in, and only for a minute, however
// many requests race for it.
func TestOIDCHandoffIsSingleUse(t *testing.T) {
	e := newSSOEnv(t, true)

	cb, c, _ := e.signIn(ssoClaims("sub-hand", "artex-admins"))
	code := handoffOf(t, cb)
	if w := e.exchange(code, nil); w.Code != 401 {
		t.Fatalf("exchange without the cookie = %d, want 401", w.Code)
	}
	if w := e.exchange(code, &http.Cookie{Name: oidcCookieHost, Value: "another-browser"}); w.Code != 401 {
		t.Fatalf("exchange from another browser = %d, want 401", w.Code)
	}
	// Holding only the code spends nothing: the owner can still use it.
	first := e.exchange(code, c)
	token := tokenOf(t, first)
	if got := first.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("exchange cache-control = %q, want no-store", got)
	}
	replay := e.exchange(code, c)
	if replay.Code != 401 || strings.Contains(replay.Body.String(), token) {
		t.Fatalf("replayed exchange = %d, want 401 and no token", replay.Code)
	}

	cb, c, _ = e.signIn(ssoClaims("sub-hand", "artex-admins"))
	code = handoffOf(t, cb)
	results := make([]*httptest.ResponseRecorder, 16)
	parallel(len(results), func(i int) { results[i] = e.exchange(code, c) })
	won := 0
	for _, w := range results {
		switch w.Code {
		case 200:
			won++
		case 401:
		default:
			t.Fatalf("racing exchange = %d, want 200 or 401", w.Code)
		}
	}
	if won != 1 {
		t.Fatalf("%d of 16 racing exchanges got a token, want exactly 1", won)
	}

	cb, c, _ = e.signIn(ssoClaims("sub-hand", "artex-admins"))
	code = handoffOf(t, cb)
	e.s.oidc.mu.Lock()
	for _, h := range e.s.oidc.handoffs {
		h.expires = time.Now().Add(-time.Second)
	}
	e.s.oidc.mu.Unlock()
	if w := e.exchange(code, c); w.Code != 401 {
		t.Fatalf("exchange after the handoff expired = %d, want 401", w.Code)
	}

	for _, body := range []string{``, `{}`, `{"handoff":""}`, `{"handoff":"made-up"}`, `not json`} {
		if w := e.do("POST", "/api/auth/oidc/exchange", body, "", c); w.Code != 401 && w.Code != 400 {
			t.Errorf("exchange of %q = %d, want a refusal", body, w.Code)
		}
	}
}

// A provider's error, a code it refuses, text it sends and a redirect it
// answers with all end in one fixed redirect: nothing it said is repeated in a
// response or a log line, and the client secret goes nowhere else.
func TestOIDCProviderFailuresLeakNothing(t *testing.T) {
	cases := map[string]func(e *ssoEnv, loc string, c *http.Cookie) (*httptest.ResponseRecorder, string){
		"the user denied access": func(e *ssoEnv, loc string, c *http.Cookie) (*httptest.ResponseRecorder, string) {
			q := url.Values{"error": {"access_denied"}, "error_description": {idpSentinel}, "state": {mustState(e.t, loc)}}.Encode()
			return e.callback(q, c), q
		},
		"no code": func(e *ssoEnv, loc string, c *http.Cookie) (*httptest.ResponseRecorder, string) {
			q := url.Values{"state": {mustState(e.t, loc)}}.Encode()
			return e.callback(q, c), q
		},
		"a code the provider refuses": func(e *ssoEnv, loc string, c *http.Cookie) (*httptest.ResponseRecorder, string) {
			q := url.Values{"code": {"made-up-code-" + idpSentinel}, "state": {mustState(e.t, loc)}}.Encode()
			return e.callback(q, c), q
		},
		"a token endpoint that redirects away": func(e *ssoEnv, loc string, c *http.Cookie) (*httptest.ResponseRecorder, string) {
			elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				e.t.Errorf("the token request followed a redirect to another origin")
			}))
			e.t.Cleanup(elsewhere.Close)
			e.idp.behave(func(b *idpBehavior) { b.tokenRedirect = elsewhere.URL + "/steal" })
			q := e.idp.authorize(e.t, loc, ssoClaims("sub-leak", "artex-admins"))
			return e.callback(q, c), q
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			e := newSSOEnv(t, true)
			logs := sinkLog(t)
			loc, c := e.start()
			w, q := run(e, loc, c)
			wantSSOError(t, w, "provider")
			wantNoneOf(t, "logs", logs.String(), idpSentinel, idpClientSecret, "made-up-code", q, mustState(t, loc))
			if e.identities() != 0 {
				t.Fatalf("%d identities after a provider failure", e.identities())
			}
		})
	}
}

func mustState(t *testing.T, loc string) string {
	t.Helper()
	u, err := url.Parse(loc)
	if err != nil || u.Query().Get("state") == "" {
		t.Fatalf("no state in %q", loc)
	}
	return u.Query().Get("state")
}

// Every call to the provider goes through the model URL guard: with loopback
// not allowed, neither discovery nor the code exchange reaches it, and a
// discovery document that is not https, or that names another issuer, is not
// used. A provider that is down is not asked again for a few seconds.
func TestOIDCCallsGoThroughTheGuard(t *testing.T) {
	t.Run("discovery", func(t *testing.T) {
		e := newSSOEnv(t, true)
		e.s.allowLoopbackModels = false
		w := e.do("GET", "/api/auth/oidc/login", "", "", nil)
		wantSSOError(t, w, "provider")
		if e.idp.discoveryHits.Load() != 0 {
			t.Fatalf("a refused provider URL was requested %d times", e.idp.discoveryHits.Load())
		}
	})
	t.Run("code exchange", func(t *testing.T) {
		e := newSSOEnv(t, true)
		loc, c := e.start() // discovery is cached by now
		q := e.idp.authorize(t, loc, ssoClaims("sub-guard", "artex-admins"))
		e.s.allowLoopbackModels = false
		wantSSOError(t, e.callback(q, c), "provider")
		if e.idp.tokenHits.Load() != 0 {
			t.Fatalf("the token endpoint was requested %d times past the guard", e.idp.tokenHits.Load())
		}
	})
	t.Run("an http issuer", func(t *testing.T) {
		e := newSSOEnv(t, true)
		e.exec(`UPDATE identity_providers SET issuer=$1 WHERE id=$2`, strings.Replace(e.idp.srv.URL, "https:", "http:", 1), idpProviderID)
		wantSSOError(t, e.do("GET", "/api/auth/oidc/login", "", "", nil), "provider")
	})
	t.Run("an http endpoint in the document", func(t *testing.T) {
		e := newSSOEnv(t, true)
		e.idp.behave(func(b *idpBehavior) { b.httpEndpoint = true })
		wantSSOError(t, e.do("GET", "/api/auth/oidc/login", "", "", nil), "provider")
	})
	t.Run("another issuer in the document", func(t *testing.T) {
		e := newSSOEnv(t, true)
		e.idp.behave(func(b *idpBehavior) { b.discoveryIss = "https://evil.example" })
		wantSSOError(t, e.do("GET", "/api/auth/oidc/login", "", "", nil), "provider")
	})
	t.Run("a provider that is down", func(t *testing.T) {
		e := newSSOEnv(t, true)
		logs := sinkLog(t)
		e.idp.behave(func(b *idpBehavior) { b.failDiscovery = true })
		wantSSOError(t, e.do("GET", "/api/auth/oidc/login", "", "", nil), "provider")
		wantSSOError(t, e.do("GET", "/api/auth/oidc/login", "", "", nil), "provider")
		if got := e.idp.discoveryHits.Load(); got != 1 {
			t.Fatalf("a failed discovery was retried at once: %d requests, want 1", got)
		}
		wantNoneOf(t, "logs", logs.String(), idpSentinel)
		e.idp.behave(func(b *idpBehavior) { b.failDiscovery = false })
		e.s.oidc.buildMu.Lock()
		e.s.oidc.cached.at = time.Now().Add(-oidcRetryAfter - time.Second)
		e.s.oidc.buildMu.Unlock()
		e.start()
		if got := e.idp.discoveryHits.Load(); got != 2 {
			t.Fatalf("discovery after the retry delay: %d requests, want 2", got)
		}
	})
}

// While single sign-on is active no password path opens: login, first-time
// setup and password change are refused, status says oidc, and that holds
// when the provider's secret cannot be opened. With no active provider the
// password paths are as before.
func TestOIDCActiveProviderClosesPasswordSignIn(t *testing.T) {
	e := newSSOEnv(t, false)
	status := func() string {
		t.Helper()
		w := e.do("GET", "/api/auth/status", "", "", nil)
		var out struct {
			Mode string `json:"mode"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("status = %d %s", w.Code, w.Body.String())
		}
		return out.Mode
	}
	passwordPaths := func(want int) {
		t.Helper()
		w := e.do("POST", "/api/auth/login", `{"username":"ARTEX","password":"correct-horse-1"}`, "", nil)
		if w.Code != want || (want != 200 && strings.Contains(w.Body.String(), "token")) {
			t.Errorf("password login = %d %s, want %d", w.Code, w.Body.String(), want)
		}
		if w := e.do("POST", "/api/auth/init", `{"password":"another-horse-22","setup_token":"setup-ok"}`, "", nil); want == 403 && w.Code != 403 {
			t.Errorf("init = %d, want 403", w.Code)
		}
	}

	if got := status(); got != "local" {
		t.Fatalf("mode with no active provider = %q, want local", got)
	}
	old := e.login()
	passwordPaths(200)

	e.exec(`UPDATE identity_providers SET state='active' WHERE id=$1`, idpProviderID)
	if got := status(); got != "oidc" {
		t.Fatalf("mode with an active provider = %q, want oidc", got)
	}
	passwordPaths(403)
	r := requestWithToken("POST", "/api/auth/change-password", old)
	r.Body = io.NopCloser(strings.NewReader(`{"old_password":"correct-horse-1","new_password":"another-horse-22"}`))
	cp := httptest.NewRecorder()
	e.h.ServeHTTP(cp, r)
	if cp.Code != 403 {
		t.Errorf("change-password with a session = %d, want 403", cp.Code)
	}

	// A secret that cannot be opened stops sign-in, not the lockout.
	e.exec(`UPDATE identity_providers SET client_secret='enc:v1:not-a-sealed-value' WHERE id=$1`, idpProviderID)
	if got := status(); got != "oidc" {
		t.Errorf("mode with an unopenable secret = %q, want oidc", got)
	}
	passwordPaths(403)
	if w := e.do("GET", "/api/auth/oidc/login", "", "", nil); w.Code != 503 {
		t.Errorf("oidc login with an unopenable secret = %d, want 503", w.Code)
	}

	e.exec(`DELETE FROM identity_providers WHERE id=$1`, idpProviderID)
	if got := status(); got != "local" {
		t.Errorf("mode after the provider is gone = %q, want local", got)
	}
	passwordPaths(200)
}

// With no active provider login and exchange answer 404 and the callback, which
// a browser navigates to, redirects to the login page with an error code; they
// need no session when one is active, and a route that is not registered public
// needs one.
func TestOIDCRoutes(t *testing.T) {
	e := newSSOEnv(t, false)
	for _, r := range [][2]string{{"GET", "/api/auth/oidc/login"}, {"GET", "/api/auth/oidc/callback?state=x"}, {"POST", "/api/auth/oidc/exchange"}} {
		w := e.do(r[0], r[1], `{"handoff":"x"}`, "", nil)
		if r[1] == "/api/auth/oidc/callback?state=x" {
			// A browser navigation: an error page of JSON would be shown as text.
			wantSSOError(t, w, "provider")
		} else if w.Code != 404 {
			t.Errorf("%s %s with no active provider = %d, want 404", r[0], r[1], w.Code)
		}
	}
	routes := e.s.apiRoutes()
	for _, p := range []string{"GET /api/auth/oidc/login", "GET /api/auth/oidc/callback", "POST /api/auth/oidc/exchange"} {
		if routes.perms[p] != perm.Public {
			t.Errorf("route %q permission = %v, want public", p, routes.perms[p])
		}
	}
	if w := e.do("GET", "/api/auth/oidc/logout", "", "", nil); w.Code != 401 {
		t.Errorf("an unregistered path under /api/auth/oidc/ = %d, want 401", w.Code)
	}
}

// A session from single sign-on ends after the provider's idle time without
// use, never sooner than the floor, while a session in use goes on.
func TestOIDCSessionsEndWhenIdle(t *testing.T) {
	e := newSSOEnv(t, true)
	ageOf := func(token string, age string) {
		t.Helper()
		claims, _ := parseSessionJWT(token, e.s.jwtKey)
		e.exec(`UPDATE user_sessions SET last_seen_at = now() - $2::interval WHERE id=$1`, claims.ID, age)
	}

	idle := e.token(ssoClaims("sub-idle", "artex-admins"))
	ageOf(idle, "11 minutes")
	if got := protectedStatus(e.s, idle); got != 401 {
		t.Errorf("session unused for 11 minutes (limit 10) = %d, want 401", got)
	}
	used := e.token(ssoClaims("sub-idle", "artex-admins"))
	ageOf(used, "9 minutes")
	if got := protectedStatus(e.s, used); got != 200 {
		t.Errorf("session unused for 9 minutes (limit 10) = %d, want 200", got)
	}

	e.exec(`UPDATE identity_providers SET idle_ttl_seconds=30 WHERE id=$1`, idpProviderID)
	short := e.token(ssoClaims("sub-idle", "artex-admins"))
	if claims, _ := parseSessionJWT(short, e.s.jwtKey); claims.Idle != int64(oidcMinIdle/time.Second) {
		t.Errorf("idle limit of a 30s setting = %d, want the %v floor", claims.Idle, oidcMinIdle)
	}
}

// Callbacks count against the sign-in limiter of the client address.
func TestOIDCCallbacksAreRateLimited(t *testing.T) {
	e := newSSOEnv(t, true)
	for range loginMaxAttempts {
		wantSSOError(t, e.do("GET", "/api/auth/oidc/callback?state=guess", "", "192.0.2.77", nil), "state")
	}
	w := e.do("GET", "/api/auth/oidc/callback?state=guess", "", "192.0.2.77", nil)
	wantSSOError(t, w, "rate_limited")
	if w.Header().Get("Retry-After") == "" {
		t.Errorf("no Retry-After on a rate limited callback")
	}
}

// The stores of pending sign-ins stay bounded without breaking anyone else's
// sign-in: an address keeps its newest oidcTxPerIP transactions and loses its
// own oldest, a map full of live ones refuses a new start and drops nothing,
// expired ones make room, and a full set of live handoffs refuses a new one.
func TestOIDCStoresAreBounded(t *testing.T) {
	var o oidcState
	now := time.Now()
	put := func(state, ip string, age time.Duration) bool {
		return o.putTx(state, &oidcTx{ip: ip, created: now.Add(-age)}, now)
	}
	taken := func(state string) bool { _, ok := o.takeTx(state, now); return ok }

	// Per address: the oldest of that address goes, the others are untouched.
	for i := range oidcTxPerIP {
		if !put(fmt.Sprint("a-", i), "192.0.2.1", time.Duration(oidcTxPerIP-i)*time.Second) {
			t.Fatalf("start %d of one address refused below the per-address cap", i)
		}
	}
	if !put("b-0", "192.0.2.2", 0) || !put("a-new", "192.0.2.1", 0) {
		t.Fatal("a start was refused with the map nearly empty")
	}
	if taken("a-0") {
		t.Errorf("the oldest transaction of an address at its cap survived")
	}
	if !taken("a-1") || !taken("a-new") || !taken("b-0") {
		t.Errorf("a newer transaction of the address, or another address's, was dropped")
	}

	// Globally: full of live transactions refuses and drops nothing.
	o = oidcState{}
	for i := range oidcTxMax {
		if !put(fmt.Sprint("g-", i), fmt.Sprint("10.", i/250, ".", i%250, ".1"), 0) {
			t.Fatalf("start %d refused below the global cap", i)
		}
	}
	if put("one-too-many", "203.0.113.9", 0) {
		t.Errorf("a start was accepted with the map full of live transactions")
	}
	if len(o.txs) != oidcTxMax || !taken("g-0") {
		t.Errorf("%d transactions after a refused start, and the first one taken = false; want %d and true", len(o.txs), oidcTxMax)
	}
	// Expired ones are not live: they make room.
	o = oidcState{}
	for i := range oidcTxMax {
		put(fmt.Sprint("e-", i), fmt.Sprint("10.", i/250, ".", i%250, ".1"), oidcTxTTL+time.Second)
	}
	if !put("fresh", "203.0.113.9", 0) || len(o.txs) != 1 {
		t.Errorf("expired transactions did not make room: %d kept", len(o.txs))
	}

	for i := range oidcHandoffMax {
		if !o.putHandoff(fmt.Sprint("code-", i), &oidcHandoff{expires: now.Add(time.Minute)}, now) {
			t.Fatalf("handoff %d refused below the cap", i)
		}
	}
	if o.putHandoff("one-too-many", &oidcHandoff{expires: now.Add(time.Minute)}, now) {
		t.Errorf("a handoff was accepted past the cap of live ones")
	}
	if !o.putHandoff("after-expiry", &oidcHandoff{expires: now.Add(2 * time.Minute)}, now.Add(time.Minute+time.Second)) {
		t.Errorf("expired handoffs did not make room")
	}
}

// A start that finds the map full of other people's live sign-ins is refused
// with the fixed rate_limited code, sets no cookie, and drops none of them.
func TestOIDCLoginRefusedWhenFull(t *testing.T) {
	e := newSSOEnv(t, true)
	now := time.Now()
	for i := range oidcTxMax {
		if !e.s.oidc.putTx(fmt.Sprint("busy-", i), &oidcTx{ip: fmt.Sprint("10.", i/250, ".", i%250, ".1"), created: now}, now) {
			t.Fatalf("filling: start %d refused", i)
		}
	}
	w := e.do("GET", "/api/auth/oidc/login", "", "", nil)
	wantSSOError(t, w, "rate_limited")
	if cookieNamed(w, oidcCookieHost) != nil {
		t.Errorf("a refused start set the binding cookie")
	}
	e.s.oidc.mu.Lock()
	n := len(e.s.oidc.txs)
	e.s.oidc.mu.Unlock()
	if n != oidcTxMax {
		t.Errorf("%d transactions after a refused start, want %d: someone's sign-in was dropped", n, oidcTxMax)
	}
}

// A start from one address cannot push another address's sign-in out: past
// the per-address cap only its own oldest goes.
func TestOIDCLoginFloodOnlyCostsTheFlooder(t *testing.T) {
	e := newSSOEnv(t, true)
	loc, c := e.start() // another address (each call has its own)
	q := e.idp.authorize(t, loc, ssoClaims("sub-flood", "artex-admins"))
	for range oidcTxPerIP + 8 {
		if w := e.do("GET", "/api/auth/oidc/login", "", "192.0.2.50", nil); w.Code != 302 {
			t.Fatalf("flood start = %d, want 302", w.Code)
		}
	}
	e.s.oidc.mu.Lock()
	mine := 0
	for _, tx := range e.s.oidc.txs {
		if tx.ip == "192.0.2.50" {
			mine++
		}
	}
	e.s.oidc.mu.Unlock()
	if mine != oidcTxPerIP {
		t.Errorf("the flooding address holds %d transactions, want %d", mine, oidcTxPerIP)
	}
	handoffOf(t, e.callback(q, c))
}

// Failures at the callback cost the same login budget as a wrong password:
// bad states, wrong cookies and bad ID tokens from one address add up until
// even a good sign-in from it is refused, while another address is unaffected.
func TestOIDCCallbackFailuresCostLoginBudget(t *testing.T) {
	e := newSSOEnv(t, true)
	const ip = "192.0.2.88"
	claims := ssoClaims("sub-budget", "artex-admins")
	// A callback that fails, from ip: kind picks how.
	failFromIP := func(kind string) {
		t.Helper()
		switch kind {
		case "state":
			wantSSOError(t, e.do("GET", "/api/auth/oidc/callback?state=guess", "", ip, nil), "state")
		case "cookie":
			loc, _ := e.start()
			q := e.idp.authorize(t, loc, claims)
			wantSSOError(t, e.do("GET", "/api/auth/oidc/callback?"+q, "", ip, &http.Cookie{Name: oidcCookieHost, Value: "wrong"}), "state")
		case "token":
			e.idp.behave(func(b *idpBehavior) { b.signWithOther = true })
			loc, c := e.start()
			q := e.idp.authorize(t, loc, claims)
			wantSSOError(t, e.do("GET", "/api/auth/oidc/callback?"+q, "", ip, c), "token")
			e.idp.behave(func(b *idpBehavior) { b.signWithOther = false })
		}
	}
	for _, kind := range []string{"state", "state", "state", "state", "cookie", "cookie", "cookie", "token", "token", "token"} {
		failFromIP(kind)
	}
	// The budget is spent: a valid sign-in from the same address is refused ...
	loc, c := e.start()
	q := e.idp.authorize(t, loc, claims)
	hits := e.idp.tokenHits.Load()
	wantSSOError(t, e.do("GET", "/api/auth/oidc/callback?"+q, "", ip, c), "rate_limited")
	if e.idp.tokenHits.Load() != hits {
		t.Errorf("a rate limited callback reached the provider")
	}
	// ... and the same one from another address is not.
	loc, c = e.start()
	handoffOf(t, e.callback(e.idp.authorize(t, loc, claims), c))
}

// The provider's scopes are what the sign-in asks for, and a value without
// openid is a bad provider configuration, refused before and during a sign-in.
func TestOIDCScopes(t *testing.T) {
	scopeOf := func(loc string) string {
		u, err := url.Parse(loc)
		if err != nil {
			t.Fatal(err)
		}
		return u.Query().Get("scope")
	}
	e := newSSOEnv(t, true)
	if loc, _ := e.start(); scopeOf(loc) != "openid profile email" {
		t.Errorf("default scope = %q, want openid profile email", scopeOf(loc))
	}
	e.exec(`UPDATE identity_providers SET scopes='openid  email groups' WHERE id=$1`, idpProviderID)
	loc, c := e.start()
	if scopeOf(loc) != "openid email groups" {
		t.Errorf("scope = %q, want the configured openid email groups", scopeOf(loc))
	}
	// The scopes change between the redirect and the callback.
	q := e.idp.authorize(t, loc, ssoClaims("sub-scope", "artex-admins"))
	e.exec(`UPDATE identity_providers SET scopes='profile email' WHERE id=$1`, idpProviderID)
	wantSSOError(t, e.callback(q, c), "provider")
	if e.idp.tokenHits.Load() != 0 {
		t.Errorf("the code was exchanged with scopes that lack openid")
	}
	// And at the start.
	w := e.do("GET", "/api/auth/oidc/login", "", "", nil)
	wantSSOError(t, w, "provider")
	if cookieNamed(w, oidcCookieHost) != nil && cookieNamed(w, oidcCookieHost).MaxAge > 0 {
		t.Errorf("a refused start set a binding cookie")
	}
}

// A user is linked by the issuer the ID token names and the subject, not by
// the provider row: renaming or recreating the row signs in the same user, and
// the identity records the issuer.
func TestOIDCIdentityIsKeyedByIssuer(t *testing.T) {
	e := newSSOEnv(t, true)
	claims := ssoClaims("sub-iss", "artex-admins")
	e.token(claims)
	var issuer string
	var users int
	if err := e.s.m.pg.QueryRow(`SELECT provider_id FROM user_identities WHERE subject='sub-iss'`).Scan(&issuer); err != nil || issuer != e.idp.srv.URL {
		t.Fatalf("identity provider_id = %q, %v; want the verified issuer %q", issuer, err, e.idp.srv.URL)
	}
	e.exec(`UPDATE identity_providers SET id='okta-renamed' WHERE id=$1`, idpProviderID)
	e.token(claims)
	if err := e.s.m.pg.QueryRow(`SELECT count(*) FROM users u JOIN user_identities i ON i.user_id=u.id WHERE i.subject='sub-iss'`).Scan(&users); err != nil || users != 1 || e.identities() != 1 {
		t.Fatalf("after the provider row was renamed: %d users, %d identities, %v; want 1, 1", users, e.identities(), err)
	}
	e.exec(`DELETE FROM identity_providers`)
}

// The binding cookie is __Host-artex_oidc (Secure, Path=/, no Domain) when the
// request or the redirect URL is https, which a sibling subdomain cannot plant;
// the plain artex_oidc scoped to the sign-in routes only over plain http.
func TestOIDCBindingCookieNames(t *testing.T) {
	e := newSSOEnv(t, true)
	login := func(target string) *http.Cookie {
		t.Helper()
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, httptest.NewRequest("GET", target, nil))
		if w.Code != 302 {
			t.Fatalf("login = %d, want a redirect", w.Code)
		}
		if c := cookieNamed(w, oidcCookieHost); c != nil {
			return c
		}
		return cookieNamed(w, oidcCookieName)
	}
	wantHost := func(what string, c *http.Cookie) {
		t.Helper()
		if c == nil || c.Name != "__Host-artex_oidc" || c.Path != "/" || c.Domain != "" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
			t.Errorf("%s: cookie = %+v, want __Host-artex_oidc, Path=/, no Domain, Secure, HttpOnly, SameSite=Lax", what, c)
		}
	}
	wantHost("https redirect URL over http", login("/api/auth/oidc/login"))
	wantHost("https redirect URL over https", login("https://artex.example/api/auth/oidc/login"))

	e.exec(`UPDATE identity_providers SET redirect_url='http://artex.example/api/auth/oidc/callback' WHERE id=$1`, idpProviderID)
	c := login("/api/auth/oidc/login")
	if c == nil || c.Name != "artex_oidc" || c.Path != "/api/auth/oidc" || c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
		t.Errorf("http redirect URL over http: cookie = %+v, want artex_oidc, Path=/api/auth/oidc, HttpOnly, SameSite=Lax, not Secure", c)
	}
	wantHost("http redirect URL over https", login("https://artex.example/api/auth/oidc/login"))
}

// A cookie another site of the same domain planted, named artex_oidc and
// scoped more narrowly so a browser sends it first, does not bind the sign-in
// to the attacker's own: the callback and the exchange read the __Host- cookie
// alone, and such a cookie next to the real one does not stop the sign-in.
func TestOIDCPlantedCookieDoesNotBind(t *testing.T) {
	e := newSSOEnv(t, true)
	callbackWith := func(q string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("GET", "https://artex.example/api/auth/oidc/callback?"+q, nil)
		r.RemoteAddr = "198.51.100.9:4000"
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, r)
		return w
	}

	// The attacker signs in as themselves, and plants the value of their cookie
	// under the plain name in the victim's browser.
	loc, theirs := e.start()
	q := e.idp.authorize(t, loc, ssoClaims("sub-attacker", "artex-admins"))
	planted := &http.Cookie{Name: oidcCookieName, Value: theirs.Value}
	wantSSOError(t, callbackWith(q, planted), "state")
	if e.sessions() != 0 || e.idp.tokenHits.Load() != 0 {
		t.Fatalf("a planted cookie signed the victim in: %d sessions, %d code exchanges", e.sessions(), e.idp.tokenHits.Load())
	}

	// The victim's own sign-in works with the planted cookie in the way.
	loc, mine := e.start()
	q = e.idp.authorize(t, loc, ssoClaims("sub-victim", "artex-admins"))
	cb := callbackWith(q, planted, mine)
	code := handoffOf(t, cb)

	// The code is not exchanged for the planted value either.
	if w := e.exchange(code, &http.Cookie{Name: oidcCookieName, Value: mine.Value}); w.Code != 401 {
		t.Fatalf("exchange with the right value under the plain name = %d, want 401", w.Code)
	}
	tokenOf(t, e.exchange(code, mine))
}

// A user the groups no longer allow loses their open sessions at once, not only
// the roles: the denied sign-in revokes the rows and the process stops trusting
// what it has cached.
func TestOIDCDeniedSignInEndsOpenSessions(t *testing.T) {
	e := newSSOEnv(t, true)
	bystander := e.token(ssoClaims("sub-stays", "artex-admins"))
	open := e.token(ssoClaims("sub-leaves", "artex-admins"))
	if got := protectedStatus(e.s, open); got != 200 {
		t.Fatalf("session before the denial = %d, want 200", got)
	}

	cb, _, _ := e.signIn(ssoClaims("sub-leaves", "everyone"))
	wantSSOError(t, cb, "groups")
	if got := protectedStatus(e.s, open); got != 401 {
		t.Errorf("open session after a denied sign-in = %d, want 401", got)
	}
	if got := protectedStatus(e.s, bystander); got != 200 {
		t.Errorf("another user's session after it = %d, want 200", got)
	}
	var live int
	if err := e.s.m.pg.QueryRow(`SELECT count(*) FROM user_sessions s JOIN user_identities i ON i.user_id = s.user_id
WHERE i.subject='sub-leaves' AND s.revoked_at IS NULL`).Scan(&live); err != nil || live != 0 {
		t.Errorf("%d live session rows of the denied user (err %v), want none", live, err)
	}
}

// A callback while single sign-on is not active, or its provider cannot be
// read, still ends as a redirect to the login page, since a browser shows the
// JSON of an error as the page.
func TestOIDCCallbackWithoutProviderRedirects(t *testing.T) {
	e := newSSOEnv(t, false)
	wantSSOError(t, e.callback("code=x&state=y", nil), "provider")
	e.exec(`UPDATE identity_providers SET state='active', client_secret='enc:v1:not-a-sealed-value' WHERE id=$1`, idpProviderID)
	wantSSOError(t, e.callback("code=x&state=y", nil), "unavailable")
	e.exec(`DELETE FROM identity_providers WHERE id=$1`, idpProviderID)
	wantSSOError(t, e.callback("code=x&state=y", nil), "provider")
}

// An ID token for several audiences signs in only when the provider names this
// client as the authorized party (OpenID Connect Core 3.1.3.7); one audience
// needs no azp.
func TestOIDCSeveralAudiencesNeedTheAuthorizedParty(t *testing.T) {
	e := newSSOEnv(t, true)
	e.idp.behave(func(b *idpBehavior) {
		b.mutate = func(c map[string]any) {
			c["aud"] = []string{"another-client", idpClientID}
			c["azp"] = idpClientID
		}
	})
	cb, _, _ := e.signIn(ssoClaims("sub-azp", "artex-admins"))
	handoffOf(t, cb)
}

// While single sign-on is active no setup token is issued, even when the ARTEX
// user has no password: the setup page could not use it, and a printed token is
// a secret that claims nothing.
func TestOIDCActiveProviderIssuesNoSetupToken(t *testing.T) {
	e := newSSOEnv(t, true)
	t.Cleanup(setARTEXPassword(t, e.s.m.pg, ""))
	console := &lockedBuffer{}
	prev := setupTokenOut
	setupTokenOut = console
	t.Cleanup(func() { setupTokenOut = prev })
	sinkLog(t)

	e.s.setupToken = ""
	e.s.initSetupToken()
	if e.s.setupToken != "" || console.String() != "" {
		t.Fatalf("setup token %q and console %q while single sign-on is active, want neither", e.s.setupToken, console.String())
	}
	w := e.do("GET", "/api/auth/status", "", "", nil)
	var out struct {
		Initialized bool   `json:"initialized"`
		Mode        string `json:"mode"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Mode != "oidc" || out.Initialized {
		t.Fatalf("status = %d %s, want mode oidc and not initialized", w.Code, w.Body.String())
	}

	// With the provider off the same state does get a token.
	e.exec(`UPDATE identity_providers SET state='draft' WHERE id=$1`, idpProviderID)
	e.s.initSetupToken()
	if e.s.setupToken == "" || console.String() == "" {
		t.Fatalf("no setup token in local mode with no password")
	}
}
