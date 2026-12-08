package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// idEnv is an ssoEnv with an admin account (a local user with a live session)
// that calls the identity admin API. With active it starts with the active
// provider of ssoEnv; without, in local mode.
type idEnv struct {
	*ssoEnv
	pg    *db.DB
	admin *db.User
	tok   string
}

func newIdentityEnv(t *testing.T, active bool) *idEnv {
	t.Helper()
	e := newSSOEnv(t, true)
	pg := e.s.m.pg
	if !active {
		e.exec(`DELETE FROM identity_providers`)
	}
	admin := roleUser(t, pg, "idadmin", db.RoleAdmin)
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM identity_providers`) })
	return &idEnv{ssoEnv: e, pg: pg, admin: admin, tok: tokenFor(t, e.s, admin)}
}

// apiAs calls the API with token (none when empty), from its own address.
func (e *idEnv) apiAs(token, method, path, body string) *httptest.ResponseRecorder {
	e.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	n := e.n.Add(1)
	r.RemoteAddr = fmt.Sprintf("198.51.%d.%d:5000", n/250, n%250+1)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func (e *idEnv) api(method, path, body string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.apiAs(e.tok, method, path, body)
}

// draftBody is a valid PUT body for the mock provider at revision; over adds,
// replaces or (with a nil value) removes fields.
func (e *idEnv) draftBody(revision int64, over map[string]any) string {
	m := map[string]any{"revision": revision, "issuer": e.idp.srv.URL, "client_id": idpClientID, "client_secret": idpClientSecret,
		"redirect_url": ssoRedirectURL, "scopes": "openid profile email", "groups_claim": "groups",
		"admin_group": "artex-admins", "operator_group": "artex-ops", "approver_group": "",
		"session_ttl_seconds": 7200, "idle_ttl_seconds": 600}
	for k, v := range over {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		e.t.Fatal(err)
	}
	return string(b)
}

// put saves the draft and returns the view the API answers with.
func (e *idEnv) put(revision int64, over map[string]any) providerJSON {
	e.t.Helper()
	w := e.api("PUT", "/api/admin/identity/draft", e.draftBody(revision, over))
	wantStatus(e.t, w, 200)
	return jsonBody[providerJSON](e.t, w)
}

type identityView struct {
	Mode        string        `json:"mode"`
	Active      *providerJSON `json:"active"`
	Draft       *providerJSON `json:"draft"`
	CallbackURL string        `json:"callback_url"`
}

func (e *idEnv) view() identityView {
	e.t.Helper()
	w := e.api("GET", "/api/admin/identity", "")
	wantStatus(e.t, w, 200)
	return jsonBody[identityView](e.t, w)
}

// testLogin starts a test sign-in of the draft at revision as token's admin and
// returns the browser's binding cookie and the callback query once the
// provider has authenticated claims.
func (e *idEnv) testLogin(token string, revision int64, claims map[string]any) (*http.Cookie, string) {
	e.t.Helper()
	w := e.apiAs(token, "POST", "/api/admin/identity/draft/test-login", fmt.Sprintf(`{"revision":%d}`, revision))
	wantStatus(e.t, w, 200)
	if w.Header().Get("Cache-Control") != "no-store" {
		e.t.Errorf("test-login Cache-Control = %q, want no-store", w.Header().Get("Cache-Control"))
	}
	out := jsonBody[struct {
		URL string `json:"authorize_url"`
	}](e.t, w)
	u, err := url.Parse(out.URL)
	if err != nil || u.Query().Get("prompt") != "login" {
		e.t.Fatalf("authorize_url %q: want prompt=login (%v)", out.URL, err)
	}
	c := cookieNamed(w, oidcCookieHost)
	if c == nil || c.Value == "" {
		e.t.Fatal("test-login set no binding cookie")
	}
	return c, e.idp.authorize(e.t, out.URL, claims)
}

func (e *idEnv) wantTestResult(w *httptest.ResponseRecorder, code string) {
	e.t.Helper()
	if loc := w.Header().Get("Location"); w.Code != 302 || loc != oidcTestPage+code || w.Body.Len() != 0 {
		e.t.Fatalf("callback = %d %q body %q, want a redirect to %s%s and no body", w.Code, loc, w.Body.String(), oidcTestPage, code)
	}
}

func (e *idEnv) count(query string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.pg.QueryRow(query, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// created counts what a sign-in would create: users, identities, role
// bindings, sessions and pending handoff codes.
func (e *idEnv) created() [5]int {
	e.s.oidc.mu.Lock()
	handoffs := len(e.s.oidc.handoffs)
	e.s.oidc.mu.Unlock()
	return [5]int{e.count(`SELECT count(*) FROM users`), e.count(`SELECT count(*) FROM user_identities`),
		e.count(`SELECT count(*) FROM role_bindings`), e.count(`SELECT count(*) FROM user_sessions`), handoffs}
}

func (e *idEnv) draft() *db.IdentityProvider {
	e.t.Helper()
	d, err := e.pg.GetDraftProvider()
	if err != nil {
		e.t.Fatal(err)
	}
	return d
}

func (e *idEnv) wantTested(tested bool) {
	e.t.Helper()
	if d := e.draft(); d == nil || (d.TestedRevision != nil && *d.TestedRevision == d.Revision) != tested {
		e.t.Fatalf("draft = %+v, want tested = %v", d, tested)
	}
}

// Every route is for admins: no token is 401, an operator 403.
func TestIdentityRoutesAreAdminOnly(t *testing.T) {
	e := newIdentityEnv(t, false)
	op := tokenFor(t, e.s, roleUser(t, e.pg, "idop", db.RoleOperator, db.RoleApprover))
	for _, rt := range []struct{ method, path, body string }{
		{"GET", "/api/admin/identity", ""},
		{"PUT", "/api/admin/identity/draft", e.draftBody(0, nil)},
		{"DELETE", "/api/admin/identity/draft", ""},
		{"POST", "/api/admin/identity/draft/test", ""},
		{"POST", "/api/admin/identity/draft/test-login", `{"revision":1}`},
		{"POST", "/api/admin/identity/activate", `{"revision":1}`},
	} {
		wantStatus(t, e.apiAs("", rt.method, rt.path, rt.body), 401)
		wantStatus(t, e.apiAs(op, rt.method, rt.path, rt.body), 403)
	}
	if e.draft() != nil {
		t.Error("a refused PUT created a draft")
	}
}

// Each invalid field is a 400 that names it, and writes nothing.
func TestIdentityDraftValidation(t *testing.T) {
	e := newIdentityEnv(t, false)
	for name, c := range map[string]struct {
		over  map[string]any
		field string
	}{
		"issuer over http":           {map[string]any{"issuer": "http://idp.example"}, "issuer"},
		"issuer without a scheme":    {map[string]any{"issuer": "idp.example"}, "issuer"},
		"issuer with a query":        {map[string]any{"issuer": "https://idp.example/?x=1"}, "issuer"},
		"issuer with credentials":    {map[string]any{"issuer": "https://user:pw@idp.example"}, "issuer"},
		"issuer with a fragment":     {map[string]any{"issuer": "https://idp.example/#x"}, "issuer"},
		"no client id":               {map[string]any{"client_id": "  "}, "client_id"},
		"client id with a control":   {map[string]any{"client_id": "a\u0007b"}, "client_id"},
		"secret with a newline":      {map[string]any{"client_secret": "a\nb"}, "client_secret"},
		"relative redirect":          {map[string]any{"redirect_url": "/api/auth/oidc/callback"}, "redirect_url"},
		"redirect on another path":   {map[string]any{"redirect_url": "https://artex.example/evil"}, "redirect_url"},
		"redirect with a query":      {map[string]any{"redirect_url": ssoRedirectURL + "?x=1"}, "redirect_url"},
		"redirect with a subpath":    {map[string]any{"redirect_url": ssoRedirectURL + "/x"}, "redirect_url"},
		"scopes without openid":      {map[string]any{"scopes": "profile email"}, "scopes"},
		"scopes with a quote":        {map[string]any{"scopes": `openid "x"`}, "scopes"},
		"no groups claim":            {map[string]any{"groups_claim": ""}, "groups_claim"},
		"no admin group":             {map[string]any{"admin_group": " "}, "admin_group"},
		"operator group too long":    {map[string]any{"operator_group": strings.Repeat("g", 257)}, "operator_group"},
		"approver group with a tab":  {map[string]any{"approver_group": "a\tb"}, "approver_group"},
		"session under 15 minutes":   {map[string]any{"session_ttl_seconds": 899, "idle_ttl_seconds": 300}, "session_ttl_seconds"},
		"session over 30 days":       {map[string]any{"session_ttl_seconds": 30*24*3600 + 1}, "session_ttl_seconds"},
		"idle under 5 minutes":       {map[string]any{"idle_ttl_seconds": 299}, "idle_ttl_seconds"},
		"idle over the session":      {map[string]any{"idle_ttl_seconds": 7201}, "idle_ttl_seconds"},
		"a field of the wrong type":  {map[string]any{"session_ttl_seconds": "long"}, ""},
		"an unknown field":           {map[string]any{"revisión": 1, "admin_group2": "x"}, "unknown"},
		"a revision that is no int":  {map[string]any{"revision": "one"}, ""},
		"issuer with a long address": {map[string]any{"issuer": "https://" + strings.Repeat("a", 2100) + ".example"}, "issuer"},
	} {
		t.Run(name, func(t *testing.T) {
			w := e.api("PUT", "/api/admin/identity/draft", e.draftBody(0, c.over))
			if c.field == "unknown" { // unknown fields are ignored: the rest is valid
				wantStatus(t, w, 200)
				e.api("DELETE", "/api/admin/identity/draft", "")
				return
			}
			wantStatus(t, w, 400)
			if got := jsonBody[struct {
				Field string `json:"field"`
			}](t, w).Field; got != c.field {
				t.Errorf("field = %q, want %q (%s)", got, c.field, w.Body.String())
			}
			if e.draft() != nil {
				t.Error("an invalid request wrote a draft")
			}
		})
	}
	// Fields are trimmed and the scopes are spaced singly.
	v := e.put(0, map[string]any{"client_id": "  c1  ", "scopes": " openid   email ", "admin_group": " artex-admins "})
	if v.ClientID != "c1" || v.Scopes != "openid email" || v.AdminGroup != "artex-admins" {
		t.Errorf("saved %+v, want trimmed fields", v)
	}
}

// The client secret is written and never read: no response, log line or audit
// event holds it; it is stored sealed; an absent or empty one keeps the stored
// secret and a given one replaces it.
func TestIdentityDraftSecretIsWriteOnly(t *testing.T) {
	e := newIdentityEnv(t, false)
	logs := sinkLog(t)
	mark := auditMark(t, e.pg)

	w := e.api("PUT", "/api/admin/identity/draft", e.draftBody(0, nil))
	wantStatus(t, w, 200)
	v := jsonBody[providerJSON](t, w)
	if !v.ClientSecretSet || v.Revision != 1 || v.State != "draft" || v.Tested || v.TestedBy != nil {
		t.Fatalf("created draft = %+v", v)
	}
	wantNoneOf(t, "PUT response", w.Body.String(), idpClientSecret)
	g := e.api("GET", "/api/admin/identity", "")
	wantNoneOf(t, "GET response", g.Body.String(), idpClientSecret, "client_secret\"")
	var raw string
	if err := e.pg.QueryRow(`SELECT client_secret FROM identity_providers WHERE state='draft'`).Scan(&raw); err != nil || !strings.HasPrefix(raw, "enc:v1:") || strings.Contains(raw, idpClientSecret) {
		t.Errorf("stored secret = %q (%v), want it sealed", raw, err)
	}

	for name, over := range map[string]map[string]any{
		"absent": {"client_secret": nil, "admin_group": "g-absent"},
		"empty":  {"client_secret": "", "admin_group": "g-empty"},
	} {
		revision := e.draft().Revision
		e.put(revision, over)
		if got := e.draft(); got.ClientSecret != idpClientSecret || got.Revision != revision+1 {
			t.Errorf("a %s secret: stored %q at revision %d, want the old secret kept", name, got.ClientSecret, got.Revision)
		}
	}
	e.put(e.draft().Revision, map[string]any{"client_secret": "a-new-secret-value"})
	if got := e.draft().ClientSecret; got != "a-new-secret-value" {
		t.Errorf("replaced secret = %q", got)
	}

	// The audit events name what changed, never a value.
	events := auditSince(t, e.pg, mark)
	saved := 0
	for _, ev := range events {
		if ev.Event != "identity.draft_saved" {
			continue
		}
		saved++
		if idOf(ev.ActorUserID) != e.admin.ID || ev.Outcome != "success" {
			t.Errorf("draft_saved = %+v", ev)
		}
	}
	if saved != 4 {
		t.Errorf("%d draft_saved events, want 4", saved)
	}
	first := findAudit(events, func(ev db.AuditEvent) bool { return ev.Event == "identity.draft_saved" })
	changed, _ := first.Detail["changed"].([]any)
	if !strings.Contains(fmt.Sprint(changed), "client_secret") || !strings.Contains(fmt.Sprint(changed), "issuer") {
		t.Errorf("first save changed = %v, want field names incl. client_secret", changed)
	}
	list := e.api("GET", "/api/admin/identity/audit?limit=200", "")
	wantStatus(t, list, 200)
	if !strings.Contains(list.Body.String(), "identity.draft_saved") {
		t.Fatalf("the audit list does not show the saves: %s", list.Body.String())
	}
	for _, secret := range []string{idpClientSecret, "a-new-secret-value"} {
		wantNoneOf(t, "audit list", list.Body.String(), secret)
		wantNoneOf(t, "logs", logs.String(), secret)
	}
}

// A save needs the revision the caller saw: none for no draft, the current one
// after. A stale one is 409 and writes nothing. A draft created while a
// provider is active starts from it and keeps its secret. Discard is 200 once
// and audited, then 404.
func TestIdentityDraftRevisions(t *testing.T) {
	e := newIdentityEnv(t, true)
	mark := auditMark(t, e.pg)

	wantStatus(t, e.api("PUT", "/api/admin/identity/draft", e.draftBody(5, nil)), 409)
	if e.draft() != nil {
		t.Fatal("a stale first save created a draft")
	}
	// Seeded from the active provider: no secret is sent and the draft has it.
	v := e.put(0, map[string]any{"client_secret": nil, "admin_group": "artex-admins-2"})
	if !v.ClientSecretSet || e.draft().ClientSecret != idpClientSecret || v.ID == idpProviderID {
		t.Fatalf("draft seeded from the active provider = %+v, secret %q", v, e.draft().ClientSecret)
	}
	if a, err := e.pg.GetActiveProvider(); err != nil || a == nil || a.ID != idpProviderID || a.AdminGroup != "artex-admins" {
		t.Errorf("active provider after a draft was saved = %+v, %v; want it untouched", a, err)
	}
	for _, stale := range []int64{0, 2, 9} {
		w := e.api("PUT", "/api/admin/identity/draft", e.draftBody(stale, map[string]any{"admin_group": "lost"}))
		wantStatus(t, w, 409)
		if jsonBody[struct {
			Reason string `json:"reason"`
		}](t, w).Reason != "stale" {
			t.Errorf("409 for revision %d: %s", stale, w.Body.String())
		}
	}
	if d := e.draft(); d.Revision != 1 || d.AdminGroup != "artex-admins-2" {
		t.Errorf("draft after the stale saves = %+v, want it untouched", d)
	}
	if got := e.view(); got.Mode != "oidc" || got.Active == nil || got.Draft == nil || got.Draft.Revision != 1 {
		t.Errorf("view = %+v", got)
	}

	wantStatus(t, e.api("DELETE", "/api/admin/identity/draft", ""), 200)
	wantStatus(t, e.api("DELETE", "/api/admin/identity/draft", ""), 404)
	if e.draft() != nil || e.view().Active == nil {
		t.Error("discarding the draft removed more than the draft")
	}
	events := auditSince(t, e.pg, mark)
	wantAudit(t, events, "identity.draft_discarded", "success", "")
	if n := len(events); n != 2 {
		t.Errorf("%d audit events, want a save and a discard: %+v", n, events)
	}
}

// The address to register at the provider comes from the stored settings, never
// from the request: not from the Host or a forwarded header.
func TestIdentityCallbackURL(t *testing.T) {
	e := newIdentityEnv(t, false)
	get := func() string {
		r := httptest.NewRequest("GET", "http://evil.example/api/admin/identity", nil)
		r.Header.Set("Authorization", "Bearer "+e.tok)
		r.Header.Set("X-Forwarded-Host", "evil.example")
		r.Header.Set("X-Forwarded-Proto", "https")
		r.RemoteAddr = "198.51.100.77:1"
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, r)
		wantStatus(t, w, 200)
		wantNoneOf(t, "response", w.Body.String(), "evil.example")
		return jsonBody[identityView](t, w).CallbackURL
	}
	if got := get(); got != "" {
		t.Errorf("callback_url with nothing configured = %q, want empty", got)
	}
	if err := e.pg.SetSetting(settingNotifyPublicBaseURL, "https://artex.corp.example/"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingNotifyPublicBaseURL) })
	if got := get(); got != "https://artex.corp.example"+oidcCallbackPath {
		t.Errorf("callback_url from the public base URL = %q", got)
	}
	e.put(0, nil)
	if got := get(); got != ssoRedirectURL {
		t.Errorf("callback_url with a draft = %q, want its redirect URL", got)
	}
}

// Test connection checks discovery through the guard and says what to fix
// without repeating what the provider sent; it does not mark the draft tested.
func TestIdentityTestConnection(t *testing.T) {
	type result struct {
		OK     bool   `json:"ok"`
		Reason string `json:"reason"`
		Detail string `json:"detail"`
	}
	run := func(e *idEnv) (result, string) {
		t.Helper()
		w := e.api("POST", "/api/admin/identity/draft/test", "")
		wantStatus(t, w, 200)
		return jsonBody[result](t, w), w.Body.String()
	}
	t.Run("ok", func(t *testing.T) {
		e := newIdentityEnv(t, false)
		wantStatus(t, e.api("POST", "/api/admin/identity/draft/test", ""), 404)
		e.put(0, nil)
		mark := auditMark(t, e.pg)
		if r, _ := run(e); !r.OK || r.Reason != "ok" || r.Detail == "" {
			t.Errorf("result = %+v", r)
		}
		e.wantTested(false)
		ev := wantAudit(t, auditSince(t, e.pg, mark), "identity.test_connection", "success", "")
		if idOf(ev.ActorUserID) != e.admin.ID {
			t.Errorf("event = %+v", ev)
		}
	})
	t.Run("failures", func(t *testing.T) {
		for name, c := range map[string]struct {
			setup  func(e *idEnv)
			reason string
		}{
			"the provider answers with an error": {func(e *idEnv) { e.idp.behave(func(b *idpBehavior) { b.failDiscovery = true }) }, "discovery_failed"},
			"another issuer in the document":     {func(e *idEnv) { e.idp.behave(func(b *idpBehavior) { b.discoveryIss = "https://evil.example" }) }, "issuer_mismatch"},
			"an http endpoint":                   {func(e *idEnv) { e.idp.behave(func(b *idpBehavior) { b.httpEndpoint = true }) }, "endpoint"},
			"nothing listens there": {func(e *idEnv) {
				e.exec(`UPDATE identity_providers SET issuer='https://127.0.0.1:1' WHERE state='draft'`)
			}, "unreachable"},
		} {
			t.Run(name, func(t *testing.T) {
				e := newIdentityEnv(t, false)
				logs := sinkLog(t)
				e.put(0, nil)
				c.setup(e)
				mark := auditMark(t, e.pg)
				r, body := run(e)
				if r.OK || r.Reason != c.reason || r.Detail == "" {
					t.Fatalf("result = %+v, want reason %s", r, c.reason)
				}
				wantNoneOf(t, "response", body, idpSentinel, "evil.example", "127.0.0.1")
				wantNoneOf(t, "logs", logs.String(), idpSentinel)
				e.wantTested(false)
				wantAudit(t, auditSince(t, e.pg, mark), "identity.test_connection", "failure", c.reason)
			})
		}
	})
	t.Run("the guard", func(t *testing.T) {
		for name, c := range map[string]struct{ issuer, resolves string }{
			"a private address":    {"https://10.0.0.5", ""},
			"the metadata address": {"https://169.254.169.254", ""},
			"loopback":             {"", ""},
			"a name that resolves to a private address": {"https://idp.corp.example", "10.1.2.3"},
		} {
			t.Run(name, func(t *testing.T) {
				e := newIdentityEnv(t, false)
				e.s.allowLoopbackModels = false
				if c.resolves != "" {
					e.s.modelLookupIP = func(context.Context, string) ([]netip.Addr, error) {
						return []netip.Addr{netip.MustParseAddr(c.resolves)}, nil
					}
				}
				over := map[string]any{}
				if c.issuer != "" {
					over["issuer"] = c.issuer
				}
				e.put(0, over)
				r, body := run(e)
				if r.OK || r.Reason != "refused" {
					t.Fatalf("result = %+v, want it refused", r)
				}
				wantNoneOf(t, "response", body, "10.0.0.5", "169.254.169.254", "10.1.2.3", "127.0.0.1")
				if e.idp.discoveryHits.Load() != 0 {
					t.Errorf("the provider was requested %d times past the guard", e.idp.discoveryHits.Load())
				}
				// The test sign-in goes through the same guard.
				d := e.draft()
				w := e.api("POST", "/api/admin/identity/draft/test-login", fmt.Sprintf(`{"revision":%d}`, d.Revision))
				wantStatus(t, w, 502)
				if len(e.s.oidc.txs) != 0 || cookieNamed(w, oidcCookieHost) != nil {
					t.Error("a refused test sign-in left a transaction or a cookie")
				}
			})
		}
	})
}

// A test sign-in proves the draft works for an admin and creates nothing: no
// user, identity, role binding, session or handoff code. It marks the draft
// tested at its revision, by the admin who ran it.
func TestIdentityTestLoginCreatesNothing(t *testing.T) {
	for _, active := range []bool{false, true} {
		t.Run(fmt.Sprintf("active provider %v", active), func(t *testing.T) {
			e := newIdentityEnv(t, active)
			logs := sinkLog(t)
			e.put(0, nil)
			before := e.created()
			mark := auditMark(t, e.pg)

			c, q := e.testLogin(e.tok, 1, ssoClaims("sub-tester", "artex-admins"))
			cb := e.callback(q, c)
			e.wantTestResult(cb, "ok")
			if isHandoff(cb) || strings.Contains(cb.Header().Get("Location"), "handoff") {
				t.Fatal("a test sign-in issued a handoff")
			}
			if cleared := cookieNamed(cb, oidcCookieHost); cleared == nil || cleared.MaxAge >= 0 {
				t.Errorf("binding cookie after the test = %+v, want it cleared", cleared)
			}
			for _, hdr := range cb.Result().Header.Values("Set-Cookie") {
				if !strings.HasPrefix(hdr, oidcCookieHost+"=;") && !strings.Contains(hdr, "Max-Age=0") {
					t.Errorf("the test callback set a cookie: %s", hdr)
				}
			}
			if after := e.created(); after != before {
				t.Errorf("created %v before, %v after a test sign-in; want nothing", before, after)
			}
			d := e.draft()
			if d.TestedRevision == nil || *d.TestedRevision != 1 || d.TestedByUserID == nil || *d.TestedByUserID != e.admin.ID {
				t.Fatalf("draft after the test = %+v, want tested at 1 by the admin", d)
			}
			if v := e.view().Draft; v == nil || !v.Tested || v.TestedBy == nil || *v.TestedBy != e.admin.Username {
				t.Errorf("draft view = %+v, want tested by %s", v, e.admin.Username)
			}
			ev := wantAudit(t, auditSince(t, e.pg, mark), "identity.test_login", "success", "")
			if idOf(ev.ActorUserID) != e.admin.ID || ev.Detail["idp_email"] != "sub-tester@example.com" || ev.Detail["idp_name"] != "User sub-tester" || ev.Detail["revision"] != float64(1) {
				t.Errorf("audit event = %+v", ev)
			}
			wantNoneOf(t, "audit event", fmt.Sprint(ev), idpClientSecret, "idp-access-token-value", c.Value)
			e.idp.mu.Lock()
			idToken := e.idp.lastIDToken
			e.idp.mu.Unlock()
			wantNoneOf(t, "logs", logs.String(), idpClientSecret, "idp-access-token-value", idToken, q, c.Value)
			// The state is spent: a replay is a sign-in callback that finds no
			// transaction (or, with no active provider, no provider).
			replay := "provider"
			if active {
				replay = "state"
			}
			wantSSOError(t, e.callback(q, c), replay)
			if active { // the active provider still signs people in
				if tok := e.token(ssoClaims("sub-regular", "artex-ops")); tok == "" {
					t.Error("no token for a regular sign-in")
				}
			}
		})
	}
}

// A test sign-in that does not prove the draft ends with a fixed code, leaves
// the draft untested and creates nothing.
func TestIdentityTestLoginFailures(t *testing.T) {
	admins := ssoClaims("sub-adm", "artex-admins")
	for name, c := range map[string]struct {
		claims map[string]any
		before func(e *idEnv) // after the provider authenticated, before the callback
		code   string
	}{
		"not in the admin group":     {ssoClaims("sub-op", "artex-ops"), nil, "not_admin"},
		"no groups claim":            {ssoClaims("sub-nogroups"), nil, "groups"},
		"groups that are no strings": {map[string]any{"sub": "s", "groups": []any{1, 2}}, nil, "groups"},
		"a wrong nonce": {admins, func(e *idEnv) {
			e.idp.behave(func(b *idpBehavior) { b.mutate = func(m map[string]any) { m["nonce"] = "not-the-nonce" } })
		}, "token"},
		"an ID token of another key": {admins, func(e *idEnv) { e.idp.behave(func(b *idpBehavior) { b.signWithOther = true }) }, "token"},
		"no ID token":                {admins, func(e *idEnv) { e.idp.behave(func(b *idpBehavior) { b.noIDToken = true }) }, "token"},
		"the provider is down":       {admins, func(e *idEnv) { e.idp.behave(func(b *idpBehavior) { b.failDiscovery = true }) }, "provider"},
		"the draft was edited": {admins, func(e *idEnv) {
			e.put(1, map[string]any{"admin_group": "artex-admins"})
		}, "stale"},
		"the draft was discarded": {admins, func(e *idEnv) {
			wantStatus(e.t, e.api("DELETE", "/api/admin/identity/draft", ""), 200)
		}, "stale"},
		"the admin's session was revoked": {admins, func(e *idEnv) {
			e.exec(`UPDATE user_sessions SET revoked_at=now() WHERE user_id=$1`, e.admin.ID)
		}, "session"},
		"the admin was disabled": {admins, func(e *idEnv) {
			e.exec(`UPDATE users SET disabled_at=now() WHERE id=$1`, e.admin.ID)
		}, "session"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newIdentityEnv(t, false)
			logs := sinkLog(t)
			e.put(0, nil)
			before := e.created()
			mark := auditMark(t, e.pg)
			ck, q := e.testLogin(e.tok, 1, c.claims)
			if c.before != nil {
				c.before(e)
			}
			cb := e.callback(q, ck)
			e.wantTestResult(cb, c.code)
			if d := e.draft(); d != nil && d.TestedRevision != nil {
				t.Errorf("draft tested after a failed test: %+v", d)
			}
			if after := e.created(); after != before {
				t.Errorf("created %v before, %v after a failed test; want nothing", before, after)
			}
			wantAudit(t, auditSince(t, e.pg, mark), "identity.test_login", "failure", c.code)
			wantNoneOf(t, "response", cb.Body.String()+cb.Header().Get("Location"), idpSentinel, q)
			wantNoneOf(t, "logs", logs.String(), idpSentinel, idpClientSecret, q)
		})
	}

	t.Run("another browser", func(t *testing.T) {
		e := newIdentityEnv(t, true)
		e.put(0, nil)
		_, q := e.testLogin(e.tok, 1, admins)
		mark := auditMark(t, e.pg)
		// A test sign-in ends on the identity page, audited as a test and not
		// as a sign-in, so it cannot fill the sign-in log.
		e.wantTestResult(e.callback(q, &http.Cookie{Name: oidcCookieHost, Value: "someone-elses-cookie"}), "state")
		events := auditSince(t, e.pg, mark)
		wantAudit(t, events, "identity.test_login", "failure", "state")
		if findAudit(events, func(ev db.AuditEvent) bool { return ev.Event == auditEventOIDCLogin }) != nil {
			t.Error("a test sign-in from another browser wrote an auth.oidc_login row")
		}
		wantSSOError(t, e.callback(q, nil), "state") // the transaction went with the first try
		e.wantTested(false)
	})
	t.Run("unknown state", func(t *testing.T) {
		e := newIdentityEnv(t, true)
		e.put(0, nil)
		ck, _ := e.testLogin(e.tok, 1, admins)
		wantSSOError(t, e.callback("code=x&state=nope", ck), "state")
		e.wantTested(false)
	})
	t.Run("the provider reports an error", func(t *testing.T) {
		e := newIdentityEnv(t, false)
		e.put(0, nil)
		ck, q := e.testLogin(e.tok, 1, admins)
		st, _ := url.ParseQuery(q)
		cb := e.callback("error=access_denied&error_description="+idpSentinel+"&state="+st.Get("state"), ck)
		e.wantTestResult(cb, "provider")
		e.wantTested(false)
	})
	t.Run("a revision that is not the draft's", func(t *testing.T) {
		e := newIdentityEnv(t, false)
		wantStatus(t, e.api("POST", "/api/admin/identity/draft/test-login", `{"revision":1}`), 404)
		e.put(0, nil)
		wantStatus(t, e.api("POST", "/api/admin/identity/draft/test-login", `{"revision":2}`), 409)
		wantStatus(t, e.api("POST", "/api/admin/identity/draft/test-login", `{}`), 409)
	})
}

// A test sign-in is not a login: its state does nothing at the login
// handoff, and a login's state is not a test.
func TestIdentityTestStateIsNotALogin(t *testing.T) {
	e := newIdentityEnv(t, true)
	e.put(0, nil)
	ck, q := e.testLogin(e.tok, 1, ssoClaims("sub-x", "artex-admins"))
	before := e.created()
	cb := e.callback(q, ck)
	e.wantTestResult(cb, "ok")
	if after := e.created(); after != before {
		t.Errorf("created %v before, %v after; want nothing", before, after)
	}
	if e.identities() != 0 || e.sessions() != 0 {
		t.Errorf("%d identities and %d sessions of the provider, want none", e.identities(), e.sessions())
	}
	// A regular login's state at the test callback path still takes the login route.
	loc, lc := e.start()
	lq := e.idp.authorize(t, loc, ssoClaims("sub-login", "artex-ops"))
	if !isHandoff(e.callback(lq, lc)) {
		t.Error("a regular sign-in no longer ends in a handoff")
	}
}

// Activation needs a test sign-in by the calling admin at the draft's current
// revision (anything else is 409 and changes nothing), makes the draft the
// active provider and closes the password paths, and revokes no session.
func TestIdentityActivate(t *testing.T) {
	for _, active := range []bool{false, true} {
		t.Run(fmt.Sprintf("an active provider already %v", active), func(t *testing.T) {
			e := newIdentityEnv(t, active)
			wantActiveID := ""
			if active {
				wantActiveID = idpProviderID
			}
			admins := ssoClaims("sub-adm", "artex-admins")
			otherTok := tokenFor(t, e.s, roleUser(t, e.pg, "idother", db.RoleOperator))
			secondTok := tokenFor(t, e.s, roleUser(t, e.pg, "idsecond", db.RoleAdmin))
			legacy, err := signJWTVersion(e.s.jwtKey, e.s.pwdVersion.Load())
			if err != nil {
				t.Fatal(err)
			}
			sessions := map[string]string{"admin": e.tok, "other": otherTok, "legacy": legacy}
			wantSessionsWork := func(when string) {
				t.Helper()
				for name, tok := range sessions {
					if got := protectedStatus(e.s, tok); got != 200 {
						t.Errorf("the %s session %s = %d, want it to keep working", name, when, got)
					}
				}
			}
			live := func() int { return e.count(`SELECT count(*) FROM user_sessions WHERE revoked_at IS NULL`) }
			activate := func(tok string, revision int64) *httptest.ResponseRecorder {
				return e.apiAs(tok, "POST", "/api/admin/identity/activate", fmt.Sprintf(`{"revision":%d}`, revision))
			}
			liveBefore := live()
			wantRefused := func(w *httptest.ResponseRecorder) {
				t.Helper()
				wantStatus(t, w, 409)
				if jsonBody[struct {
					Reason string `json:"reason"`
				}](t, w).Reason != "not_tested" {
					t.Errorf("409 body = %s", w.Body.String())
				}
				v := e.view()
				if (wantActiveID == "") != (v.Active == nil) || (v.Active != nil && v.Active.ID != wantActiveID) {
					t.Errorf("active provider after a refused activation = %+v, want %q", v.Active, wantActiveID)
				}
				if live() != liveBefore {
					t.Errorf("%d live sessions after a refused activation, want %d", live(), liveBefore)
				}
			}
			wantSessionsWork("before activation")
			if !active {
				wantStatus(t, e.do("POST", "/api/auth/login", `{"username":"ARTEX","password":"correct-horse-1"}`, "", nil), 200)
				liveBefore = live()
			}

			wantRefused(activate(e.tok, 1)) // there is no draft
			e.put(0, nil)
			wantRefused(activate(e.tok, 1)) // not tested
			ck, q := e.testLogin(e.tok, 1, admins)
			e.wantTestResult(e.callback(q, ck), "ok")
			wantRefused(activate(secondTok, 1)) // tested by another admin
			wantRefused(activate(e.tok, 2))     // a revision that is not the draft's
			wantRefused(activate(e.tok, 0))
			e.put(1, map[string]any{"approver_group": "artex-approvers"}) // an edit after the test un-tests it
			wantRefused(activate(e.tok, 2))
			wantRefused(activate(e.tok, 1))
			if e.view().Draft.Tested {
				t.Error("an edited draft is still tested")
			}

			ck, q = e.testLogin(e.tok, 2, admins)
			e.wantTestResult(e.callback(q, ck), "ok")
			mark := auditMark(t, e.pg)
			draftID := e.draft().ID
			w := activate(e.tok, 2)
			wantStatus(t, w, 200)
			if got := jsonBody[map[string]any](t, w); len(got) != 1 || got["mode"] != "oidc" {
				t.Errorf("activation answered %v, want only {mode: oidc}", got)
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", w.Header().Get("Cache-Control"))
			}
			v := e.view()
			if v.Mode != "oidc" || v.Active == nil || v.Active.ID != draftID || v.Active.Revision != 2 || v.Active.ApproverGroup != "artex-approvers" || v.Draft != nil {
				t.Errorf("view after activation = %+v %+v, want the draft active and no draft", v.Active, v.Draft)
			}
			if n := e.count(`SELECT count(*) FROM identity_providers`); n != 1 {
				t.Errorf("%d providers after activation, want 1", n)
			}
			// Nobody is signed out; the password paths are closed.
			wantSessionsWork("after activation")
			if live() != liveBefore {
				t.Errorf("%d live sessions after activation, want %d", live(), liveBefore)
			}
			wantStatus(t, e.do("POST", "/api/auth/login", `{"username":"ARTEX","password":"correct-horse-1"}`, "", nil), 403)
			if got := e.do("GET", "/api/auth/status", "", "", nil); !strings.Contains(got.Body.String(), `"oidc"`) {
				t.Errorf("status after activation = %s", got.Body.String())
			}
			// And the new provider signs people in.
			if tok := e.token(ssoClaims("sub-after", "artex-ops")); tok == "" {
				t.Error("no token from the activated provider")
			}

			ev := wantAudit(t, auditSince(t, e.pg, mark), "identity.activated", "success", "")
			if idOf(ev.ActorUserID) != e.admin.ID || ev.Detail["issuer"] != e.idp.srv.URL || ev.Detail["client_id"] != idpClientID || ev.Detail["revision"] != float64(2) {
				t.Errorf("audit event = %+v", ev)
			}
			wantNoneOf(t, "audit event", fmt.Sprint(ev), idpClientSecret)
			wantStatus(t, activate(e.tok, 2), 409) // the draft is gone
			failed := 0
			all, err := e.pg.ListAudit(0, db.AuditListMax, "identity.activated")
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range all {
				if a.Outcome == "failure" && a.Reason == "not_tested" && idOf(a.ActorUserID) == e.admin.ID {
					failed++
				}
			}
			if failed < 7 {
				t.Errorf("%d refused activations audited, want at least the 7 made", failed)
			}
		})
	}
}

// The client secret never follows an issuer or client ID it was not entered
// for: a draft seeded from the active provider, or an update with an empty
// secret, whose issuer or client ID differs from the row the secret came from
// is 400 on client_secret, and nothing is written. An unchanged issuer and
// client ID keep the secret; a secret entered again is used.
func TestIdentityDraftSecretStaysWithItsIssuer(t *testing.T) {
	e := newIdentityEnv(t, true)
	mark := auditMark(t, e.pg)
	other := map[string]any{"issuer": "https://other-idp.example", "client_secret": nil}
	otherClient := map[string]any{"client_id": "another-client", "client_secret": ""}
	for name, over := range map[string]map[string]any{"issuer": other, "client ID": otherClient} {
		w := e.api("PUT", "/api/admin/identity/draft", e.draftBody(0, over))
		wantStatus(t, w, 400)
		if got := jsonBody[struct {
			Field string `json:"field"`
		}](t, w).Field; got != "client_secret" {
			t.Errorf("seeding with another %s: field %q, want client_secret", name, got)
		}
		if e.draft() != nil {
			t.Fatalf("seeding with another %s wrote a draft that holds the active provider's secret", name)
		}
	}
	// The same issuer and client ID may omit the secret: it is the active one's.
	e.put(0, map[string]any{"client_secret": nil})
	if got := e.draft().ClientSecret; got != idpClientSecret {
		t.Fatalf("seeded secret = %q, want the active provider's", got)
	}
	// An update that moves the draft to another issuer or client ID needs one.
	for name, over := range map[string]map[string]any{"issuer": other, "client ID": otherClient} {
		d := e.draft()
		wantStatus(t, e.api("PUT", "/api/admin/identity/draft", e.draftBody(d.Revision, over)), 400)
		if got := e.draft(); got.Revision != d.Revision || got.Issuer != d.Issuer || got.ClientID != d.ClientID || got.ClientSecret != idpClientSecret {
			t.Errorf("a refused update for another %s changed the draft: %+v", name, got)
		}
	}
	// With a secret entered again, the change goes through and the old one is gone.
	d := e.draft()
	e.put(d.Revision, map[string]any{"issuer": "https://other-idp.example", "client_secret": "secret-for-the-other-issuer"})
	if got := e.draft(); got.Issuer != "https://other-idp.example" || got.ClientSecret != "secret-for-the-other-issuer" {
		t.Errorf("draft after the change = %q with secret %q", got.Issuer, got.ClientSecret)
	}
	for _, ev := range auditSince(t, e.pg, mark) {
		if ev.Event == "identity.draft_saved" && strings.Contains(fmt.Sprint(ev.Detail), idpClientSecret) {
			t.Error("an audit event holds the secret")
		}
	}
}

// The redirect URL is https, or http only for a loopback host.
func TestIdentityRedirectURLScheme(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://artex.example/api/auth/oidc/callback":         true,
		"http://localhost/api/auth/oidc/callback":              true,
		"http://localhost:8080/api/auth/oidc/callback":         true,
		"http://127.0.0.1:8080/api/auth/oidc/callback":         true,
		"http://[::1]:8080/api/auth/oidc/callback":             true,
		"http://artex.example/api/auth/oidc/callback":          false,
		"http://192.0.2.7/api/auth/oidc/callback":              false,
		"http://localhost.evil.example/api/auth/oidc/callback": false,
		"http://127.0.0.1.evil.example/api/auth/oidc/callback": false,
		"ftp://localhost/api/auth/oidc/callback":               false,
		"https://artex.example/api/auth/oidc/callback/":        false,
	} {
		if got := validCallback(raw); got != want {
			t.Errorf("validCallback(%q) = %v, want %v", raw, got, want)
		}
	}
	e := newIdentityEnv(t, false)
	w := e.api("PUT", "/api/admin/identity/draft", e.draftBody(0, map[string]any{"redirect_url": "http://artex.example/api/auth/oidc/callback"}))
	wantStatus(t, w, 400)
	if got := jsonBody[struct {
		Field string `json:"field"`
	}](t, w).Field; got != "redirect_url" {
		t.Errorf("field = %q, want redirect_url", got)
	}
	e.put(0, map[string]any{"redirect_url": "http://localhost:3000/api/auth/oidc/callback"})
}

// The mode the identity API reports is "local" or "oidc".
func TestIdentityModeNames(t *testing.T) {
	e := newIdentityEnv(t, false)
	if got := e.view().Mode; got != "local" {
		t.Errorf("mode without a provider = %q, want local", got)
	}
	e.put(0, nil)
	if got := e.view().Mode; got != "local" {
		t.Errorf("mode with only a draft = %q, want local", got)
	}
	a := newIdentityEnv(t, true)
	if got := a.view().Mode; got != "oidc" {
		t.Errorf("mode with an active provider = %q, want oidc", got)
	}
	if body := a.api("GET", "/api/admin/identity", "").Body.String(); !strings.Contains(body, `"mode":"oidc"`) {
		t.Errorf("GET body %s lacks \"mode\":\"oidc\"", body)
	}
}

// A sign-in that began under a provider that was replaced (or recovered)
// before its session row was written ends in an error and no session.
func TestOIDCCallbackProviderChangedBeforeSession(t *testing.T) {
	e := newSSOEnv(t, true)
	e.idp.behave(func(b *idpBehavior) {
		b.onToken = func() { e.exec(`UPDATE identity_providers SET revision = revision + 1 WHERE state='active'`) }
	})
	cb, _, _ := e.signIn(ssoClaims("sub-moved", "artex-ops"))
	wantSSOError(t, cb, "unavailable")
	if n := e.sessions(); n != 0 {
		t.Errorf("%d sessions of a sign-in under a replaced provider, want none", n)
	}
	// Control: the same flow with no change signs in.
	e.idp.behave(func(b *idpBehavior) { b.onToken = nil })
	if cb, _, _ := e.signIn(ssoClaims("sub-moved", "artex-ops")); !isHandoff(cb) {
		t.Errorf("a sign-in with no change = %d %q, want a handoff", cb.Code, cb.Header().Get("Location"))
	}
}

func TestSetRetryAfter(t *testing.T) {
	for wait, want := range map[time.Duration]string{time.Millisecond: "1", time.Second: "1", 1500 * time.Millisecond: "2", 59 * time.Second: "59"} {
		w := httptest.NewRecorder()
		if got := setRetryAfter(w, wait); strconv.Itoa(got) != want || w.Header().Get("Retry-After") != want {
			t.Errorf("setRetryAfter(%v) = %d, header %q, want %s", wait, got, w.Header().Get("Retry-After"), want)
		}
	}
}
