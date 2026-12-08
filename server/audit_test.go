package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
)

// auditMark is the newest audit id now; auditSince lists what was written
// after it, oldest first. The audit table is shared by every test and never
// deleted from, so a test reads only its own rows.
func auditMark(t *testing.T, pg *db.DB) int64 {
	t.Helper()
	var id int64
	if err := pg.QueryRow(`SELECT COALESCE(max(id), 0) FROM identity_audit_log`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func auditSince(t *testing.T, pg *db.DB, mark int64) []db.AuditEvent {
	t.Helper()
	all, err := pg.ListAudit(0, db.AuditListMax, "")
	if err != nil {
		t.Fatal(err)
	}
	var out []db.AuditEvent
	for i := len(all) - 1; i >= 0; i-- {
		if all[i].ID > mark {
			out = append(out, all[i])
		}
	}
	return out
}

// wantAudit checks that exactly one event with these fields was written, and
// returns it.
func wantAudit(t *testing.T, events []db.AuditEvent, event, outcome, reason string) db.AuditEvent {
	t.Helper()
	var found []db.AuditEvent
	for _, e := range events {
		if e.Event == event && e.Outcome == outcome && e.Reason == reason {
			found = append(found, e)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d %s/%s/%q events in %+v, want 1", len(found), event, outcome, reason, events)
	}
	return found[0]
}

func idOf(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

// roleUser creates a local user with global local bindings for roles, and
// deletes it after the test.
func roleUser(t *testing.T, pg *db.DB, name string, roles ...string) *db.User {
	t.Helper()
	u, err := pg.CreateUser(db.NewUser{Username: fmt.Sprintf("%s-%d", name, time.Now().UnixNano())})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM users WHERE id=$1`, u.ID) })
	for _, r := range roles {
		if _, err := pg.Exec(`INSERT INTO role_bindings (user_id, role, source) VALUES ($1, $2, 'local')`, u.ID, r); err != nil {
			t.Fatal(err)
		}
	}
	return u
}

// adminAPI is a Server on PostgreSQL behind the production handler, with the
// ARTEX account (every role) signed in.
type adminAPI struct {
	t     *testing.T
	s     *Server
	h     http.Handler
	pg    *db.DB
	admin string // ARTEX's token
	n     int
}

func newAdminAPI(t *testing.T) *adminAPI {
	t.Helper()
	s, login := sessionTestServer(t)
	return &adminAPI{t: t, s: s, h: s.Handler(), pg: s.m.pg, admin: login()}
}

// do sends a JSON request as token; every call comes from its own address, so
// the sign-in limiter of one test does not reach the next.
func (a *adminAPI) do(method, path, token, body string) *httptest.ResponseRecorder {
	a.t.Helper()
	a.n++
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = fmt.Sprintf("198.51.100.%d:5000", a.n%250+1)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	a.h.ServeHTTP(w, r)
	return w
}

func (a *adminAPI) login(user, password string) *httptest.ResponseRecorder {
	body, err := json.Marshal(map[string]string{"username": user, "password": password})
	if err != nil {
		a.t.Fatal(err)
	}
	return a.do("POST", "/api/auth/login", "", string(body))
}

func jsonBody[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("response %d %q is not the expected JSON: %v", w.Code, w.Body.String(), err)
	}
	return v
}

func wantStatus(t *testing.T, w *httptest.ResponseRecorder, code int) {
	t.Helper()
	if w.Code != code {
		t.Fatalf("status = %d, want %d (body %s)", w.Code, code, w.Body.String())
	}
}

// Password sign-ins are audited: a success, a wrong password for a known and
// an unknown name (the typed name is cleaned and cut), a disabled account, and
// the answer to the client does not change. No row holds a password.
func TestAuditPasswordLogin(t *testing.T) {
	a := newAdminAPI(t)
	hash, err := bcrypt.GenerateFromPassword([]byte("local-user-pw-1"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("pwuser-%d", time.Now().UnixNano())
	u, err := a.pg.CreateUser(db.NewUser{Username: name, PasswordHash: string(hash)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = a.pg.Exec(`DELETE FROM users WHERE id=$1`, u.ID) })
	if _, err := a.pg.Exec(`INSERT INTO role_bindings (user_id, role, source) VALUES ($1, 'operator', 'local')`, u.ID); err != nil {
		t.Fatal(err)
	}
	mark := auditMark(t, a.pg)

	wantStatus(t, a.login(name, "local-user-pw-1"), 200)
	bad := a.login(name, "wrong-password-xyz")
	wantStatus(t, bad, 401)
	typed := "ghost‮\x00" + strings.Repeat("g", 100)
	unknown := a.login(typed, "another-wrong-password")
	wantStatus(t, unknown, 401)
	if bad.Body.String() != unknown.Body.String() {
		t.Errorf("a wrong password answers %q, an unknown user %q: they must not differ", bad.Body.String(), unknown.Body.String())
	}
	if ok, err := a.pg.DisableUser(u.ID); !ok || err != nil {
		t.Fatal(ok, err)
	}
	wantStatus(t, a.login(name, "local-user-pw-1"), 403)
	wantStatus(t, a.login(name, "wrong-password-xyz"), 401)

	events := auditSince(t, a.pg, mark)
	ok := wantAudit(t, events, "auth.login", "success", "")
	if idOf(ok.ActorUserID) != u.ID || idOf(ok.SubjectUserID) != u.ID || ok.ActorUsername != name || ok.ClientIP == "" {
		t.Errorf("success = %+v, want the user as actor and subject, with the client address", ok)
	}
	var failures int
	for _, e := range events {
		if e.Event == "auth.login" && e.Outcome == "failure" {
			failures++
			if e.ActorUserID != nil {
				t.Errorf("a failed sign-in has an actor: %+v", e)
			}
		}
	}
	if failures != 4 {
		t.Errorf("%d failed sign-ins audited, want 4 (wrong password, unknown user, disabled, wrong password for the disabled user): %+v", failures, events)
	}
	wantAudit(t, events, "auth.login", "failure", "disabled")
	ghost := findAudit(events, func(e db.AuditEvent) bool { return e.SubjectUserID == nil && e.Reason == "bad_credentials" })
	if want := "ghost" + strings.Repeat("g", 59); ghost == nil || ghost.SubjectUsername != want {
		t.Errorf("unknown user's row = %+v, want the typed name cleaned and cut to %q", ghost, want)
	}
	known := findAudit(events, func(e db.AuditEvent) bool { return idOf(e.SubjectUserID) == u.ID && e.Reason == "bad_credentials" })
	if known == nil || known.SubjectUsername != name {
		t.Errorf("known user's wrong password row = %+v", known)
	}
	dump := fmt.Sprintf("%+v", events)
	wantNoneOf(t, "the audit rows of password sign-ins", dump, "local-user-pw-1", "wrong-password-xyz", "another-wrong-password", string(hash))
	for _, e := range events {
		if len(e.Detail) != 0 {
			t.Errorf("sign-in event %s has detail %v, want none", e.Event, e.Detail)
		}
	}
}

func findAudit(events []db.AuditEvent, f func(db.AuditEvent) bool) *db.AuditEvent {
	for i := range events {
		if f(events[i]) {
			return &events[i]
		}
	}
	return nil
}

// A sign-in turned away for the rate limit, or because single sign-on is
// active, is audited, but an unauthenticated client cannot write more than one
// such row a minute from an address.
func TestAuditLoginRefusalsAreThrottled(t *testing.T) {
	t.Run("rate limited", func(t *testing.T) {
		a := newAdminAPI(t)
		mark := auditMark(t, a.pg)
		for range loginMaxAttempts + 8 {
			r := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"nobody","password":"x"}`))
			r.RemoteAddr = "192.0.2.77:1"
			w := httptest.NewRecorder()
			a.s.authLogin(w, r)
		}
		events := auditSince(t, a.pg, mark)
		wantAudit(t, events, "auth.login", "failure", "rate_limited")
		var bad int
		for _, e := range events {
			if e.Reason == "bad_credentials" {
				bad++
			}
		}
		if bad != loginMaxAttempts {
			t.Errorf("%d bad_credentials rows, want one per attempt that was let through (%d)", bad, loginMaxAttempts)
		}
	})

	t.Run("single sign-on is active", func(t *testing.T) {
		e := newSSOEnv(t, true)
		mark := auditMark(t, e.s.m.pg)
		for range 6 {
			w := e.do("POST", "/api/auth/login", `{"username":"ARTEX","password":"correct-horse-1"}`, "192.0.2.88", nil)
			wantStatus(t, w, 403)
		}
		w := e.do("POST", "/api/auth/login", `{"username":"ARTEX","password":"correct-horse-1"}`, "192.0.2.89", nil)
		wantStatus(t, w, 403)
		events := auditSince(t, e.s.m.pg, mark)
		if len(events) != 2 {
			t.Fatalf("%d rows for 7 refused sign-ins from 2 addresses, want 2: %+v", len(events), events)
		}
		wantAudit(t, events[:1], "auth.login", "failure", "sso_active")
	})
}

// Single sign-on callbacks are audited with the fixed reason codes, the
// subject is the provisioned user when known, and no row holds the raw query,
// code, state, token, client secret or handoff code.
func TestAuditOIDCLogin(t *testing.T) {
	e := newSSOEnv(t, true)
	pg := e.s.m.pg
	mark := auditMark(t, pg)

	cb, c, q := e.signIn(ssoClaims("sub-audit", "artex-admins"))
	handoff := handoffOf(t, cb)
	e.exchange(handoff, c)
	// Replayed state, a user the groups do not allow, and a disabled one.
	wantSSOError(t, e.callback(q, c), "state")
	denied, _, deniedQuery := e.signIn(ssoClaims("sub-nogroup", "everyone"))
	wantSSOError(t, denied, "groups")
	var id int64
	if err := pg.QueryRow(`SELECT user_id FROM user_identities WHERE subject='sub-audit'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if ok, err := pg.DisableUser(id); !ok || err != nil {
		t.Fatal(ok, err)
	}
	off, _, offQuery := e.signIn(ssoClaims("sub-audit", "artex-admins"))
	wantSSOError(t, off, "disabled")

	events := auditSince(t, pg, mark)
	okRow := wantAudit(t, events, "auth.oidc_login", "success", "")
	if idOf(okRow.SubjectUserID) != id || idOf(okRow.ActorUserID) != id || okRow.SubjectUsername != "sub-audit" {
		t.Errorf("success = %+v, want the provisioned user", okRow)
	}
	if st := wantAudit(t, events, "auth.oidc_login", "failure", "state"); st.SubjectUserID != nil {
		t.Errorf("replayed state names a user: %+v", st)
	}
	if g := wantAudit(t, events, "auth.oidc_login", "failure", "groups"); g.SubjectUserID != nil {
		t.Errorf("a user that was never linked has a subject: %+v", g)
	}
	dis := wantAudit(t, events, "auth.oidc_login", "failure", "disabled")
	if idOf(dis.SubjectUserID) != id || dis.ActorUserID != nil {
		t.Errorf("disabled = %+v, want the user as subject and no actor", dis)
	}

	e.idp.mu.Lock()
	idToken := e.idp.lastIDToken
	e.idp.mu.Unlock()
	dump := fmt.Sprintf("%+v", events)
	secrets := []string{handoff, q, deniedQuery, offQuery, idToken, idpClientSecret, "idp-access-token-value", cookieOf(c)}
	for _, query := range []string{q, deniedQuery, offQuery} {
		for _, v := range strings.Split(query, "&") {
			if _, val, _ := strings.Cut(v, "="); len(val) > 8 {
				secrets = append(secrets, val)
			}
		}
	}
	wantNoneOf(t, "the audit rows of single sign-on callbacks", dump, secrets...)
	for _, ev := range events {
		if len(ev.Detail) != 0 {
			t.Errorf("callback event has detail %v, want none", ev.Detail)
		}
	}
}

func cookieOf(c *http.Cookie) string {
	if c == nil {
		return ""
	}
	return c.Value
}

// Signing out is audited, and so is a logout whose token has no row.
func TestAuditLogout(t *testing.T) {
	a := newAdminAPI(t)
	mark := auditMark(t, a.pg)
	wantStatus(t, a.do("POST", "/api/auth/logout", a.admin, ""), 204)
	ev := wantAudit(t, auditSince(t, a.pg, mark), "auth.logout", "success", "")
	if ev.ActorUsername != "ARTEX" || idOf(ev.SubjectUserID) != idOf(ev.ActorUserID) || ev.ClientIP == "" {
		t.Errorf("logout = %+v, want ARTEX as actor and subject with a client address", ev)
	}
	// A request without a session is not a logout.
	mark = auditMark(t, a.pg)
	wantStatus(t, a.do("POST", "/api/auth/logout", "", ""), 401)
	if got := auditSince(t, a.pg, mark); len(got) != 0 {
		t.Errorf("a refused logout wrote %+v", got)
	}
}

// A failed audit write is logged without its detail and changes nothing the
// client sees.
func TestAuditWriteFailureDoesNotBlock(t *testing.T) {
	a := newAdminAPI(t)
	logs := sinkLog(t)
	sessionErrLogAt.Store(0) // the store error log is rate limited for the whole process
	if _, err := a.pg.Exec(`ALTER TABLE identity_audit_log RENAME TO identity_audit_log_x`); err != nil {
		t.Fatal(err)
	}
	renamed := true
	restore := func() {
		if renamed {
			if _, err := a.pg.Exec(`ALTER TABLE identity_audit_log_x RENAME TO identity_audit_log`); err != nil {
				t.Error(err)
			}
			renamed = false
		}
	}
	t.Cleanup(restore)
	w := a.login("ARTEX", "correct-horse-1")
	restore()
	wantStatus(t, w, 200)
	if !strings.Contains(logs.String(), "audit event") {
		t.Errorf("logs = %q, want the failed write logged", logs.String())
	}
	wantNoneOf(t, "logs", logs.String(), "correct-horse-1")
}

// The users list has the documented shape, counts, sources and roles.
func TestAdminUsersList(t *testing.T) {
	a := newAdminAPI(t)
	op := roleUser(t, a.pg, "listop", db.RoleOperator)
	tokenFor(t, a.s, op)
	tokenFor(t, a.s, op)
	w := a.do("GET", "/api/admin/users", a.admin, "")
	wantStatus(t, w, 200)
	var raw []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	wantKeys := []string{"active_sessions", "disabled", "display_name", "email", "id", "is_break_glass", "last_login_at", "roles", "source", "username"}
	for _, row := range raw {
		var keys []string
		for k := range row {
			keys = append(keys, k)
		}
		if len(keys) != len(wantKeys) {
			t.Fatalf("user %v has keys %v, want %v", row["username"], keys, wantKeys)
		}
		for _, k := range wantKeys {
			if _, ok := row[k]; !ok {
				t.Fatalf("user %v has no %s", row["username"], k)
			}
		}
	}
	users := jsonBody[[]db.AdminUser](t, w)
	var artex, listop *db.AdminUser
	for i := range users {
		switch users[i].ID {
		case op.ID:
			listop = &users[i]
		default:
			if users[i].Username == "ARTEX" {
				artex = &users[i]
			}
		}
	}
	if artex == nil || !artex.BreakGlass || artex.Source != "local" || artex.ActiveSessions < 1 || len(artex.Roles) != 3 {
		t.Errorf("ARTEX = %+v", artex)
	}
	if listop == nil || listop.ActiveSessions != 2 || len(listop.Roles) != 1 || listop.Roles[0] != "operator" || listop.Disabled || listop.Source != "local" {
		t.Errorf("operator = %+v, want 2 live sessions and the operator role", listop)
	}
	if strings.Contains(w.Body.String(), "password") {
		t.Errorf("the user list mentions a password: %s", w.Body.String())
	}
}

// Disabling a user revokes its sessions at once (even a cached one) and is
// audited; enabling is audited; the caller cannot disable itself, the last
// break-glass account cannot be disabled, an unknown id is 404.
func TestAdminUserDisableEnable(t *testing.T) {
	a := newAdminAPI(t)
	admin := roleUser(t, a.pg, "disadmin", db.RoleAdmin)
	adminTok := tokenFor(t, a.s, admin)
	victim := roleUser(t, a.pg, "disvictim", db.RoleOperator)
	victimTok := tokenFor(t, a.s, victim)
	if got := protectedStatus(a.s, victimTok); got != 200 { // fills the session cache
		t.Fatalf("victim's session: %d", got)
	}
	path := fmt.Sprintf("/api/admin/users/%d", victim.ID)
	mark := auditMark(t, a.pg)

	self := a.do("PATCH", fmt.Sprintf("/api/admin/users/%d", admin.ID), adminTok, `{"disabled":true}`)
	wantStatus(t, self, 409)
	if body := jsonBody[map[string]string](t, self); body["error"] != errDisableSelf || body["reason"] != "self" {
		t.Errorf("self-disable body = %v, want the fixed message and reason self", body)
	}
	if got := protectedStatus(a.s, adminTok); got != 200 {
		t.Errorf("the caller's own session after a refused self-disable: %d, want 200", got)
	}

	wantStatus(t, a.do("PATCH", path, adminTok, `{"disabled":true}`), 200)
	if got := protectedStatus(a.s, victimTok); got != 401 {
		t.Errorf("disabled user's cached session: %d, want 401 at once", got)
	}
	if w := a.do("GET", "/api/admin/users", adminTok, ""); w.Code != 200 {
		t.Fatalf("list: %d", w.Code)
	} else {
		for _, u := range jsonBody[[]db.AdminUser](t, w) {
			if u.ID == victim.ID && (!u.Disabled || u.ActiveSessions != 0) {
				t.Errorf("victim in the list = %+v, want disabled with no sessions", u)
			}
		}
	}
	wantStatus(t, a.do("PATCH", path, adminTok, `{"disabled":false}`), 200)
	if got := protectedStatus(a.s, victimTok); got != 401 {
		t.Errorf("an enabled user's revoked session: %d, want it to stay revoked", got)
	}
	if got := protectedStatus(a.s, tokenFor(t, a.s, victim)); got != 200 {
		t.Errorf("a new session of the enabled user: %d, want 200", got)
	}

	// The last enabled break-glass account, another admin trying.
	glass := a.do("PATCH", fmt.Sprintf("/api/admin/users/%d", artexID(t, a.pg)), adminTok, `{"disabled":true}`)
	wantStatus(t, glass, 409)
	if body := jsonBody[map[string]string](t, glass); body["error"] != errDisableLastGlass || body["reason"] != "last_break_glass" {
		t.Errorf("last break-glass body = %v, want the fixed message and reason last_break_glass", body)
	}

	wantStatus(t, a.do("PATCH", "/api/admin/users/999999999", adminTok, `{"disabled":true}`), 404)
	wantStatus(t, a.do("PATCH", "/api/admin/users/999999999", adminTok, `{"disabled":false}`), 404)
	wantStatus(t, a.do("PATCH", "/api/admin/users/abc", adminTok, `{"disabled":true}`), 404)
	wantStatus(t, a.do("PATCH", path, adminTok, `{}`), 400)
	wantStatus(t, a.do("PATCH", path, adminTok, `nonsense`), 400)

	events := auditSince(t, a.pg, mark)
	dis := wantAudit(t, events, "user.disabled", "success", "")
	if idOf(dis.ActorUserID) != admin.ID || idOf(dis.SubjectUserID) != victim.ID || dis.ActorUsername != admin.Username || dis.SubjectUsername != victim.Username {
		t.Errorf("user.disabled = %+v, want the admin as actor and the victim as subject", dis)
	}
	en := wantAudit(t, events, "user.enabled", "success", "")
	if idOf(en.ActorUserID) != admin.ID || idOf(en.SubjectUserID) != victim.ID {
		t.Errorf("user.enabled = %+v", en)
	}
	wantAudit(t, events, "user.disabled", "failure", "self")
	wantAudit(t, events, "user.disabled", "failure", "last_break_glass")
}

func artexID(t *testing.T, pg *db.DB) int64 {
	t.Helper()
	u, err := pg.GetUserByUsername("ARTEX")
	if err != nil || u == nil {
		t.Fatal(u, err)
	}
	return u.ID
}

// Revoking sessions stops a cached session at once, counts what it revoked,
// may be aimed at the caller (which signs the caller out), is audited, and is
// 404 for an unknown user.
func TestAdminRevokeSessions(t *testing.T) {
	a := newAdminAPI(t)
	admin := roleUser(t, a.pg, "revadmin", db.RoleAdmin)
	adminTok := tokenFor(t, a.s, admin)
	user := roleUser(t, a.pg, "revuser", db.RoleOperator)
	toks := []string{tokenFor(t, a.s, user), tokenFor(t, a.s, user)}
	for _, tok := range toks {
		if got := protectedStatus(a.s, tok); got != 200 {
			t.Fatalf("session before: %d", got)
		}
	}
	mark := auditMark(t, a.pg)

	w := a.do("POST", fmt.Sprintf("/api/admin/users/%d/revoke-sessions", user.ID), adminTok, "")
	wantStatus(t, w, 200)
	if n := jsonBody[map[string]int](t, w)["revoked"]; n != 2 {
		t.Errorf("revoked = %d, want 2", n)
	}
	for _, tok := range toks {
		if got := protectedStatus(a.s, tok); got != 401 {
			t.Errorf("cached session after revocation: %d, want 401 at once", got)
		}
	}
	w = a.do("POST", fmt.Sprintf("/api/admin/users/%d/revoke-sessions", user.ID), adminTok, "")
	wantStatus(t, w, 200)
	if n := jsonBody[map[string]int](t, w)["revoked"]; n != 0 {
		t.Errorf("second revocation = %d, want 0", n)
	}

	wantStatus(t, a.do("POST", fmt.Sprintf("/api/admin/users/%d/revoke-sessions", admin.ID), adminTok, ""), 200)
	if got := protectedStatus(a.s, adminTok); got != 401 {
		t.Errorf("the caller's own session after revoking its own: %d, want 401", got)
	}
	wantStatus(t, a.do("POST", "/api/admin/users/999999999/revoke-sessions", a.admin, ""), 404)

	events := auditSince(t, a.pg, mark)
	var counts []float64
	for _, e := range events {
		if e.Event == "session.revoked" {
			if idOf(e.ActorUserID) != admin.ID {
				t.Errorf("session.revoked = %+v, want the admin as actor", e)
			}
			counts = append(counts, e.Detail["count"].(float64))
		}
	}
	if fmt.Sprint(counts) != "[2 0 1]" {
		t.Errorf("session.revoked counts = %v, want [2 0 1]", counts)
	}
}

// The audit endpoint pages newest first with next_before, filters by event,
// clamps the limit, and refuses a bad cursor.
func TestAdminAuditList(t *testing.T) {
	a := newAdminAPI(t)
	name := fmt.Sprintf("test.page.%d", time.Now().UnixNano()) // the table keeps every row, so each run has its own name
	for i := range 5 {
		if err := a.pg.AppendAudit(db.AuditEvent{Event: name, Outcome: db.AuditSuccess, Detail: map[string]any{"i": i}}); err != nil {
			t.Fatal(err)
		}
	}
	type page struct {
		Events     []db.AuditEvent `json:"events"`
		NextBefore *int64          `json:"next_before"`
	}
	get := func(query string) page {
		t.Helper()
		w := a.do("GET", "/api/admin/identity/audit?"+query, a.admin, "")
		wantStatus(t, w, 200)
		return jsonBody[page](t, w)
	}
	var ids []int64
	var next *int64
	query := "event=" + name + "&limit=2"
	for i := range 4 {
		p := get(query)
		for _, e := range p.Events {
			ids = append(ids, e.ID)
			if e.Event != name {
				t.Errorf("filtered page has %s", e.Event)
			}
		}
		next = p.NextBefore
		if next == nil {
			if i != 2 {
				t.Errorf("last page is number %d, want 3 (2 + 2 + 1 events)", i+1)
			}
			break
		}
		query = fmt.Sprintf("event=%s&limit=2&before=%d", name, *next)
	}
	if next != nil || len(ids) != 5 {
		t.Fatalf("paging gave %d ids (next %v), want 5 and a null cursor", len(ids), next)
	}
	for i := 1; i < len(ids); i++ {
		if ids[i] >= ids[i-1] {
			t.Fatalf("ids %v are not newest first", ids)
		}
	}
	// A page that happens to be exactly full and last has no cursor.
	if p := get("event=" + name + "&limit=5"); len(p.Events) != 5 || p.NextBefore != nil {
		t.Errorf("an exactly full last page = %d events, next %v; want 5 and null", len(p.Events), p.NextBefore)
	}
	if p := get("event=" + name + "&limit=4"); len(p.Events) != 4 || p.NextBefore == nil || *p.NextBefore != p.Events[3].ID {
		t.Errorf("a full page with one more after it = %d events, next %v", len(p.Events), p.NextBefore)
	}
	if p := get("limit=100000"); len(p.Events) > db.AuditListMax || len(p.Events) == 0 {
		t.Errorf("limit above the maximum gave %d events", len(p.Events))
	}
	if p := get("event=nonexistent.event"); len(p.Events) != 0 || p.NextBefore != nil {
		t.Errorf("unknown event = %+v", p)
	}
	raw := a.do("GET", "/api/admin/identity/audit?event="+name+"&limit=1", a.admin, "").Body.String()
	for _, k := range []string{`"events"`, `"next_before"`, `"actor_user_id"`, `"actor_username"`, `"subject_user_id"`, `"subject_username"`, `"client_ip"`, `"reason"`, `"detail"`, `"outcome"`, `"at"`} {
		if !strings.Contains(raw, k) {
			t.Errorf("audit response lacks %s: %s", k, raw)
		}
	}
	for _, q := range []string{"before=abc", "before=-1", "limit=abc", "limit=0", "limit=-3"} {
		wantStatus(t, a.do("GET", "/api/admin/identity/audit?"+q, a.admin, ""), 400)
	}
}

// Every route under /api/admin/ answers an operator, an approver and a user
// with no role 403, and a request without a session 401, whatever its method,
// before the handler runs.
func TestAdminRoutesRefuseNonAdmins(t *testing.T) {
	a := newAdminAPI(t)
	tokens := map[string]string{
		"operator":          tokenFor(t, a.s, roleUser(t, a.pg, "gateop", db.RoleOperator)),
		"approver":          tokenFor(t, a.s, roleUser(t, a.pg, "gateappr", db.RoleApprover)),
		"operator+approver": tokenFor(t, a.s, roleUser(t, a.pg, "gateboth", db.RoleOperator, db.RoleApprover)),
		"no role":           tokenFor(t, a.s, roleUser(t, a.pg, "gatenone")),
	}
	routes := 0
	for pattern, p := range a.s.apiRoutes().perms {
		method, path, _ := strings.Cut(pattern, " ")
		if !strings.HasPrefix(path, "/api/admin/") {
			continue
		}
		routes++
		if p != perm.Admin {
			t.Errorf("%s has permission %v, want admin", pattern, p)
		}
		path = strings.NewReplacer("{id}", "1", "{kind}", "x", "{key}", "x").Replace(path)
		body := ""
		if method != "GET" && method != "DELETE" {
			body = `{"disabled":true,"revision":1}`
		}
		for who, tok := range tokens {
			if w := a.do(method, path, tok, body); w.Code != 403 {
				t.Errorf("%s as %s = %d %s, want 403", pattern, who, w.Code, w.Body.String())
			}
		}
		if w := a.do(method, path, "", body); w.Code != 401 {
			t.Errorf("%s without a session = %d, want 401", pattern, w.Code)
		}
	}
	if routes < 4 {
		t.Errorf("only %d /api/admin/ routes found", routes)
	}
}

// An IPv6 client is its /64, and the throttled events of every key together
// stay under auditGlobalPerMinute, refilled evenly.
func TestAuditThrottleBoundsAFlood(t *testing.T) {
	for _, c := range []struct {
		a, b string
		same bool
	}{
		{"2001:db8:1:2::1", "2001:db8:1:2:ffff::9", true},
		{"2001:db8:1:2::1", "2001:db8:1:3::1", false},
		{"198.51.100.1", "198.51.100.2", false},
		{"::ffff:198.51.100.1", "198.51.100.1", false}, // left as typed
	} {
		if got := auditClientKey(c.a) == auditClientKey(c.b); got != c.same {
			t.Errorf("auditClientKey(%q) == auditClientKey(%q) is %v, want %v", c.a, c.b, got, c.same)
		}
	}
	if got := auditClientKey("not an address"); got != "not an address" {
		t.Errorf("auditClientKey of text = %q", got)
	}

	var th auditThrottle
	now := time.Now()
	allowed := func(n int, at time.Time) (got int) {
		for i := range n {
			if th.due(fmt.Sprintf("key-%d-%d", at.UnixNano(), i), at) {
				got++
			}
		}
		return got
	}
	if got := allowed(500, now); got != auditGlobalPerMinute {
		t.Errorf("%d events let through from 500 keys at once, want %d", got, auditGlobalPerMinute)
	}
	if got := allowed(500, now.Add(30*time.Second)); got != auditGlobalPerMinute/2 {
		t.Errorf("%d events after half a minute, want %d", got, auditGlobalPerMinute/2)
	}
	if got := allowed(10, now.Add(30*time.Second)); got != 0 {
		t.Errorf("%d events with the bucket empty, want 0", got)
	}
	// One key is still once a minute.
	var one auditThrottle
	if !one.due("k", now) || one.due("k", now.Add(time.Second)) || !one.due("k", now.Add(auditThrottleEvery)) {
		t.Error("a key is not limited to one event per minute")
	}
}

// Disabling the last enabled admin is 409 with a fixed body and an audit event
// with the reason last_admin, and leaves the user enabled. The caller of the
// API is an admin by its session, so the case needs a session whose role was
// withdrawn a moment ago (the roles are cached for sessionRecheck).
func TestAdminUserDisableLastAdmin(t *testing.T) {
	a := newAdminAPI(t)
	caller := roleUser(t, a.pg, "lastcaller", db.RoleAdmin)
	target := roleUser(t, a.pg, "lasttarget", db.RoleAdmin)
	tok := tokenFor(t, a.s, caller)
	wantStatus(t, a.do("GET", "/api/admin/users", tok, ""), 200) // fills the session cache

	rows, err := a.pg.Query(`SELECT id FROM users WHERE disabled_at IS NULL AND id NOT IN ($1, $2)
AND EXISTS (SELECT 1 FROM role_bindings b WHERE b.user_id=users.id AND b.role='admin' AND b.company_id IS NULL)`, caller.ID, target.ID)
	if err != nil {
		t.Fatal(err)
	}
	var others []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		others = append(others, id)
	}
	rows.Close()
	for _, id := range others {
		if _, err := a.pg.Exec(`UPDATE users SET disabled_at=now() WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, id := range others {
			_, _ = a.pg.Exec(`UPDATE users SET disabled_at=NULL WHERE id=$1`, id)
		}
	})
	if _, err := a.pg.Exec(`DELETE FROM role_bindings WHERE user_id=$1`, caller.ID); err != nil {
		t.Fatal(err)
	}
	mark := auditMark(t, a.pg)

	w := a.do("PATCH", fmt.Sprintf("/api/admin/users/%d", target.ID), tok, `{"disabled":true}`)
	wantStatus(t, w, 409)
	if body := jsonBody[map[string]string](t, w); body["error"] != errDisableLastAdmin || body["reason"] != "last_admin" {
		t.Errorf("body = %v, want the fixed message and reason last_admin", body)
	}
	wantAudit(t, auditSince(t, a.pg, mark), "user.disabled", "failure", "last_admin")
	if u, err := a.pg.GetUserByID(target.ID); err != nil || u == nil || u.DisabledAt != nil {
		t.Errorf("the last admin after the refusal = %+v, %v", u, err)
	}
}

// A callback with an unknown, expired or replayed state is counted by the login
// limiter before the state is looked at, but no attempt is behind it: its audit
// row goes through the shared throttle, so addresses from as many /64s as a
// client likes write no more than the global cap.
func TestOIDCCallbackUnknownStateAuditIsBounded(t *testing.T) {
	e := newSSOEnv(t, true)
	mark := auditMark(t, e.s.m.pg)
	for i := range 2 * auditGlobalPerMinute {
		w := e.do("GET", "/api/auth/oidc/callback?code=x&state=nope", "", fmt.Sprintf("[2001:db8:%x::1]", i+1), nil)
		wantSSOError(t, w, "state")
	}
	n := 0
	for _, ev := range auditSince(t, e.s.m.pg, mark) {
		if ev.Event == auditEventOIDCLogin && ev.Reason == "state" {
			n++
		}
	}
	if n == 0 || n > auditGlobalPerMinute {
		t.Errorf("%d unknown-state rows from %d addresses, want between 1 and %d", n, 2*auditGlobalPerMinute, auditGlobalPerMinute)
	}
}
