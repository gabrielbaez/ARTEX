package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
)

// gateCase is a user's roles and the status each kind of route answers them
// with (204 is the stub handler being reached). Admin does not imply approver,
// and a user with no role gets nothing but a perm.Session route.
type gateCase struct {
	name                                string
	roles                               []string
	session, authenticated, admin, appr int
}

var gateCases = []gateCase{
	{"no role", nil, 204, 403, 403, 403},
	{"operator", []string{db.RoleOperator}, 204, 204, 403, 403},
	{"approver", []string{db.RoleApprover}, 204, 204, 403, 204},
	{"admin", []string{db.RoleAdmin}, 204, 204, 204, 403},
	{"admin and approver", []string{db.RoleAdmin, db.RoleApprover}, 204, 204, 204, 204},
	{"every role", db.RoleOrder, 204, 204, 204, 204},
}

// want is the status for a route of permission p; a public route needs no session.
func (c gateCase) want(p perm.Perm) int {
	switch p {
	case perm.Session:
		return c.session
	case perm.Authenticated:
		return c.authenticated
	case perm.Admin:
		return c.admin
	case perm.Approver:
		return c.appr
	}
	return 204
}

const gateKey = "0123456789abcdef0123456789abcdef"

// gateRoutes is one stub route of each permission, served by the production
// chain (handlerFor).
func gateRoutes(s *Server) http.Handler {
	mux := newAPIMux()
	stub := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }
	for _, p := range []perm.Perm{perm.Public, perm.Session, perm.Authenticated, perm.Admin, perm.Approver} {
		s.handle(mux, "GET /api/gate/"+p.String(), p, stub)
	}
	return s.handlerFor(mux)
}

func statusOf(h http.Handler, method, path, token string) (int, string) {
	r := httptest.NewRequest(method, path, nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

// gateStatuses asks every stub route as token, in the order of Session,
// Authenticated, Admin, Approver.
func gateStatuses(h http.Handler, token string) [4]int {
	var out [4]int
	for i, p := range []perm.Perm{perm.Session, perm.Authenticated, perm.Admin, perm.Approver} {
		out[i], _ = statusOf(h, "GET", "/api/gate/"+p.String(), token)
	}
	return out
}

func wantStatuses(c gateCase) [4]int { return [4]int{c.session, c.authenticated, c.admin, c.appr} }

// Every permission answers each role set as the table says, for a session
// token and for a token from before session rows, which gets its roles the same
// way. No token is 401 everywhere but on a public route; a refusal is 403 with
// a fixed body that names no role.
func TestRoleGateByPermission(t *testing.T) {
	for _, c := range gateCases {
		for _, legacy := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s legacy=%v", c.name, legacy), func(t *testing.T) {
				store := newMemSessions()
				store.setRoles(c.roles...)
				s := &Server{jwtKey: []byte(gateKey), sessions: store}
				h := gateRoutes(s)
				var tok string
				var err error
				if legacy {
					tok, err = signJWT(s.jwtKey)
				} else {
					tok, err = s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0, store.user, jwtTTL, 0)
				}
				if err != nil {
					t.Fatal(err)
				}
				if got, want := gateStatuses(h, tok), wantStatuses(c); got != want {
					t.Errorf("statuses (session, authenticated, admin, approver) = %v, want %v", got, want)
				}
				for _, p := range []perm.Perm{perm.Authenticated, perm.Admin, perm.Approver} {
					code, body := statusOf(h, "GET", "/api/gate/"+p.String(), tok)
					if code != 403 {
						continue
					}
					var e struct {
						Error string `json:"error"`
					}
					if json.Unmarshal([]byte(body), &e) != nil || e.Error != "Forbidden" || strings.Contains(strings.ToLower(body), "role") ||
						strings.Contains(body, db.RoleAdmin) || strings.Contains(body, db.RoleApprover) || strings.Contains(body, db.RoleOperator) {
						t.Errorf("403 body for %v = %s, want the fixed Forbidden", p, body)
					}
				}
				for _, p := range []perm.Perm{perm.Session, perm.Authenticated, perm.Admin, perm.Approver} {
					if code, _ := statusOf(h, "GET", "/api/gate/"+p.String(), ""); code != 401 {
						t.Errorf("%v without a token: status %d, want 401", p, code)
					}
				}
				if code, _ := statusOf(h, "GET", "/api/gate/public", ""); code != 204 {
					t.Errorf("public without a token: status %d, want 204", code)
				}
			})
		}
	}
}

// This proves one thing: requirePerm holds every pattern of the real table to
// the permission it is registered with, for each role set (stub handlers stand
// in for the real ones). It cannot tell whether a route is registered with the
// right permission: that is what the hand-kept lists in route_perms_test.go
// are for, so a downgrade fails there and shows up in review, and what the
// real-handler tests (TestLocalModeRolesOnRealRoutes, egress_roles_test.go)
// check on the paths that matter most.
func TestRoleGateChainHonoursRegisteredPerms(t *testing.T) {
	reg := (&Server{jwtKey: []byte(gateKey)}).apiRoutes()
	wildcard := regexp.MustCompile(`\{[^}]*\}`)
	for _, c := range gateCases {
		t.Run(c.name, func(t *testing.T) {
			store := newMemSessions()
			store.setRoles(c.roles...)
			s := &Server{jwtKey: []byte(gateKey), sessions: store}
			mux := newAPIMux()
			for pattern, p := range reg.perms {
				s.handle(mux, pattern, p, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
			}
			h := s.handlerFor(mux)
			tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0, store.user, jwtTTL, 0)
			if err != nil {
				t.Fatal(err)
			}
			checked := 0
			for pattern := range reg.perms {
				method, path, _ := strings.Cut(pattern, " ")
				path = wildcard.ReplaceAllString(path, "x")
				_, served := mux.Handler(httptest.NewRequest(method, path, nil))
				if served != pattern && reg.perms[served] != reg.perms[pattern] {
					continue // another route's pattern shadows this path with its own permission
				}
				checked++
				if code, _ := statusOf(h, method, path, tok); code != c.want(reg.perms[pattern]) {
					t.Errorf("%s (%v): status %d, want %d", pattern, reg.perms[pattern], code, c.want(reg.perms[pattern]))
				}
			}
			if checked < 250 {
				t.Errorf("only %d routes checked", checked)
			}
		})
	}
}

// A user with no role reaches who-am-I and sign-out on the real route table,
// and nothing else, change-password included; /me says the user holds no role.
func TestRoleGateNoRoleUserOnRealRoutes(t *testing.T) {
	store := newMemSessions()
	store.setRoles()
	s := &Server{jwtKey: []byte(gateKey), sessions: store, m: &Manager{}, loginLimit: newLoginLimiter(time.Now)}
	h := s.handlerFor(s.apiRoutes())
	tok := tokenFor(t, s, store.user)
	code, body := statusOf(h, "GET", "/api/auth/me", tok)
	var me struct {
		Username string `json:"username"`
		Roles    []any  `json:"roles"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &me) != nil || me.Username != artexUsername || me.Roles == nil || len(me.Roles) != 0 {
		t.Errorf("GET /api/auth/me = %d %s, want 200 with the user and an empty role list", code, body)
	}
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/tasks"}, {"POST", "/api/tasks"}, {"GET", "/api/stats"}, {"POST", "/api/auth/change-password"},
		{"GET", "/api/settings"}, {"POST", "/api/intercept/pending/1/decide"}, {"GET", "/api/intercept/pending"},
	} {
		if code, _ := statusOf(h, c.method, c.path, tok); code != 403 {
			t.Errorf("%s %s without any role: status %d, want 403", c.method, c.path, code)
		}
	}
	if code, _ := statusOf(h, "POST", "/api/auth/logout", tok); code != 204 {
		t.Errorf("POST /api/auth/logout without any role: status %d, want 204", code)
	}
	if code, _ := statusOf(h, "GET", "/api/auth/me", tok); code != 401 {
		t.Errorf("GET /api/auth/me after logout: status %d, want 401", code)
	}
}

// Roles come with the session check and live in the cache entry: a burst of
// requests reads the store once, for a session row and for the legacy token.
func TestRoleGateReadsRolesWithTheSessionCheck(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte(gateKey), sessions: store}
	h := gateRoutes(s)
	tok := tokenFor(t, s, store.user)
	legacy, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		for _, token := range []string{tok, legacy} {
			if got := gateStatuses(h, token); got != [4]int{204, 204, 204, 204} {
				t.Fatalf("statuses = %v, want all 204", got)
			}
		}
	}
	if gets, _ := store.counts(); gets != 1 {
		t.Errorf("session row reads = %d for 160 requests, want 1", gets)
	}
	if store.roleReads != 1 {
		t.Errorf("legacy role reads = %d for 80 requests, want 1", store.roleReads)
	}
}

// A role change reaches an open session when its cache entry is read again
// (within sessionRecheck), or at once when the process drops the user's entries
// (revokedUser, as a sign-in that changes the roles does).
func TestRoleChangeReachesOpenSession(t *testing.T) {
	store := newMemSessions()
	store.setRoles(db.RoleAdmin, db.RoleApprover)
	s := &Server{jwtKey: []byte(gateKey), sessions: store}
	h := gateRoutes(s)
	tok := tokenFor(t, s, store.user)
	legacy, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{tok, legacy} {
		if got := gateStatuses(h, token); got != [4]int{204, 204, 204, 204} {
			t.Fatalf("before: statuses = %v, want all 204", got)
		}
	}

	store.setRoles(db.RoleOperator)
	expireCacheEntries(s) // as if sessionRecheck had passed
	for _, token := range []string{tok, legacy} {
		if got := gateStatuses(h, token); got != [4]int{204, 204, 403, 403} {
			t.Errorf("operator only: statuses = %v, want 204 204 403 403", got)
		}
	}
	store.setRoles(db.RoleAdmin)
	expireCacheEntries(s)
	for _, token := range []string{tok, legacy} {
		if got := gateStatuses(h, token); got != [4]int{204, 204, 204, 403} {
			t.Errorf("regained admin: statuses = %v, want 204 204 204 403", got)
		}
	}

	store.setRoles()
	s.sessCache.revokedUser(store.user.ID) // no wait for the recheck
	for _, token := range []string{tok, legacy} {
		if got := gateStatuses(h, token); got != [4]int{204, 403, 403, 403} {
			t.Errorf("roles dropped: statuses = %v, want 204 403 403 403", got)
		}
	}
}

// gateUser provisions a user with the given roles at a provider, as a sign-in
// does, and returns it with a session token. The users of a test are removed
// with it.
func gateUser(t *testing.T, s *Server, subject string, roles ...string) (*db.User, string) {
	t.Helper()
	issuer := fmt.Sprintf("https://gate-%d.test", time.Now().UnixNano())
	u, err := s.m.pg.ProvisionOIDCUser(issuer, subject, db.OIDCClaims{PreferredUsername: subject}, roles)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM users WHERE id=$1`, u.ID) })
	return u, tokenFor(t, s, u)
}

// replaceRoles rewrites the provider roles of the user in the database, as a
// later sign-in does, without telling this process.
func replaceRoles(t *testing.T, s *Server, id int64, roles ...string) {
	t.Helper()
	tx, err := s.m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.ReplaceOIDCRoles(tx, id, roles); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// With PostgreSQL: a binding change written by ReplaceOIDCRoles takes effect on
// the open session once its cache entry is read again, and a user left with no
// role keeps only the session routes.
func TestRoleChangeInDatabaseReachesOpenSession(t *testing.T) {
	s, _ := sessionTestServer(t)
	h := gateRoutes(s)
	u, tok := gateUser(t, s, "gate-erin", db.RoleAdmin, db.RoleApprover)
	if got := gateStatuses(h, tok); got != [4]int{204, 204, 204, 204} {
		t.Fatalf("admin and approver: statuses = %v, want all 204", got)
	}
	replaceRoles(t, s, u.ID, db.RoleApprover)
	expireCacheEntries(s)
	if got := gateStatuses(h, tok); got != [4]int{204, 204, 403, 204} {
		t.Errorf("admin removed: statuses = %v, want 204 204 403 204", got)
	}
	replaceRoles(t, s, u.ID)
	expireCacheEntries(s)
	if got := gateStatuses(h, tok); got != [4]int{204, 403, 403, 403} {
		t.Errorf("every role removed: statuses = %v, want 204 403 403 403", got)
	}
}

// With a provider active: a second sign-in that takes the admin group away cuts
// the admin routes of the session the user already holds at once, not after
// sessionRecheck, and leaves the operator ones.
func TestSignInThatDropsAdminCutsOpenSession(t *testing.T) {
	e := newSSOEnv(t, true)
	admin := e.token(ssoClaims("sub-demote", "artex-admins", "artex-ops"))
	post := func(path, token string) int {
		r := requestWithToken("POST", path, token)
		r.RemoteAddr = "203.0.113.9:4000"
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, r)
		return w.Code
	}
	if got := post("/api/gc", admin); got != 200 {
		t.Fatalf("POST /api/gc as admin: status %d, want 200", got)
	}
	if got := e.get("/api/tasks", admin).Code; got != 200 {
		t.Fatalf("GET /api/tasks as admin: status %d, want 200", got)
	}
	e.token(ssoClaims("sub-demote", "artex-ops"))
	if got := post("/api/gc", admin); got != 403 {
		t.Errorf("POST /api/gc after the admin group went: status %d, want 403", got)
	}
	if got := e.get("/api/tasks", admin).Code; got != 200 {
		t.Errorf("GET /api/tasks after the admin group went: status %d, want 200", got)
	}
}

// Local mode keeps working: the ARTEX account, by password session and by a
// token from before session rows, still reaches a settings write, an intercept
// decision, a scope approval and task creation on the real route table, while
// an operator who holds neither admin nor approver is refused the first three
// and not the last. The requests are rejected by their handlers (bad id, bad
// body, no such task), never by the gate.
func TestLocalModeRolesOnRealRoutes(t *testing.T) {
	s, login := sessionTestServer(t)
	h := s.Handler()
	legacy, err := signJWTVersion(s.jwtKey, s.pwdVersion.Load())
	if err != nil {
		t.Fatal(err)
	}
	_, operator := gateUser(t, s, "gate-opal", db.RoleOperator)
	password := login()
	do := func(method, path, body, token string) int {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.RemoteAddr = "203.0.113.11:4000"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for _, c := range []struct {
		name, method, path, body string
		operatorStatus           int
	}{
		{"settings write", "PUT", "/api/settings", `{`, 403},
		{"intercept decision", "POST", "/api/intercept/pending/0/decide", `{`, 403},
		{"scope approval", "POST", "/api/tasks/999999999/scope", `{`, 403},
		{"task creation", "POST", "/api/tasks", `{`, 400},
		{"task list", "GET", "/api/tasks", ``, 200},
	} {
		for who, tok := range map[string]string{"password session": password, "legacy token": legacy} {
			if got := do(c.method, c.path, c.body, tok); got == 401 || got == 403 {
				t.Errorf("%s as ARTEX (%s): status %d, want it to reach the handler", c.name, who, got)
			}
		}
		if got := do(c.method, c.path, c.body, operator); got != c.operatorStatus {
			t.Errorf("%s as an operator: status %d, want %d", c.name, got, c.operatorStatus)
		}
	}
}

// The log stream is an admin route and checks the role at every line: an admin
// who is left with the operator role stops receiving, and an operator who
// reaches the handler is refused.
func TestLogStreamNeedsAdminThroughout(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte(gateKey), sessions: store}
	tok := tokenFor(t, s, store.user)

	store.setRoles(db.RoleOperator)
	expireCacheEntries(s)
	w := httptest.NewRecorder()
	s.streamLogs(w, requestWithToken("GET", "/api/logs/stream", tok))
	if w.Code != 401 {
		t.Errorf("stream as an operator: status %d, want a refusal", w.Code)
	}

	store.setRoles(db.RoleAdmin)
	expireCacheEntries(s)
	ready := make(chan struct{})
	var once sync.Once
	fw := &flushNotify{ResponseWriter: httptest.NewRecorder(), notify: func() { once.Do(func() { close(ready) }) }}
	done := make(chan struct{})
	go func() {
		s.streamLogs(fw, requestWithToken("GET", "/api/logs/stream", tok))
		close(done)
	}()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("log stream did not start")
	}
	store.setRoles(db.RoleOperator)
	expireCacheEntries(s)
	_, _ = logSink.Write([]byte("[test] a line after the demotion\n"))
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("log stream stayed open after the admin role went")
	}
}

// The routes that grant egress are refused to an operator by the real handler
// chain, and nothing is written: retarget would otherwise save an
// operator-approved scope row for the new host (the grant POST /tasks/{id}/scope
// makes), and deleting a company drops its scope and assets. An approver gets
// through to the handlers. A task's own credentials stay open to an operator.
func TestEgressGrantsNeedApprover(t *testing.T) {
	s, _ := sessionTestServer(t)
	h := s.Handler()
	_, operator := gateUser(t, s, "egress-operator", db.RoleOperator)
	_, approver := gateUser(t, s, "egress-approver", db.RoleApprover)
	task, err := s.m.CreateTaskWithOptions("egress", "Capture flags on https://old-9a1c.ctf.local/", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	tid := mustTaskID(t, task.ID)
	cs := s.m.pg.Companies()
	cid, _, _, _, _, err := cs.CreateCompanyWithScope("egress-co", "", nil, "test", false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.DeleteCompany(cid) })

	do := func(method, path, body, token string) int {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.RemoteAddr = "203.0.113.12:4000"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	scoped := func() bool {
		rows, err := s.m.Assets().ListTaskScope(tid)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if r.Domain == "new-5e7d.ctf.local" {
				return true
			}
		}
		return false
	}
	companyKept := func() bool {
		c, err := cs.GetCompany(cid)
		return err == nil && c != nil
	}
	retarget := "/api/tasks/" + task.ID + "/retarget"
	body := `{"old_host":"old-9a1c.ctf.local","new_base_url":"https://new-5e7d.ctf.local"}`
	company := fmt.Sprintf("/api/companies/%d", cid)

	if got := do("POST", retarget, body, operator); got != 403 {
		t.Errorf("retarget as an operator: status %d, want 403", got)
	}
	if scoped() {
		t.Error("retarget as an operator saved an operator-approved scope row")
	}
	if got := do("DELETE", company, "", operator); got != 403 {
		t.Errorf("delete company as an operator: status %d, want 403", got)
	}
	if !companyKept() {
		t.Error("delete company as an operator deleted the company")
	}
	creds := "/api/tasks/" + task.ID + "/credentials"
	if got := do("POST", creds, `{"domain":"old-9a1c.ctf.local","username":"tester","password":"pw"}`, operator); got != 200 && got != 201 {
		t.Errorf("add task credential as an operator: status %d, want it allowed", got)
	}

	if got := do("POST", retarget, body, approver); got == 401 || got == 403 {
		t.Errorf("retarget as an approver: status %d, want it to reach the handler", got)
	}
	if !scoped() {
		t.Error("retarget as an approver saved no scope row")
	}
	if got := do("DELETE", company, "", approver); got != 200 {
		t.Errorf("delete company as an approver: status %d, want 200", got)
	}
}
