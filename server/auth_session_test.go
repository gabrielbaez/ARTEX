package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
)

// signJWT and signJWTVersion issue a legacy token: no jti, as releases before
// session rows did, issued a minute before this process started. Test-only,
// so the server itself cannot issue one.
func signJWT(key []byte) (string, error) {
	return signJWTVersion(key, 0)
}

func signJWTVersion(key []byte, version int64) (string, error) {
	iat := legacyIssuedBefore.Add(-time.Minute)
	return signLegacyJWT(key, version, jwt.NewNumericDate(iat), jwt.NewNumericDate(iat.Add(jwtTTL)))
}

func signLegacyJWT(key []byte, version int64, iat, exp *jwt.NumericDate) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{
		Pwd: version,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    jwtIssuer,
			Audience:  jwt.ClaimStrings{jwtAudience},
			Subject:   artexUsername,
			ExpiresAt: exp,
			IssuedAt:  iat,
		},
	}).SignedString(key)
}

// memSessions is an in-memory sessionStore with one user (ARTEX, id 1, unless
// a test changes it) who holds every role, as in local mode; a test sets roles
// to change that. err, when set, fails every call. onGet, when set, runs
// inside GetSession after the row is read; onUser likewise in
// GetUserByUsername.
type memSessions struct {
	mu         sync.Mutex
	user       *db.User
	roles      []string
	rows       map[string]*db.UserSession
	gets       int
	touches    int
	lastLogins int
	roleReads  int
	err        error
	onGet      func(id string)
	onUser     func()
}

// testHash returns a bcrypt hash of pw at the lowest cost.
func testHash(t *testing.T, pw string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}

func newMemSessions() *memSessions {
	return &memSessions{rows: map[string]*db.UserSession{},
		user:  &db.User{ID: 1, Username: artexUsername, DisplayName: artexUsername},
		roles: slices.Clone(db.RoleOrder)}
}

// setRoles changes the roles the store reports from now on, as a binding
// change in the database would.
func (m *memSessions) setRoles(roles ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.roles = roles
}

// GlobalRoles is the legacy-token path's role read; roleReads counts it.
func (m *memSessions) GlobalRoles(int64) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.roleReads++
	return slices.Clone(m.roles), m.err
}

func (m *memSessions) GetUserByUsername(name string) (*db.User, error) {
	m.mu.Lock()
	var u *db.User
	if m.err == nil && strings.EqualFold(strings.TrimSpace(name), m.user.Username) {
		c := *m.user
		u = &c
	}
	err, onUser := m.err, m.onUser
	m.mu.Unlock()
	if onUser != nil {
		onUser()
	}
	return u, err
}

func (m *memSessions) TouchLastLogin(int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastLogins++
	return m.err
}

func (m *memSessions) GetUserByID(id int64) (*db.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil || id != m.user.ID {
		return nil, m.err
	}
	c := *m.user
	return &c, nil
}

func (m *memSessions) CreateSession(id string, userID int64, exp time.Time, ua, ip string) (*db.UserSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	if m.user.DisabledAt != nil {
		return nil, db.ErrUserDisabled
	}
	s := &db.UserSession{ID: id, UserID: userID, ExpiresAt: exp, UserAgent: ua, ClientIP: ip,
		Username: m.user.Username, DisplayName: m.user.DisplayName}
	m.rows[id] = s
	return s, nil
}

func (m *memSessions) GetSession(id string) (*db.UserSession, error) {
	m.mu.Lock()
	m.gets++
	if m.err != nil {
		m.mu.Unlock()
		return nil, m.err
	}
	var row *db.UserSession
	if s, ok := m.rows[id]; ok {
		c := *s
		c.UserDisabled = m.user.DisabledAt != nil
		c.Roles = slices.Clone(m.roles)
		row = &c
	}
	onGet := m.onGet
	m.mu.Unlock()
	if onGet != nil {
		onGet(id)
	}
	return row, nil
}

func (m *memSessions) counts() (gets, touches int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.gets, m.touches
}

func (m *memSessions) TouchSession(id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.touches++
	s, ok := m.rows[id]
	return ok && s.Active(time.Now()), m.err
}

func (m *memSessions) RevokeSession(id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.rows[id]; ok && s.RevokedAt == nil {
		now := time.Now()
		s.RevokedAt = &now
		return true, m.err
	}
	return false, m.err
}

func (m *memSessions) DeleteExpiredSessions() (int64, error) { return 0, m.err }

// setARTEXPassword stores hash (none when empty) as the password of the ARTEX
// user, which every test database shares, and returns a function that puts the
// previous one back. Defer it before the manager is closed.
func setARTEXPassword(t *testing.T, pg *db.DB, hash string) (restore func()) {
	t.Helper()
	var prev string
	if err := pg.QueryRow(`SELECT COALESCE(password_hash, '') FROM users WHERE lower(username)='artex'`).Scan(&prev); err != nil {
		t.Fatal(err)
	}
	set := func(h string) {
		if _, err := pg.Exec(`UPDATE users SET password_hash=NULLIF($1, '') WHERE lower(username)='artex'`, h); err != nil {
			t.Error(err)
		}
	}
	set(hash)
	return func() { set(prev) }
}

// sessionTestServer returns a Server backed by PostgreSQL, with its own
// password keys and the password set, and a login function.
func sessionTestServer(t *testing.T) (*Server, func() string) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	t.Cleanup(setARTEXPassword(t, m.pg, ""))
	stamp := time.Now().UnixNano()
	s := &Server{
		m:              m,
		jwtKey:         []byte("0123456789abcdef0123456789abcdef"),
		loginLimit:     newLoginLimiter(time.Now),
		pwdLimit:       newLoginLimiter(time.Now),
		authHashKey:    fmt.Sprintf("test.password_hash.%d", stamp),
		authVersionKey: fmt.Sprintf("test.password_version.%d", stamp),
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1 OR key=$2`, s.authHashKey, s.authVersionKey)
	})
	s.setupToken = "setup-ok"
	w := httptest.NewRecorder()
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", strings.NewReader(`{"password":"correct-horse-1","setup_token":"setup-ok"}`)))
	if w.Code != 200 {
		t.Fatalf("init status=%d body=%s", w.Code, w.Body.String())
	}
	login := func() string {
		t.Helper()
		r := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"correct-horse-1"}`))
		r.Header.Set("User-Agent", "session-test")
		r.RemoteAddr = "192.0.2.7:1234"
		w := httptest.NewRecorder()
		s.authLogin(w, r)
		if w.Code != 200 {
			t.Fatalf("login status=%d body=%s", w.Code, w.Body.String())
		}
		var out struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Token == "" {
			t.Fatalf("login token: %v body=%s", err, w.Body.String())
		}
		return out.Token
	}
	return s, login
}

// protectedStatus runs a request with token through requireAuth.
func protectedStatus(s *Server, token string) int {
	w := httptest.NewRecorder()
	s.requireAuth(nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
	})).ServeHTTP(w, requestWithToken("GET", "/api/tasks", token))
	return w.Code
}

func logoutStatus(s *Server, token string) int {
	w := httptest.NewRecorder()
	s.authLogout(w, requestWithToken("POST", "/api/auth/logout", token))
	return w.Code
}

func tokenJTI(t *testing.T, s *Server, token string) string {
	t.Helper()
	claims, ok := parseSessionJWT(token, s.jwtKey)
	if !ok || claims.ID == "" {
		t.Fatalf("token has no jti (ok=%v)", ok)
	}
	return claims.ID
}

func TestLoginCreatesSessionRow(t *testing.T) {
	s, login := sessionTestServer(t)
	tok := login()
	jti := tokenJTI(t, s, tok)
	claims, _ := parseSessionJWT(tok, s.jwtKey)
	row, err := s.m.pg.GetSession(jti)
	if err != nil || row == nil {
		t.Fatalf("session row: %v, %v", row, err)
	}
	if !row.ExpiresAt.Equal(claims.ExpiresAt.Time) || row.UserAgent != "session-test" || row.ClientIP != "192.0.2.7" {
		t.Errorf("row = %+v, want expiry %v, the user agent and the client IP", row, claims.ExpiresAt.Time)
	}
	if u, _ := s.m.pg.GetUserByUsername(artexUsername); u == nil || row.UserID != u.ID {
		t.Errorf("row user = %d, want the ARTEX user", row.UserID)
	}
	u, _ := s.m.pg.GetUserByUsername(artexUsername)
	if claims.Subject != strconv.FormatInt(u.ID, 10) {
		t.Errorf("sub = %q, want the user id %d", claims.Subject, u.ID)
	}
	if p, err := s.checkSession(tok); err != nil || p == nil || p.UserID != u.ID || p.Username != artexUsername || p.SessionID != jti {
		t.Errorf("principal = %+v, %v; want ARTEX with the session id", p, err)
	}
	if got := protectedStatus(s, tok); got != 200 {
		t.Fatalf("fresh session: status %d", got)
	}
}

func TestRevokedOrExpiredSessionIsRejected(t *testing.T) {
	s, login := sessionTestServer(t)

	revoked := login()
	if _, err := s.m.pg.RevokeSession(tokenJTI(t, s, revoked)); err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, revoked); got != 401 {
		t.Errorf("revoked session: status %d, want 401", got)
	}

	// The JWT is still valid for days; the row's expiry decides.
	expired := login()
	if _, err := s.m.pg.Exec(`UPDATE user_sessions SET expires_at=now() - interval '1 minute' WHERE id=$1`, tokenJTI(t, s, expired)); err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, expired); got != 401 {
		t.Errorf("expired session row: status %d, want 401", got)
	}

	// A well-signed token whose jti has no row.
	exp := time.Now().Add(time.Hour)
	forged, err := signSessionJWT(s.jwtKey, s.pwdVersion.Load(), 1, "no-such-session", exp, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, forged); got != 401 {
		t.Errorf("unknown session: status %d, want 401", got)
	}
}

func TestLogoutRevokesSession(t *testing.T) {
	s, login := sessionTestServer(t)
	tok := login()
	other := login()
	if got := logoutStatus(s, tok); got != 204 {
		t.Fatalf("logout: status %d, want 204", got)
	}
	if row, _ := s.m.pg.GetSession(tokenJTI(t, s, tok)); row == nil || row.RevokedAt == nil {
		t.Fatalf("row after logout = %+v, want revoked", row)
	}
	if got := protectedStatus(s, tok); got != 401 {
		t.Errorf("after logout: status %d, want 401", got)
	}
	if got := logoutStatus(s, tok); got != 401 {
		t.Errorf("second logout: status %d, want 401", got)
	}
	if got := protectedStatus(s, other); got != 200 {
		t.Errorf("another session after logout: status %d, want 200", got)
	}
}

func TestLogoutRejectsInvalidToken(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	other, err := signJWT([]byte("another-key-another-key-another-k"))
	if err != nil {
		t.Fatal(err)
	}
	for name, tok := range map[string]string{"none": "", "garbage": "not-a-jwt", "foreign key": other} {
		if got := logoutStatus(s, tok); got != 401 {
			t.Errorf("%s: status %d, want 401", name, got)
		}
	}
}

// A token issued before session rows has no jti: it keeps working, and
// logout answers 204 with nothing to revoke.
func TestLegacyTokenStillAccepted(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	legacy, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, legacy); got != 200 {
		t.Errorf("legacy token: status %d, want 200", got)
	}
	if got := logoutStatus(s, legacy); got != 204 {
		t.Errorf("legacy logout: status %d, want 204", got)
	}
	if got := protectedStatus(s, legacy); got != 200 {
		t.Errorf("legacy token after logout: status %d, want 200", got)
	}
}

func TestPasswordChangeRevokesSessions(t *testing.T) {
	s, login := sessionTestServer(t)
	tok := login()
	other := login()
	r := httptest.NewRequest("POST", "/api/auth/change-password", strings.NewReader(`{"old_password":"correct-horse-1","new_password":"correct-horse-2"}`))
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	s.authChangePassword(w, r)
	if w.Code != 200 {
		t.Fatalf("change status=%d body=%s", w.Code, w.Body.String())
	}
	for _, x := range []string{tok, other} {
		if row, _ := s.m.pg.GetSession(tokenJTI(t, s, x)); row == nil || row.RevokedAt == nil {
			t.Errorf("row after password change = %+v, want revoked", row)
		}
		if got := protectedStatus(s, x); got != 401 {
			t.Errorf("after password change: status %d, want 401", got)
		}
	}
}

// A password change applied between a login's hash read and its token does
// not give that login a token valid after the change: the version is read
// before the hash.
func TestLoginRacingPasswordChangeGetsOldVersion(t *testing.T) {
	store := newMemSessions()
	store.user.PasswordHash = testHash(t, "correct-horse-1")
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), loginLimit: newLoginLimiter(time.Now), sessions: store}
	s.applyPasswordVersion(1)
	// The change commits and is applied right after the hash is read.
	store.onUser = func() {
		s.applyPasswordVersion(2)
		s.sessCache.revokedAll()
	}
	w := httptest.NewRecorder()
	s.authLogin(w, httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"correct-horse-1"}`)))
	if w.Code != 200 {
		t.Fatalf("login status=%d body=%s", w.Code, w.Body.String())
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Token == "" {
		t.Fatalf("login token: %v body=%s", err, w.Body.String())
	}
	if s.sessionOK(out.Token) {
		t.Fatal("a login that matched the old password got a token valid after the change")
	}
}

// A failed session lookup never accepts the token: requireAuth answers 503
// and sessionOK is false.
func TestSessionStoreErrorFailsClosed(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0, store.user, jwtTTL, 0)
	if err != nil {
		t.Fatal(err)
	}
	store.err = errors.New("db down")
	if got := protectedStatus(s, tok); got != 503 {
		t.Errorf("store error: status %d, want 503", got)
	}
	if s.sessionOK(tok) {
		t.Error("sessionOK accepted a token while the store failed")
	}
	if got := logoutStatus(s, tok); got != 503 {
		t.Errorf("logout on store error: status %d, want 503", got)
	}
	if _, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0, store.user, jwtTTL, 0); err == nil {
		t.Error("a session was issued while the store failed")
	}
	// No store at all: a jti token is rejected.
	if (&Server{jwtKey: s.jwtKey}).sessionOK(tok) {
		t.Error("sessionOK accepted a jti token without a session store")
	}
}

// Session rows are read at most once per sessionRecheck and touched at most
// once per sessionTouchInterval, however many requests use the token.
func TestSessionReadsAndTouchesLimited(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0, store.user, jwtTTL, 0)
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if !s.sessionOK(tok) {
			t.Fatal("session rejected")
		}
	}
	if gets, touches := store.counts(); gets != 1 || touches != 1 {
		t.Errorf("gets=%d touches=%d after 5 checks, want 1 and 1", gets, touches)
	}

	var c sessionCache
	now := time.Now()
	if !c.touchDue("a", now) || c.touchDue("a", now.Add(30*time.Second)) || !c.touchDue("a", now.Add(sessionTouchInterval)) {
		t.Error("touch not limited to once per interval")
	}
	c.remember("b", c.generation(), now, now.Add(time.Hour), sessionUser{})
	if !isFresh(&c, "b", now.Add(sessionRecheck-time.Millisecond)) || isFresh(&c, "b", now.Add(sessionRecheck)) {
		t.Error("an active row is not trusted for exactly sessionRecheck")
	}
	c.remember("c", c.generation(), now, now.Add(time.Millisecond), sessionUser{})
	if isFresh(&c, "c", now.Add(time.Millisecond)) {
		t.Error("a row is trusted past its expiry")
	}
	for i := range sessionCacheMax + 10 {
		c.touchDue(fmt.Sprint("s", i), now)
	}
	if n := len(c.entries); n > sessionCacheMax {
		t.Errorf("cache holds %d entries, want at most %d", n, sessionCacheMax)
	}
}

// A revocation written by another process (rotate-secrets, reset-password.sh)
// is seen once sessionRecheck has passed.
func TestSessionRevokedElsewhereSeenAfterRecheck(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0, store.user, jwtTTL, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !s.sessionOK(tok) {
		t.Fatal("session rejected")
	}
	if _, err := store.RevokeSession(tokenJTI(t, s, tok)); err != nil {
		t.Fatal(err)
	}
	expireCacheEntries(s) // as if sessionRecheck had passed
	if s.sessionOK(tok) {
		t.Error("a session revoked by another process is still accepted after sessionRecheck")
	}
}

func isFresh(c *sessionCache, id string, now time.Time) bool {
	_, ok := c.fresh(id, now)
	return ok
}

// expireCacheEntries makes every cached session check stale, as if
// sessionRecheck had passed, without changing when the rows were touched.
func expireCacheEntries(s *Server) {
	s.sessCache.mu.Lock()
	defer s.sessCache.mu.Unlock()
	for id, e := range s.sessCache.entries {
		e.activeUntil = time.Now().Add(-time.Millisecond)
		s.sessCache.entries[id] = e
	}
}

// A check that read the row before a logout in this process does not put the
// session back into the cache (the generation guard in remember). The first
// check touches the row, so the second one has no touch due: without the
// guard nothing else would see the revocation.
func TestLogoutDuringCheckNotCached(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0, store.user, jwtTTL, 0)
	if err != nil {
		t.Fatal(err)
	}
	jti := tokenJTI(t, s, tok)
	if !s.sessionOK(tok) {
		t.Fatal("session rejected")
	}
	expireCacheEntries(s)
	var once sync.Once
	store.onGet = func(id string) {
		// The row was read active; a logout lands before the check finishes.
		once.Do(func() {
			if _, err := store.RevokeSession(id); err != nil {
				t.Error(err)
			}
			s.sessCache.revoked(id)
		})
	}
	s.sessionOK(tok) // may answer true: it read the row before the revocation
	store.onGet = nil
	if _, touches := store.counts(); touches != 1 {
		t.Fatalf("touches = %d, want 1: the second check must not touch", touches)
	}
	if isFresh(&s.sessCache, jti, time.Now()) {
		t.Fatal("a session revoked during the check was cached")
	}
	if s.sessionOK(tok) {
		t.Error("a session revoked during an earlier check is accepted")
	}
}

// A revocation written by another process between the row read and the
// touch rejects the check and is not cached: the touch finds the row revoked.
func TestSessionRevokedBeforeTouchRejected(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0, store.user, jwtTTL, 0)
	if err != nil {
		t.Fatal(err)
	}
	jti := tokenJTI(t, s, tok)
	store.onGet = func(id string) {
		// The row was read active; another process revokes it before the touch.
		if _, err := store.RevokeSession(id); err != nil {
			t.Error(err)
		}
	}
	if s.sessionOK(tok) {
		t.Error("a session revoked between the read and the touch is accepted")
	}
	store.onGet = nil
	if _, touches := store.counts(); touches != 1 {
		t.Fatalf("touches = %d, want 1", touches)
	}
	if isFresh(&s.sessCache, jti, time.Now()) {
		t.Error("a session revoked before the touch was cached")
	}
}

// When the cache is full it keeps the entries still in use (trusted or
// recently touched) and drops the stale ones.
func TestSessionCacheKeepsInUseEntries(t *testing.T) {
	var c sessionCache
	now := time.Now()
	stale := now.Add(-2 * sessionTouchInterval)
	for i := range sessionCacheMax - 10 {
		c.touchDue(fmt.Sprint("stale", i), stale)
	}
	for i := range 10 {
		id := fmt.Sprint("live", i)
		c.touchDue(id, now)
		c.remember(id, c.generation(), now, now.Add(time.Hour), sessionUser{})
	}
	c.touchDue("new", now) // the cache is full: this prunes it
	if n := len(c.entries); n != 11 {
		t.Errorf("cache holds %d entries after pruning, want the 10 in use and the new one", n)
	}
	for i := range 10 {
		if !isFresh(&c, fmt.Sprint("live", i), now) {
			t.Errorf("in-use entry live%d was dropped", i)
		}
	}
}

// sessionUserAgent cuts to userAgentMaxBytes on a character boundary and
// drops control, format and line/paragraph separator characters.
func TestSessionUserAgent(t *testing.T) {
	ua := func(v string) string {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("User-Agent", v)
		return sessionUserAgent(r)
	}
	long := strings.Repeat("a", userAgentMaxBytes-1) + "é" // é crosses the limit
	if got := ua(long); got != strings.Repeat("a", userAgentMaxBytes-1) {
		t.Errorf("cut: got %d bytes, want %d without a broken character", len(got), userAgentMaxBytes-1)
	}
	if got := ua("Mozilla\u202e/5.0\u2028x\u2029y\u200bz\x7f\tq"); got != "Mozilla/5.0xyzq" {
		t.Errorf("filtered = %q, want %q", got, "Mozilla/5.0xyzq")
	}
	if got := ua("Firefox/1.0 (Ünïcode)"); got != "Firefox/1.0 (Ünïcode)" {
		t.Errorf("plain text changed: %q", got)
	}
}

// Legacy tokens (no jti) are accepted only in the shape earlier releases
// issued: issued before this process started, with exp at most jwtTTL after
// iat.
func TestLegacyTokenShape(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	// Process start an hour ago, so a token can be issued after it and
	// still before now.
	prevStart := legacyIssuedBefore
	legacyIssuedBefore = time.Now().Add(-time.Hour)
	t.Cleanup(func() { legacyIssuedBefore = prevStart })
	before := legacyIssuedBefore.Add(-time.Minute)
	after := legacyIssuedBefore.Add(30 * time.Minute)
	cases := map[string]struct {
		iat, exp *jwt.NumericDate
		ok       bool
	}{
		"as issued":            {jwt.NewNumericDate(before), jwt.NewNumericDate(before.Add(jwtTTL)), true},
		"issued after start":   {jwt.NewNumericDate(after), jwt.NewNumericDate(after.Add(time.Hour)), false},
		"no iat":               {nil, jwt.NewNumericDate(time.Now().Add(time.Hour)), false},
		"no exp":               {jwt.NewNumericDate(before), nil, false},
		"lifetime over jwtTTL": {jwt.NewNumericDate(before), jwt.NewNumericDate(before.Add(jwtTTL + time.Hour)), false},
		"expired":              {jwt.NewNumericDate(before.Add(-jwtTTL)), jwt.NewNumericDate(before.Add(-time.Second)), false},
	}
	for name, c := range cases {
		tok, err := signLegacyJWT(s.jwtKey, 0, c.iat, c.exp)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.sessionOK(tok); got != c.ok {
			t.Errorf("%s: accepted=%v, want %v", name, got, c.ok)
		}
	}
	// A session token without exp is refused too.
	noExp, err := jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{RegisteredClaims: jwt.RegisteredClaims{
		Issuer: jwtIssuer, Audience: jwt.ClaimStrings{jwtAudience}, Subject: artexUsername, ID: "sid",
	}}).SignedString(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parseSessionJWT(noExp, s.jwtKey); ok {
		t.Error("a token without exp was parsed as valid")
	}
}

// The first-time setup answers with a session token backed by a row, and
// revokes sessions left from an earlier password.
func TestInitCreatesSessionAndRevokesOldOnes(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	t.Cleanup(setARTEXPassword(t, m.pg, ""))
	u, err := m.pg.GetUserByUsername(artexUsername)
	if err != nil || u == nil {
		t.Fatalf("ARTEX user: %v, %v", u, err)
	}
	old := fmt.Sprintf("old-session-%d", time.Now().UnixNano())
	if _, err := m.pg.CreateSession(old, u.ID, time.Now().Add(time.Hour), "", ""); err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UnixNano()
	s := &Server{
		m:              m,
		jwtKey:         []byte("0123456789abcdef0123456789abcdef"),
		authHashKey:    fmt.Sprintf("test.password_hash.%d", stamp),
		authVersionKey: fmt.Sprintf("test.password_version.%d", stamp),
		setupToken:     "setup-ok",
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1 OR key=$2`, s.authHashKey, s.authVersionKey)
	})
	w := httptest.NewRecorder()
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", strings.NewReader(`{"password":"correct-horse-1","setup_token":"setup-ok"}`)))
	if w.Code != 200 {
		t.Fatalf("init status=%d body=%s", w.Code, w.Body.String())
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if row, err := m.pg.GetSession(tokenJTI(t, s, out.Token)); err != nil || row == nil || !row.Active(time.Now()) {
		t.Errorf("init session row = %+v, %v; want an active row", row, err)
	}
	if got := protectedStatus(s, out.Token); got != 200 {
		t.Errorf("init token: status %d, want 200", got)
	}
	if row, _ := m.pg.GetSession(old); row == nil || row.RevokedAt == nil {
		t.Errorf("session from before init = %+v, want revoked", row)
	}
}

// change-password answers 503, not 401, when the session store fails: the
// console treats a 401 as a lost session.
func TestChangePasswordStoreErrorIs503(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store, pwdLimit: newLoginLimiter(time.Now)}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0, store.user, jwtTTL, 0)
	if err != nil {
		t.Fatal(err)
	}
	store.err = errors.New("db down")
	r := httptest.NewRequest("POST", "/api/auth/change-password", strings.NewReader(`{"old_password":"a","new_password":"b"}`))
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	s.m = &Manager{pg: &db.DB{}}
	s.authChangePassword(w, r)
	if w.Code != 503 {
		t.Errorf("status %d, want 503", w.Code)
	}
}

// An open log stream closes once its session is signed out.
func TestStreamLogsStopsAfterLogout(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0, store.user, jwtTTL, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor := logSink.recent(0, 1)
	ready := make(chan struct{})
	var once sync.Once
	w := &flushNotify{ResponseWriter: httptest.NewRecorder(), notify: func() {
		once.Do(func() { close(ready) })
	}}
	done := make(chan struct{})
	go func() {
		s.streamLogs(w, requestWithToken("GET", fmt.Sprintf("/api/logs/stream?since=%d", cursor), tok))
		close(done)
	}()
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("log stream did not start")
	}
	if got := logoutStatus(s, tok); got != 204 {
		t.Fatalf("logout: status %d, want 204", got)
	}
	logSink.add(LogLine{Text: "after logout"})
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("log stream stayed open after logout")
	}
}

// A disabled user's token is refused: at once, through the session cache,
// when the server disables the user (disableUser), and within sessionRecheck
// when the user was disabled by another process without revoking the
// sessions. Login then answers 403.
func TestDisabledUserSessionRejected(t *testing.T) {
	s, login := sessionTestServer(t)
	artex, err := s.m.pg.GetUserByUsername(artexUsername)
	if err != nil || artex == nil {
		t.Fatalf("ARTEX user: %v, %v", artex, err)
	}
	// ARTEX is the last break-glass user; a second one lets DisableUser run.
	spare, err := s.m.pg.CreateUser(db.NewUser{Username: fmt.Sprintf("spare-break-glass-%d", time.Now().UnixNano())})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`UPDATE users SET disabled_at=NULL WHERE id=$1`, artex.ID)
		_, _ = s.m.pg.Exec(`DELETE FROM users WHERE id=$1`, spare.ID)
	})
	if _, err := s.m.pg.Exec(`UPDATE users SET is_break_glass=TRUE WHERE id=$1`, spare.ID); err != nil {
		t.Fatal(err)
	}
	// ...and a global admin binding, so ARTEX is not the last enabled admin.
	if _, err := s.m.pg.Exec(`INSERT INTO role_bindings (user_id, role, source) VALUES ($1, 'admin', 'local')`, spare.ID); err != nil {
		t.Fatal(err)
	}

	tok := login()
	if got := protectedStatus(s, tok); got != 200 {
		t.Fatalf("before disable: status %d", got)
	}
	if got := protectedStatus(s, tok); got != 200 { // now the session is cached as active
		t.Fatalf("before disable, cached: status %d", got)
	}
	if ok, err := s.disableUser(artex.ID); !ok || err != nil {
		t.Fatalf("disableUser = %v, %v", ok, err)
	}
	if got := protectedStatus(s, tok); got != 401 {
		t.Errorf("after DisableUser: status %d, want 401", got)
	}

	// Disabled by another process, sessions not revoked: the row read joins
	// users, so the token fails once the cached check ages out.
	if _, err := s.m.pg.Exec(`UPDATE users SET disabled_at=NULL WHERE id=$1`, artex.ID); err != nil {
		t.Fatal(err)
	}
	tok2 := login()
	if got := protectedStatus(s, tok2); got != 200 {
		t.Fatalf("re-enabled: status %d", got)
	}
	if _, err := s.m.pg.Exec(`UPDATE users SET disabled_at=now() WHERE id=$1`, artex.ID); err != nil {
		t.Fatal(err)
	}
	expireCacheEntries(s)
	if got := protectedStatus(s, tok2); got != 401 {
		t.Errorf("disabled elsewhere, after sessionRecheck: status %d, want 401", got)
	}

	r := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"ARTEX","password":"correct-horse-1"}`))
	r.RemoteAddr = "192.0.2.8:1234"
	w := httptest.NewRecorder()
	s.authLogin(w, r)
	if w.Code != 403 {
		t.Errorf("login of a disabled user: status %d, want 403", w.Code)
	}
}

// Running the first-time setup again (the hash removed by hand) does not
// restart the password version: a token bound to the earlier password, such
// as a token from before session rows, which has no row to revoke, stays
// rejected.
func TestSetupAgainKeepsVersionIncreasing(t *testing.T) {
	s, _ := sessionTestServer(t)
	v1 := s.pwdVersion.Load()
	old, err := signJWTVersion(s.jwtKey, v1)
	if err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(s, old); got != 200 {
		t.Fatalf("legacy token before the reset: status %d", got)
	}
	setARTEXPassword(t, s.m.pg, "") // the hash removed by hand; the cleanup of sessionTestServer restores the original
	s.setupToken = "setup-ok"
	w := httptest.NewRecorder()
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", strings.NewReader(`{"password":"correct-horse-9","setup_token":"setup-ok"}`)))
	if w.Code != 200 {
		t.Fatalf("second init status=%d body=%s", w.Code, w.Body.String())
	}
	if v2 := s.pwdVersion.Load(); v2 <= v1 {
		t.Errorf("version after second setup = %d, want more than %d", v2, v1)
	}
	if got := protectedStatus(s, old); got != 401 {
		t.Errorf("legacy token after the second setup: status %d, want 401", got)
	}
}

// A failed password write answers a fixed message; the database error stays
// in the log.
func TestPasswordSaveErrorNotLeaked(t *testing.T) {
	s, login := sessionTestServer(t)
	tok := login()
	// The version counter can no longer be incremented.
	if _, err := s.m.pg.Exec(`UPDATE settings SET value='not-a-number' WHERE key=$1`, s.authVersionKey); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/api/auth/change-password", strings.NewReader(`{"old_password":"correct-horse-1","new_password":"correct-horse-2"}`))
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	s.authChangePassword(w, r)
	var out struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != 500 || out.Error != "Save failed" {
		t.Errorf("status=%d error=%q, want 500 and \"Save failed\"", w.Code, out.Error)
	}
}

// Handlers behind requireAuth get the principal of the validated session:
// approver records its username instead of checking the session a second
// time, whatever the user is called.
func TestRequireAuthPassesPrincipal(t *testing.T) {
	store := newMemSessions()
	store.user = &db.User{ID: 7, Username: "alice", DisplayName: "Alice A."}
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0, store.user, jwtTTL, 0)
	if err != nil {
		t.Fatal(err)
	}
	var who string
	var p *Principal
	h := s.requireAuth(nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ = principalFrom(r.Context())
		store.err = errors.New("db down") // a second check would fail now
		who = s.approver(r)
	}))
	h.ServeHTTP(httptest.NewRecorder(), requestWithToken("POST", "/api/tasks/1/x", tok))
	want := Principal{UserID: 7, Username: "alice", DisplayName: "Alice A.", SessionID: tokenJTI(t, s, tok), Roles: db.RoleOrder}
	if p == nil || !reflect.DeepEqual(*p, want) || who != "alice" {
		t.Errorf("principal=%+v approver=%q, want %+v and alice", p, who, want)
	}
}

// An open activity stream closes at its next event once its session is
// signed out.
func TestStreamActivityStopsAfterLogout(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("activity stream logout", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
		t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	store := newMemSessions()
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0, store.user, jwtTTL, 0)
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	var once sync.Once
	w := &flushNotify{ResponseWriter: httptest.NewRecorder(), notify: func() {
		once.Do(func() { close(ready) })
	}}
	done := make(chan struct{})
	go func() {
		s.streamActivity(w, requestWithToken("GET", "/api/activity/stream?task="+task.ID, tok))
		close(done)
	}()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("activity stream did not start")
	}
	if got := logoutStatus(s, tok); got != 204 {
		t.Fatalf("logout: status %d, want 204", got)
	}
	s.engine.Broadcaster().Publish(task.ID, db.Activity{ID: 1 << 40})
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("activity stream stayed open after logout")
	}
}

// postLogin runs a login request from its own address, so the per-IP limit of
// one attempt does not decide the answer of the next, and returns the reply
// and how long the handler took.
func postLogin(s *Server, n int, username, password string) (*httptest.ResponseRecorder, time.Duration) {
	body, _ := json.Marshal(map[string]string{"username": username, "password": password})
	r := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(string(body)))
	r.RemoteAddr = fmt.Sprintf("192.0.2.%d:4000", n)
	w := httptest.NewRecorder()
	start := time.Now()
	s.authLogin(w, r)
	return w, time.Since(start)
}

// Login reads the users table: a local user with a password signs in under
// any letter case of the name, gets a token that names them by id, and has
// last_login_at set. Another user's password opens nothing.
func TestLoginAgainstUsersTable(t *testing.T) {
	s, _ := sessionTestServer(t)
	name := fmt.Sprintf("Alice-%d", time.Now().UnixNano())
	alice, err := s.m.pg.CreateUser(db.NewUser{Username: name, DisplayName: "Alice A.", PasswordHash: testHash(t, "alice-password-1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM users WHERE id=$1`, alice.ID) })
	if alice.LastLoginAt != nil {
		t.Fatal("a new user has logged in")
	}

	w, _ := postLogin(s, 1, strings.ToUpper(name), "alice-password-1")
	if w.Code != 200 {
		t.Fatalf("login status=%d body=%s", w.Code, w.Body.String())
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Token == "" {
		t.Fatalf("login token: %v body=%s", err, w.Body.String())
	}
	if claims, _ := parseSessionJWT(out.Token, s.jwtKey); claims == nil || claims.Subject != strconv.FormatInt(alice.ID, 10) {
		t.Errorf("claims = %+v, want the subject %d", claims, alice.ID)
	}
	if row, _ := s.m.pg.GetSession(tokenJTI(t, s, out.Token)); row == nil || row.UserID != alice.ID {
		t.Errorf("session row = %+v, want alice's", row)
	}
	p, err := s.checkSession(out.Token)
	if err != nil || p == nil || p.UserID != alice.ID || p.Username != name || p.DisplayName != "Alice A." {
		t.Errorf("principal = %+v, %v; want alice (username as stored)", p, err)
	}
	if u, _ := s.m.pg.GetUserByID(alice.ID); u == nil || u.LastLoginAt == nil {
		t.Errorf("last_login_at after login = %+v, want it set", u)
	}

	for _, c := range []struct{ user, pw string }{{name, "correct-horse-1"}, {"ARTEX", "alice-password-1"}} {
		if w, _ := postLogin(s, 2, c.user, c.pw); w.Code != 401 {
			t.Errorf("login %s with the other user's password: status %d, want 401", c.user, w.Code)
		}
	}
}

// An unknown user, a user without a password (single sign-on only) and a
// wrong password get the very same reply, and the first two spend a bcrypt
// comparison against the fixed dummy hash, as the third does.
func TestLoginFailuresAreIndistinguishable(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	withPassword := newMemSessions()
	h, err := bcrypt.GenerateFromPassword([]byte("right-password-1"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	withPassword.user.PasswordHash = string(h)
	ssoOnly := newMemSessions()
	ssoOnly.user = &db.User{ID: 2, Username: "sso-user", Source: db.UserSourceOIDC}

	var wantCode, wantBody, wantType string
	var wrongTook time.Duration
	for i, c := range []struct {
		name  string
		store *memSessions
		user  string
		pw    string
	}{
		{"wrong password", withPassword, "ARTEX", "wrong-password-1"},
		{"unknown user", withPassword, "nobody", "right-password-1"},
		{"no password", ssoOnly, "sso-user", "anything-at-all"},
		{"NUL in the name", withPassword, "AR\x00TEX", "right-password-1"},
		{"empty name", withPassword, "", "right-password-1"},
	} {
		s := &Server{jwtKey: key, loginLimit: newLoginLimiter(time.Now), sessions: c.store}
		w, took := postLogin(s, i+1, c.user, c.pw)
		if i == 0 {
			wantCode, wantBody, wantType, wrongTook = fmt.Sprint(w.Code), w.Body.String(), w.Header().Get("Content-Type"), took
			if w.Code != 401 || wrongTook < 10*time.Millisecond {
				t.Fatalf("wrong password: status %d after %v, want 401 after a bcrypt comparison", w.Code, wrongTook)
			}
			continue
		}
		if fmt.Sprint(w.Code) != wantCode || w.Body.String() != wantBody || w.Header().Get("Content-Type") != wantType {
			t.Errorf("%s: %d %q (%s), want the reply of a wrong password: %s %q (%s)",
				c.name, w.Code, w.Body.String(), w.Header().Get("Content-Type"), wantCode, wantBody, wantType)
		}
		// Not compared with the wrong password's time: a floor that only a
		// real comparison reaches, since the stub store answers at once.
		if took < 10*time.Millisecond {
			t.Errorf("%s: answered in %v, without a bcrypt comparison", c.name, took)
		}
	}
	if store := withPassword; store.lastLogins != 0 || len(store.rows) != 0 {
		t.Error("a failed login recorded a login or a session")
	}
}

// A disabled user is denied: with the right password at login (403 and no
// session), with a wrong one as any other failure.
func TestDisabledUserLoginDenied(t *testing.T) {
	store := newMemSessions()
	store.user.PasswordHash = testHash(t, "right-password-1")
	now := time.Now()
	store.user.DisabledAt = &now
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), loginLimit: newLoginLimiter(time.Now), sessions: store}
	if w, _ := postLogin(s, 1, "ARTEX", "right-password-1"); w.Code != 403 {
		t.Errorf("disabled user, right password: status %d, want 403", w.Code)
	}
	unknown, _ := postLogin(s, 2, "nobody", "right-password-1")
	if w, _ := postLogin(s, 3, "ARTEX", "wrong-password-1"); w.Code != 401 || w.Body.String() != unknown.Body.String() {
		t.Errorf("disabled user, wrong password: %d %q, want the reply for an unknown user", w.Code, w.Body.String())
	}
	if len(store.rows) != 0 || store.lastLogins != 0 {
		t.Errorf("a disabled user got %d sessions and %d logins recorded", len(store.rows), store.lastLogins)
	}
	store.user.DisabledAt = nil
	if w, _ := postLogin(s, 4, "ARTEX", "right-password-1"); w.Code != 200 || store.lastLogins != 1 {
		t.Errorf("enabled again: status %d, last logins %d, want 200 and 1", w.Code, store.lastLogins)
	}
}

// A correct password that ends in 403 (disabled user) does not clear the
// caller's attempt count: knowing a disabled account's password must not buy
// an IP endless guesses against the others.
func TestDisabledLoginDoesNotResetLimiter(t *testing.T) {
	store := newMemSessions()
	store.user.PasswordHash = testHash(t, "right-password-1")
	now := time.Now()
	store.user.DisabledAt = &now
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), loginLimit: newLoginLimiter(time.Now), sessions: store}
	for i := 1; i <= loginMaxAttempts; i++ {
		user, pw, want := "nobody", "wrong-password-1", 401
		if i == loginMaxAttempts/2 { // one correct login of the disabled user in the middle
			user, pw, want = "ARTEX", "right-password-1", 403
		}
		if w, _ := postLogin(s, 1, user, pw); w.Code != want {
			t.Fatalf("attempt %d: status %d, want %d", i, w.Code, want)
		}
	}
	if w, _ := postLogin(s, 1, "nobody", "wrong-password-1"); w.Code != 429 {
		t.Errorf("attempt %d from the same IP: status %d, want 429", loginMaxAttempts+1, w.Code)
	}
}

// Disabling a user in this process ends their cached sessions at once, the
// others' not.
func TestSessionCacheRevokedUser(t *testing.T) {
	var c sessionCache
	now := time.Now()
	gen := c.generation()
	c.remember("a1", gen, now, now.Add(time.Hour), sessionUser{ID: 1})
	c.remember("a2", gen, now, now.Add(time.Hour), sessionUser{ID: 1})
	c.remember("b", gen, now, now.Add(time.Hour), sessionUser{ID: 2})
	c.revokedUser(1)
	if isFresh(&c, "a1", now) || isFresh(&c, "a2", now) || !isFresh(&c, "b", now) {
		t.Error("revokedUser did not stop trusting exactly the user's entries")
	}
	// A check that read the row before the revocation does not put it back.
	c.remember("a1", gen, now, now.Add(time.Hour), sessionUser{ID: 1})
	if isFresh(&c, "a1", now) {
		t.Error("an entry read before the revocation was remembered")
	}
}

// The token must name the user of its session row: a token signed for
// another user id, or one that still names the user by name, is refused even
// though the signature, the version and the row are fine.
func TestTokenMustNameTheSessionUser(t *testing.T) {
	store := newMemSessions()
	store.user = &db.User{ID: 7, Username: "alice"}
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	good, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0, store.user, jwtTTL, 0)
	if err != nil {
		t.Fatal(err)
	}
	jti := tokenJTI(t, s, good)
	exp := time.Now().Add(time.Hour)
	otherUser, err := signSessionJWT(s.jwtKey, 0, 8, jti, exp, 0)
	if err != nil {
		t.Fatal(err)
	}
	byName, err := jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{RegisteredClaims: jwt.RegisteredClaims{
		Issuer: jwtIssuer, Audience: jwt.ClaimStrings{jwtAudience}, Subject: "alice", ID: jti, ExpiresAt: jwt.NewNumericDate(exp),
	}}).SignedString(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		tok  string
		want int
	}{"the session's user": {good, 200}, "another user id": {otherUser, 401}, "the username": {byName, 401}} {
		if got := protectedStatus(s, c.tok); got != c.want {
			t.Errorf("%s: status %d, want %d", name, got, c.want)
		}
	}
}

// A token from before session rows (no jti) is accepted only when it names
// ARTEX and the ARTEX user exists and is enabled; the principal says so.
func TestLegacyTokenOnlyForEnabledARTEX(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	legacy, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := s.checkSession(legacy); err != nil || p == nil || p.SessionID != "" || p.UserID != 1 || p.Username != artexUsername {
		t.Fatalf("principal of a legacy token = %+v, %v; want ARTEX and no session", p, err)
	}

	now := time.Now()
	store.user.DisabledAt = &now
	expireCacheEntries(s) // as if sessionRecheck had passed
	if got := protectedStatus(s, legacy); got != 401 {
		t.Errorf("legacy token of a disabled ARTEX: status %d, want 401", got)
	}
	store.user.DisabledAt = nil
	expireCacheEntries(s)
	if got := protectedStatus(s, legacy); got != 200 {
		t.Errorf("legacy token after ARTEX is enabled again: status %d, want 200", got)
	}

	iat := legacyIssuedBefore.Add(-time.Minute)
	for _, sub := range []string{"alice", "1", "artex"} {
		tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{RegisteredClaims: jwt.RegisteredClaims{
			Issuer: jwtIssuer, Audience: jwt.ClaimStrings{jwtAudience}, Subject: sub,
			IssuedAt: jwt.NewNumericDate(iat), ExpiresAt: jwt.NewNumericDate(iat.Add(jwtTTL)),
		}}).SignedString(s.jwtKey)
		if err != nil {
			t.Fatal(err)
		}
		store.user = &db.User{ID: 1, Username: sub}
		if got := protectedStatus(s, tok); got != 401 {
			t.Errorf("legacy token naming %q: status %d, want 401", sub, got)
		}
	}
	// No ARTEX user at all.
	store.user = &db.User{ID: 2, Username: "alice"}
	expireCacheEntries(s)
	if got := protectedStatus(s, legacy); got != 401 {
		t.Errorf("legacy token without an ARTEX user: status %d, want 401", got)
	}
}

// The password setting is copied onto ARTEX once, at the first start, and
// kept; from then on login uses the user's password. A later start does not
// bring the setting's hash back after the user's was cleared (to run the
// first-time setup again), or after it changed.
func TestStartupPasswordMigration(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	defer setARTEXPassword(t, m.pg, "")()
	key := fmt.Sprintf("test.password_hash.%d", time.Now().UnixNano())
	defer func() { _, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1 OR key=$2`, key, key+".migrated") }()
	s := &Server{m: m, jwtKey: []byte("0123456789abcdef0123456789abcdef"), loginLimit: newLoginLimiter(time.Now), authHashKey: key}
	status := func() bool {
		w := httptest.NewRecorder()
		s.authStatus(w, httptest.NewRequest("GET", "/api/auth/status", nil))
		return strings.Contains(w.Body.String(), `"initialized":true`)
	}
	artexHash := func() string {
		u, err := m.pg.GetUserByUsername(artexUsername)
		if err != nil || u == nil {
			t.Fatalf("ARTEX: %+v, %v", u, err)
		}
		return u.PasswordHash
	}

	hash := testHash(t, "migrated-password-1")
	if err := m.pg.SetSetting(key, hash); err != nil {
		t.Fatal(err)
	}
	if status() {
		t.Fatal("the setting alone counts as a password before the migration")
	}
	s.migrateAuthPassword()
	if got := artexHash(); got != hash {
		t.Fatalf("ARTEX hash after the migration = %q, want the setting's", got)
	}
	if got, _, _ := m.pg.GetSetting(key); got != hash {
		t.Error("the setting was not kept")
	}
	if !status() {
		t.Error("not initialized after the migration")
	}
	if w, _ := postLogin(s, 1, "ARTEX", "migrated-password-1"); w.Code != 200 {
		t.Errorf("login with the migrated password: status %d body=%s", w.Code, w.Body.String())
	}

	// The operator clears the hash to run the first-time setup again, and the
	// server restarts: the setting's hash is not copied back.
	setARTEXPassword(t, m.pg, "")
	s.migrateAuthPassword()
	if got := artexHash(); got != "" {
		t.Errorf("a later start copied the old password back: %q", got)
	}
	if status() {
		t.Error("initialized again by a restart, so no setup token would be issued")
	}

	// And a password set since is not replaced either.
	changed := testHash(t, "changed-password-1")
	setARTEXPassword(t, m.pg, changed)
	s.migrateAuthPassword()
	if got := artexHash(); got != changed {
		t.Errorf("a later start replaced the user's password: %q", got)
	}
}

// Setup and change-password write the user's password, not only a setting,
// and keep ARTEX's setting current for a rollback. Another user's change
// leaves ARTEX and the setting alone.
func TestPasswordWritesUserAndMirror(t *testing.T) {
	s, login := sessionTestServer(t)
	check := func(pw string) {
		t.Helper()
		u, _ := s.m.pg.GetUserByUsername(artexUsername)
		mirror, _, _ := s.m.pg.GetSetting(s.authHashKey)
		if u == nil || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(pw)) != nil || mirror != u.PasswordHash {
			t.Fatalf("ARTEX password and the setting do not both match %q: user=%+v mirror=%q", pw, u, mirror)
		}
	}
	change := func(tok, old, neu string) {
		t.Helper()
		r := httptest.NewRequest("POST", "/api/auth/change-password", strings.NewReader(fmt.Sprintf(`{"old_password":%q,"new_password":%q}`, old, neu)))
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		s.authChangePassword(w, r)
		if w.Code != 200 {
			t.Fatalf("change status=%d body=%s", w.Code, w.Body.String())
		}
	}
	check("correct-horse-1")
	change(login(), "correct-horse-1", "correct-horse-2")
	check("correct-horse-2")

	name := fmt.Sprintf("bob-%d", time.Now().UnixNano())
	bob, err := s.m.pg.CreateUser(db.NewUser{Username: name, PasswordHash: testHash(t, "bobs-password-1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM users WHERE id=$1`, bob.ID) })
	w, _ := postLogin(s, 1, name, "bobs-password-1")
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Token == "" {
		t.Fatalf("bob's login: %d %s", w.Code, w.Body.String())
	}
	change(out.Token, "bobs-password-1", "bobs-password-2")
	check("correct-horse-2") // ARTEX and its setting are untouched
	if u, _ := s.m.pg.GetUserByID(bob.ID); u == nil || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte("bobs-password-2")) != nil {
		t.Errorf("bob's password after his change = %+v", u)
	}
}

func meRequest(h http.Handler, tok string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/api/auth/me", nil)
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// /api/auth/me answers with the user of the request's own session, read from
// the users table, and nothing of its password. A session of another user
// gets that user, not whoever signed in last.
func TestMeReturnsTheSessionsUser(t *testing.T) {
	store := newMemSessions()
	email := "alice@example.test"
	store.user = &db.User{ID: 7, Username: "alice", DisplayName: "Alice A.", Email: &email,
		Source: db.UserSourceLocal, PasswordHash: "secret-hash"}
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	h := s.handlerFor(s.apiRoutes())
	tok := tokenFor(t, s, store.user)

	w := meRequest(h, tok)
	if w.Code != 200 {
		t.Fatalf("status %d body=%s", w.Code, w.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	// This store lists no role bindings; the field is still an array, not null.
	if roles, ok := got["roles"].([]any); !ok || len(roles) != 0 {
		t.Errorf("roles = %v, want an empty array", got["roles"])
	}
	delete(got, "roles")
	want := map[string]any{"id": float64(7), "username": "alice", "display_name": "Alice A.",
		"email": email, "source": db.UserSourceLocal, "is_break_glass": false}
	if !maps.Equal(got, want) {
		t.Errorf("me = %v, want %v", got, want)
	}
	if strings.Contains(w.Body.String(), "secret-hash") {
		t.Error("the password hash is in the reply")
	}

	// The same server, a session of the ARTEX user: it is reported as ARTEX.
	store.user = &db.User{ID: 1, Username: artexUsername, DisplayName: artexUsername, Source: db.UserSourceLocal, IsBreakGlass: true}
	artex := tokenFor(t, s, store.user)
	if w := meRequest(h, artex); w.Code != 200 || !strings.Contains(w.Body.String(), `"username":"ARTEX"`) || !strings.Contains(w.Body.String(), `"is_break_glass":true`) {
		t.Errorf("ARTEX me: status %d body=%s", w.Code, w.Body.String())
	}
	// The first token's user is no longer in the store.
	if w := meRequest(h, tok); w.Code != 401 {
		t.Errorf("a session whose user is gone from the store: status %d, want 401", w.Code)
	}
	if w := meRequest(h, ""); w.Code != 401 {
		t.Errorf("no token: status %d, want 401", w.Code)
	}
	now := time.Now()
	store.user.DisabledAt = &now
	expireCacheEntries(s)
	if w := meRequest(h, artex); w.Code != 401 {
		t.Errorf("disabled user: status %d, want 401", w.Code)
	}
}

// Every /api/auth/ response is marked no-store, whatever its status, so
// neither a token nor "who is signed in" is kept by a browser or a proxy.
func TestAuthResponsesAreNoStore(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store, m: &Manager{}, loginLimit: newLoginLimiter(time.Now)}
	h := s.handlerFor(s.apiRoutes())
	tok := tokenFor(t, s, store.user)
	for _, tc := range []struct {
		method, path string
		bearer       bool
	}{
		{"GET", "/api/auth/me", true},
		{"GET", "/api/auth/me", false},
		{"GET", "/api/auth/status", false},
		{"POST", "/api/auth/logout", true},
		{"POST", "/api/auth/logout", false},
		{"POST", "/api/auth/login", false},
		{"GET", "/api/auth/nothing", false},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		if tc.bearer {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if got := w.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s %s bearer=%v (status %d): Cache-Control = %q, want no-store", tc.method, tc.path, tc.bearer, w.Code, got)
		}
	}
}

// tokenFor returns a token for a new session of user u.
func tokenFor(t *testing.T, s *Server, u *db.User) string {
	t.Helper()
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), s.pwdVersion.Load(), u, jwtTTL, 0)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}
