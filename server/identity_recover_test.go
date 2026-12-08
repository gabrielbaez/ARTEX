package server

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// keepSettings restores the settings keys after the test: recovery writes the
// real password keys, which the other tests of this database share.
func keepSettings(t *testing.T, pg *db.DB, keys ...string) {
	t.Helper()
	for _, key := range keys {
		value, ok, err := pg.GetSetting(key)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if ok {
				_ = pg.SetSetting(key, value)
			} else {
				_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, key)
			}
		})
	}
}

// passwordIn returns the line of out that is the recovery password.
func passwordIn(t *testing.T, out string) string {
	t.Helper()
	var found []string
	for _, line := range strings.Split(out, "\n") {
		if len(line) == recoveryPasswordLen && strings.Trim(line, recoveryAlphabet) == "" {
			found = append(found, line)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d password lines in %q, want exactly 1", len(found), out)
	}
	return found[0]
}

// While single sign-on is active and its sessions are open, the recovery run
// by another process (here, a call on the same database) is seen by the running
// server without a restart: single sign-on is off, every session ends within
// the session recheck, and ARTEX signs in with the printed password, once.
func TestRecoverIdentityRunningServer(t *testing.T) {
	e := newIdentityEnv(t, true)
	keepSettings(t, e.pg, authPwdVersionKey, authPassKey)
	logs := sinkLog(t)
	ssoTok := e.token(ssoClaims("sub-recover", "artex-admins"))
	e.put(0, map[string]any{"admin_group": "artex-admins-2"}) // a draft that the recovery replaces
	for name, tok := range map[string]string{"local admin": e.tok, "single sign-on": ssoTok} {
		if got := protectedStatus(e.s, tok); got != 200 {
			t.Fatalf("the %s session before recovery = %d", name, got)
		}
	}
	if on, err := e.s.ssoActive(); err != nil || !on {
		t.Fatalf("ssoActive before recovery = %v, %v", on, err)
	}
	wantStatus(t, e.do("POST", "/api/auth/login", `{"username":"ARTEX","password":"correct-horse-1"}`, "", nil), 403)
	mark := auditMark(t, e.pg)

	var out bytes.Buffer
	if err := RecoverIdentity(e.pg, &out); err != nil {
		t.Fatal(err)
	}
	password := passwordIn(t, out.String())
	if strings.Count(out.String(), password) != 1 {
		t.Errorf("the password is printed %d times, want once", strings.Count(out.String(), password))
	}

	// The mode changed under the running server.
	if on, err := e.s.ssoActive(); err != nil || on {
		t.Errorf("ssoActive after recovery = %v, %v; want false at once", on, err)
	}
	if st := e.do("GET", "/api/auth/status", "", "", nil); !strings.Contains(st.Body.String(), `"local"`) {
		t.Errorf("status after recovery = %s, want local mode", st.Body.String())
	}
	wantStatus(t, e.do("GET", "/api/auth/oidc/login", "", "", nil), 404)
	// Every session ends within the recheck window, the cached ones too.
	deadline := time.Now().Add(sessionRecheck + 3*time.Second)
	for _, tok := range []string{e.tok, ssoTok} {
		for protectedStatus(e.s, tok) == 200 {
			if time.Now().After(deadline) {
				t.Fatal("a session still works long after the recovery")
			}
			time.Sleep(50 * time.Millisecond)
		}
	}

	// ARTEX signs in with the new password, not the old one.
	wantStatus(t, e.do("POST", "/api/auth/login", `{"username":"ARTEX","password":"correct-horse-1"}`, "", nil), 401)
	body, err := json.Marshal(map[string]string{"username": "ARTEX", "password": password})
	if err != nil {
		t.Fatal(err)
	}
	w := e.do("POST", "/api/auth/login", string(body), "", nil)
	wantStatus(t, w, 200)
	artexTok := tokenOf(t, w)
	v := e.apiAs(artexTok, "GET", "/api/admin/identity", "")
	wantStatus(t, v, 200)
	view := jsonBody[identityView](t, v)
	if view.Mode != "local" || view.Active != nil || view.Draft == nil || view.Draft.ID != idpProviderID || view.Draft.Tested || view.Draft.Issuer != e.idp.srv.URL {
		t.Errorf("identity after recovery = %+v / %+v, want the old provider as an untested draft", view.Active, view.Draft)
	}
	// The recovered provider must pass a test sign-in again before it is active.
	wantStatus(t, e.apiAs(artexTok, "POST", "/api/admin/identity/activate", `{"revision":`+jsonNumber(view.Draft.Revision)+`}`), 409)

	events := auditSince(t, e.pg, mark)
	ev := wantAudit(t, events, "identity.recovered", "success", "")
	if ev.ActorUserID != nil || ev.ActorUsername != db.RecoveryActor || ev.Detail["was_active"] != true || ev.Detail["issuer"] != e.idp.srv.URL {
		t.Errorf("audit event = %+v", ev)
	}
	// The password is nowhere but the output.
	var hash string
	if err := e.pg.QueryRow(`SELECT password_hash FROM users WHERE lower(username)='artex'`).Scan(&hash); err != nil || !strings.HasPrefix(hash, "$2") {
		t.Fatalf("stored hash = %q, %v; want bcrypt", hash, err)
	}
	wantNoneOf(t, "logs", logs.String(), password, hash)
	wantNoneOf(t, "audit events", auditJSON(t, events), password, hash)
	list := e.apiAs(artexTok, "GET", "/api/admin/identity/audit?limit=200", "")
	wantStatus(t, list, 200)
	wantNoneOf(t, "audit list", list.Body.String(), password, hash)

	// A second run is a new password.
	var again bytes.Buffer
	if err := RecoverIdentity(e.pg, &again); err != nil {
		t.Fatal(err)
	}
	if second := passwordIn(t, again.String()); second == password {
		t.Error("two recoveries printed the same password")
	}
	if !strings.Contains(again.String(), "was not active") {
		t.Errorf("a recovery in local mode does not say so: %q", again.String())
	}
}

func jsonNumber(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func auditJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The password is drawn from the whole alphabet, is long enough and does not
// repeat.
func TestRecoveryPassword(t *testing.T) {
	seen := map[string]bool{}
	chars := map[rune]bool{}
	for range 200 {
		p, err := randomPassword()
		if err != nil || len(p) != recoveryPasswordLen || len(p) < 20 || strings.Trim(p, recoveryAlphabet) != "" {
			t.Fatalf("randomPassword = %q, %v", p, err)
		}
		if seen[p] {
			t.Fatalf("password %q drawn twice", p)
		}
		seen[p] = true
		for _, c := range p {
			chars[c] = true
		}
	}
	if len(chars) < len(recoveryAlphabet)-3 {
		t.Errorf("200 passwords used %d of %d characters", len(chars), len(recoveryAlphabet))
	}
}

// A token issued before sessions had rows is ended by the password version
// alone. A recovery run by another process bumps it, and the live server reads
// it again within sessionRecheck: the token stops working without a restart.
func TestRecoverIdentityEndsLegacyTokensWithoutRestart(t *testing.T) {
	e := newIdentityEnv(t, false)
	keepSettings(t, e.pg, authPwdVersionKey, authPassKey)
	e.s.authVersionKey = authPwdVersionKey // the key the recovery bumps, not the test's own
	e.s.loadPasswordVersion()
	legacy, err := signJWTVersion(e.s.jwtKey, e.s.pwdVersion.Load())
	if err != nil {
		t.Fatal(err)
	}
	if got := protectedStatus(e.s, legacy); got != 200 {
		t.Fatalf("the legacy token before recovery = %d", got)
	}
	if err := RecoverIdentity(e.pg, io.Discard); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(sessionRecheck + 3*time.Second)
	for protectedStatus(e.s, legacy) == 200 {
		if time.Now().After(deadline) {
			t.Fatal("a legacy token still works long after the recovery")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// A recovery run by another process bumps the password version. The live
// server has not read it yet, but a login on it signs the token with the
// version as it is then, so the first request with that token is accepted
// rather than refused as one of the sessions the recovery ended.
func TestLoginRightAfterRecoveryOnALiveServer(t *testing.T) {
	e := newIdentityEnv(t, false)
	keepSettings(t, e.pg, authPwdVersionKey, authPassKey)
	e.s.authVersionKey = authPwdVersionKey // the key the recovery bumps, not the test's own
	e.s.loadPasswordVersion()
	var out bytes.Buffer
	if err := RecoverIdentity(e.pg, &out); err != nil {
		t.Fatal(err)
	}
	w := e.do("POST", "/api/auth/login", `{"username":"ARTEX","password":"`+passwordIn(t, out.String())+`"}`, "", nil)
	wantStatus(t, w, 200)
	tok := tokenOf(t, w)
	e.s.pwdChecked.Store(0) // the recheck window is over: the next request reads the version
	if got := protectedStatus(e.s, tok); got != 200 {
		t.Errorf("the token of a login right after the recovery = %d, want 200", got)
	}
}

// The setup status looks for the account named ARTEX: with the break-glass
// account renamed, recovery creates ARTEX and the status turns initialised.
func TestRecoverIdentityWithARenamedAccountInitialisesTheStatus(t *testing.T) {
	e := newIdentityEnv(t, false)
	keepSettings(t, e.pg, authPwdVersionKey, authPassKey)
	e.exec(`UPDATE users SET username='root-admin' WHERE lower(username)='artex'`)
	t.Cleanup(func() {
		e.exec(`DELETE FROM users WHERE lower(username)='artex'`)
		e.exec(`UPDATE users SET username='ARTEX' WHERE username='root-admin'`)
	})
	initialised := func() bool {
		return strings.Contains(e.do("GET", "/api/auth/status", "", "", nil).Body.String(), `"initialized":true`)
	}
	if initialised() {
		t.Fatal("the status is initialised without an account named ARTEX")
	}
	if err := RecoverIdentity(e.pg, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !initialised() {
		t.Error("the status is not initialised after the recovery created ARTEX")
	}
}
