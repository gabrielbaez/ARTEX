package db

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

const recoverHash = "$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"

type recoveryFixture struct {
	d      *DB
	artex  *User
	other  *User
	issuer string
}

// recoverySetup is single sign-on as it is when nobody can sign in: an active
// provider and a draft, sessions of ARTEX and another user, and an ARTEX
// account that is disabled and has lost two of its roles.
func recoverySetup(t *testing.T, suffix string) *recoveryFixture {
	t.Helper()
	_, d := openScratch(t, suffix)
	artex, err := d.GetUserByUsername("ARTEX")
	if err != nil || artex == nil {
		t.Fatalf("the seeded ARTEX user: %+v, %v", artex, err)
	}
	other, err := d.CreateUser(NewUser{Username: "other"})
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []*User{artex, other} {
		if _, err := d.CreateSession("sess-"+u.Username, u.ID, time.Now().Add(time.Hour), "", ""); err != nil {
			t.Fatal(err)
		}
	}
	idInsertProvider(t, d, "okta-live", ProviderActive, "live-secret")
	if _, err := d.Exec(`UPDATE identity_providers SET tested_revision=revision, tested_by_user_id=$1 WHERE state='active'`, other.ID); err != nil {
		t.Fatal(err)
	}
	draft, _ := adminSaveDraft(t, d, 0, adminSettings(), "draft-secret")
	if ok, err := d.MarkDraftTested(draft.ID, draft.Revision, other.ID); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if _, err := d.Exec(`DELETE FROM role_bindings WHERE user_id=$1 AND role <> 'admin'`, artex.ID); err != nil {
		t.Fatal(err)
	}
	if ok, err := d.Exec(`UPDATE users SET disabled_at=now() WHERE id=$1`, artex.ID); err != nil {
		t.Fatal(ok, err)
	}
	return &recoveryFixture{d: d, artex: artex, other: other, issuer: "https://idp.example"}
}

// RecoverIdentity turns single sign-on off with the settings kept for fixing,
// signs everyone out, bumps the version, makes ARTEX usable with the new
// password and records who did it, all at once.
func TestRecoverIdentity(t *testing.T) {
	f := recoverySetup(t, "recover_ok")
	d := f.d
	res, err := d.RecoverIdentity(recoverHash, "test.password_version", "test.password_hash")
	if err != nil {
		t.Fatal(err)
	}
	if !res.WasActive || res.CreatedUser {
		t.Errorf("result = %+v", res)
	}
	wantVersion := func(want string) {
		t.Helper()
		if got, _, err := d.GetSetting("test.password_version"); err != nil || got != want {
			t.Errorf("password version = %q (%v), want %s", got, err, want)
		}
	}
	wantVersion("1")

	if on, err := d.HasActiveProvider(); err != nil || on {
		t.Errorf("HasActiveProvider = %v, %v; want single sign-on off", on, err)
	}
	draft := d.GetDraftProviderMust(t)
	if draft.ID != "okta-live" || draft.ClientSecret != "live-secret" || draft.Issuer != f.issuer || draft.AdminGroup != "artex-admins" ||
		draft.Revision != 2 || draft.TestedRevision != nil || draft.TestedByUserID != nil {
		t.Errorf("draft = %+v, want the former active provider, its secret kept, revision moved on, untested", draft)
	}
	var providers int
	if err := d.QueryRow(`SELECT count(*) FROM identity_providers`).Scan(&providers); err != nil || providers != 1 {
		t.Errorf("%d providers (%v), want only the one draft: the old draft is replaced", providers, err)
	}

	var live int
	if err := d.QueryRow(`SELECT count(*) FROM user_sessions WHERE revoked_at IS NULL`).Scan(&live); err != nil || live != 0 {
		t.Errorf("%d live sessions (%v), want none", live, err)
	}
	if v, ok, err := d.GetSetting("test.password_version"); err != nil || !ok || v != "1" {
		t.Errorf("password version = %q, %v, %v; want 1", v, ok, err)
	}
	if v, ok, err := d.GetSetting("test.password_hash"); err != nil || !ok || v != recoverHash {
		t.Errorf("mirrored hash = %q, %v, %v", v, ok, err)
	}

	artex, err := d.GetUserByUsername("ARTEX")
	if err != nil || artex == nil || artex.ID != f.artex.ID || artex.DisabledAt != nil || !artex.IsBreakGlass || artex.PasswordHash != recoverHash || artex.Source != UserSourceLocal {
		t.Fatalf("ARTEX = %+v, %v; want it enabled, break-glass, local, with the new hash", artex, err)
	}
	roles, err := d.ListRoles(artex.ID)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, b := range roles {
		if b.CompanyID != nil || b.Source != "local" {
			t.Errorf("binding %+v is not a global local one", b)
		}
		got = append(got, b.Role)
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"admin", "approver", "operator"}) {
		t.Errorf("ARTEX roles = %v, want all three", got)
	}
	other, err := d.GetUserByUsername("other")
	if err != nil || other == nil || other.PasswordHash != "" {
		t.Errorf("another user = %+v, %v; want it untouched", other, err)
	}

	events, err := d.ListAudit(0, 10, AuditEventRecovered)
	if err != nil || len(events) != 1 {
		t.Fatalf("audit = %+v, %v; want one identity.recovered", events, err)
	}
	e := events[0]
	if e.Outcome != AuditSuccess || e.ActorUserID != nil || e.ActorUsername != RecoveryActor || e.SubjectUserID == nil || *e.SubjectUserID != artex.ID ||
		e.Detail["was_active"] != true || e.Detail["issuer"] != f.issuer || e.Detail["created_user"] != false {
		t.Errorf("audit event = %+v", e)
	}
	if strings.Contains(strings.ToLower(e.ActorUsername+e.Reason+strings.Join(slices.Sorted(maps.Keys(e.Detail)), ",")), "secret") ||
		strings.Contains(strings.Join(mapValues(e.Detail), ","), recoverHash) {
		t.Errorf("audit event holds a secret: %+v", e)
	}

	// Running it again is safe: no second binding, the version moves, no
	// provider is touched, the event says it was not active.
	res, err = d.RecoverIdentity(recoverHash, "test.password_version", "test.password_hash")
	if err != nil || res.WasActive {
		t.Fatalf("second run = %+v, %v", res, err)
	}
	wantVersion("2")
	if d.GetDraftProviderMust(t).Revision != 2 {
		t.Error("a run with no active provider changed the draft")
	}
	if rs, err := d.ListRoles(artex.ID); err != nil || len(rs) != 3 {
		t.Errorf("%d bindings after the second run (%v), want 3", len(rs), err)
	}
}

func mapValues(m map[string]any) []string {
	var out []string
	for _, v := range m {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// With single sign-on off a draft is left as it is, and a missing ARTEX account
// is created.
func TestRecoverIdentityLocalMode(t *testing.T) {
	_, d := openScratch(t, "recover_local")
	caller, err := d.CreateUser(NewUser{Username: "tester"})
	if err != nil {
		t.Fatal(err)
	}
	draft, _ := adminSaveDraft(t, d, 0, adminSettings(), "s")
	if ok, err := d.MarkDraftTested(draft.ID, draft.Revision, caller.ID); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if _, err := d.Exec(`DELETE FROM users WHERE lower(username)='artex'`); err != nil {
		t.Fatal(err)
	}

	res, err := d.RecoverIdentity(recoverHash, "test.password_version", "")
	if err != nil || res.WasActive || !res.CreatedUser {
		t.Fatalf("result = %+v, %v; want a created user and no active provider", res, err)
	}
	if got := d.GetDraftProviderMust(t); got.ID != draft.ID || got.Revision != draft.Revision || got.TestedRevision == nil {
		t.Errorf("draft = %+v, want it untouched, still tested", got)
	}
	artex, err := d.GetUserByUsername("ARTEX")
	if err != nil || artex == nil || !artex.IsBreakGlass || artex.PasswordHash != recoverHash || artex.DisabledAt != nil {
		t.Fatalf("created ARTEX = %+v, %v", artex, err)
	}
	if rs, err := d.ListRoles(artex.ID); err != nil || len(rs) != 3 {
		t.Errorf("%d roles for the created ARTEX (%v), want 3", len(rs), err)
	}
	if _, ok, err := d.GetSetting("test.password_hash"); err != nil || ok {
		t.Errorf("a hash was mirrored with no mirror key: %v, %v", ok, err)
	}
	events, err := d.ListAudit(0, 5, AuditEventRecovered)
	if err != nil || len(events) != 1 || events[0].Detail["was_active"] != false || events[0].Detail["created_user"] != true {
		t.Errorf("audit = %+v, %v", events, err)
	}
}

// A recovery that cannot finish changes nothing: not the provider, not the
// sessions, not the account.
func TestRecoverIdentityIsAtomic(t *testing.T) {
	check := func(t *testing.T, f *recoveryFixture) {
		t.Helper()
		if a, err := f.d.GetActiveProvider(); err != nil || a == nil || a.ID != "okta-live" {
			t.Errorf("active provider = %+v, %v; want it still active", a, err)
		}
		if d := f.d.GetDraftProviderMust(t); d.TestedRevision == nil {
			t.Errorf("the draft lost its test: %+v", d)
		}
		var live int
		if err := f.d.QueryRow(`SELECT count(*) FROM user_sessions WHERE revoked_at IS NULL`).Scan(&live); err != nil || live != 2 {
			t.Errorf("%d live sessions (%v), want 2", live, err)
		}
		if _, ok, _ := f.d.GetSetting("test.password_version"); ok {
			t.Error("the password version moved")
		}
		u, err := f.d.GetUserByUsername("ARTEX")
		if err != nil || u == nil || u.DisabledAt == nil || u.PasswordHash == recoverHash {
			t.Errorf("ARTEX = %+v, %v; want it as it was", u, err)
		}
	}
	t.Run("the audit write fails", func(t *testing.T) {
		f := recoverySetup(t, "recover_audit_fail")
		if _, err := f.d.Exec(`ALTER TABLE identity_audit_log RENAME TO identity_audit_log_x`); err != nil {
			t.Fatal(err)
		}
		_, err := f.d.RecoverIdentity(recoverHash, "test.password_version", "")
		if _, e := f.d.Exec(`ALTER TABLE identity_audit_log_x RENAME TO identity_audit_log`); e != nil {
			t.Fatal(e)
		}
		if err == nil {
			t.Fatal("RecoverIdentity succeeded without writing its audit event")
		}
		check(t, f)
	})
	t.Run("the account is not local", func(t *testing.T) {
		f := recoverySetup(t, "recover_not_local")
		if _, err := f.d.Exec(`UPDATE users SET is_break_glass=FALSE, source='oidc' WHERE id=$1`, f.artex.ID); err != nil {
			t.Fatal(err)
		}
		_, err := f.d.RecoverIdentity(recoverHash, "test.password_version", "")
		if err == nil || !strings.Contains(err.Error(), "not a local account") {
			t.Fatalf("err = %v, want it to say the account is not local", err)
		}
		if a, err := f.d.GetActiveProvider(); err != nil || a == nil {
			t.Errorf("active provider = %+v, %v; want it still active", a, err)
		}
		var live int
		if err := f.d.QueryRow(`SELECT count(*) FROM user_sessions WHERE revoked_at IS NULL`).Scan(&live); err != nil || live != 2 {
			t.Errorf("%d live sessions (%v), want 2", live, err)
		}
	})
	t.Run("no hash", func(t *testing.T) {
		f := recoverySetup(t, "recover_no_hash")
		if _, err := f.d.RecoverIdentity("", "test.password_version", ""); err == nil || errors.Is(err, ErrNotTested) {
			t.Errorf("err = %v, want a refusal", err)
		}
		check(t, f)
	})
}

// The account recovered is the one named ARTEX (any case), the name sign-in and
// the setup status look up. An account renamed away from it is left alone, and
// ARTEX is created next to it.
func TestRecoverIdentityFindsTheBreakGlassAccount(t *testing.T) {
	f := recoverySetup(t, "recover_find")
	adminExec(t, f.d, `UPDATE users SET username='root-admin' WHERE id=$1`, f.artex.ID)
	before, err := f.d.GetUserByUsername("root-admin")
	if err != nil || before == nil {
		t.Fatal(before, err)
	}
	res, err := f.d.RecoverIdentity(recoverHash, "test.password_version", "")
	if err != nil || !res.CreatedUser {
		t.Fatalf("recovery with a renamed account = %+v, %v; want ARTEX created", res, err)
	}
	if u, err := f.d.GetUserByUsername("ARTEX"); err != nil || u == nil || u.ID == f.artex.ID || !u.IsBreakGlass || u.PasswordHash != recoverHash || u.DisabledAt != nil {
		t.Errorf("ARTEX = %+v, %v; want a new enabled account with the new hash", u, err)
	}
	if u, err := f.d.GetUserByUsername("root-admin"); err != nil || u == nil || u.PasswordHash != before.PasswordHash || (u.DisabledAt == nil) != (before.DisabledAt == nil) {
		t.Errorf("the renamed account = %+v, %v; want it as it was", u, err)
	}

	adminExec(t, f.d, `DELETE FROM users WHERE username='ARTEX'`)
	adminExec(t, f.d, `UPDATE users SET username='Artex', is_break_glass=FALSE WHERE id=$1`, f.artex.ID)
	if res, err := f.d.RecoverIdentity(recoverHash, "test.password_version", ""); err != nil || res.CreatedUser {
		t.Fatalf("recovery with the name in another case = %+v, %v; want that account used", res, err)
	}
	if u, err := f.d.GetUserByUsername("Artex"); err != nil || u == nil || !u.IsBreakGlass {
		t.Errorf("account named Artex = %+v, %v; want it flagged again", u, err)
	}
}

// Recovery takes the provider table lock first, so it waits for any other
// writer of identity_providers (an activation, a draft save) even when it
// finds no provider to change itself.
func TestRecoverIdentityTakesTheTableLock(t *testing.T) {
	_, d := openScratch(t, "recover_lock")
	holder, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := holder.Exec(lockProviders); err != nil {
		t.Fatal(err)
	}
	var recErr error
	if !blockedUntil(t, func() { _ = holder.Rollback() }, func() {
		_, recErr = d.RecoverIdentity(recoverHash, "test.password_version", "")
	}) {
		_ = holder.Rollback()
		t.Error("RecoverIdentity did not wait for a transaction holding the provider lock")
	}
	if recErr != nil {
		t.Errorf("RecoverIdentity after the lock was released: %v", recErr)
	}
}
