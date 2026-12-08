package db

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func adminSettings() ProviderSettings {
	return ProviderSettings{Issuer: "https://idp.example", ClientID: "client-1", RedirectURL: "https://artex.example/api/auth/oidc/callback",
		Scopes: "openid profile email", GroupsClaim: "groups", AdminGroup: "artex-admins", SessionTTLSeconds: 28800, IdleTTLSeconds: 3600}
}

func adminSaveDraft(t *testing.T, d *DB, revision int64, in ProviderSettings, secret string) (*IdentityProvider, []string) {
	t.Helper()
	p, changed, err := d.SaveDraft(revision, in, secret)
	if err != nil {
		t.Fatalf("SaveDraft(revision %d): %v", revision, err)
	}
	return p, changed
}

func adminRawSecret(t *testing.T, d *DB, state string) string {
	t.Helper()
	var v string
	if err := d.QueryRow(`SELECT client_secret FROM identity_providers WHERE state=$1`, state).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// A draft is created from nothing, or from the active provider with its secret;
// every save bumps the revision and clears the test; an empty secret keeps the
// stored one and a given one replaces it, sealed; a stale revision writes
// nothing; the names of the changed fields never hold a value.
func TestSaveDraft(t *testing.T) {
	_, d := openScratch(t, "draft_save")

	t.Run("from nothing", func(t *testing.T) {
		if _, _, err := d.SaveDraft(3, adminSettings(), "s"); !errors.Is(err, ErrDraftStale) {
			t.Fatalf("a revision of a draft that does not exist: err = %v, want ErrDraftStale", err)
		}
		p, changed := adminSaveDraft(t, d, 0, adminSettings(), "first-secret")
		if p.State != ProviderDraft || p.Revision != 1 || p.ClientSecret != "first-secret" || p.TestedRevision != nil || !strings.HasPrefix(p.ID, "idp-") {
			t.Fatalf("created draft = %+v", p)
		}
		if raw := adminRawSecret(t, d, ProviderDraft); !strings.HasPrefix(raw, secretPrefix) || strings.Contains(raw, "first-secret") {
			t.Errorf("stored secret = %q, want it sealed", raw)
		}
		if !slices.Contains(changed, "issuer") || !slices.Contains(changed, "client_secret") || slices.Contains(changed, "operator_group") {
			t.Errorf("changed = %v, want the fields that differ from an empty provider, the secret among them", changed)
		}
		if _, _, err := d.SaveDraft(0, adminSettings(), ""); !errors.Is(err, ErrDraftStale) {
			t.Errorf("revision 0 over an existing draft: err = %v, want ErrDraftStale", err)
		}
	})

	t.Run("update", func(t *testing.T) {
		u, err := d.CreateUser(NewUser{Username: "tester"})
		if err != nil {
			t.Fatal(err)
		}
		draft := d.GetDraftProviderMust(t)
		if ok, err := d.MarkDraftTested(draft.ID, draft.Revision, u.ID); !ok || err != nil {
			t.Fatalf("MarkDraftTested = %v, %v", ok, err)
		}
		in := adminSettings()
		in.AdminGroup = "other-admins"
		p, changed := adminSaveDraft(t, d, 1, in, "")
		if p.Revision != 2 || p.ID != draft.ID || p.TestedRevision != nil || p.TestedByUserID != nil || p.ClientSecret != "first-secret" || p.AdminGroup != "other-admins" {
			t.Errorf("updated draft = %+v, want revision 2, untested, the same secret", p)
		}
		if !slices.Equal(changed, []string{"admin_group"}) {
			t.Errorf("changed = %v, want [admin_group]", changed)
		}
		// Saving the same values still bumps the revision and says nothing changed.
		p, changed = adminSaveDraft(t, d, 2, in, "")
		if p.Revision != 3 || len(changed) != 0 {
			t.Errorf("a save of the same values = revision %d, changed %v; want 3 and none", p.Revision, changed)
		}
		p, changed = adminSaveDraft(t, d, 3, in, "second-secret")
		if p.ClientSecret != "second-secret" || !slices.Equal(changed, []string{"client_secret"}) {
			t.Errorf("replaced secret: %q, changed %v", p.ClientSecret, changed)
		}
		for _, stale := range []int64{0, 1, 2, 3, 9} {
			if _, _, err := d.SaveDraft(stale, adminSettings(), ""); !errors.Is(err, ErrDraftStale) {
				t.Errorf("revision %d against 4: err = %v, want ErrDraftStale", stale, err)
			}
		}
		if got := d.GetDraftProviderMust(t); got.Revision != 4 || got.AdminGroup != "other-admins" {
			t.Errorf("draft after the refused saves = %+v", got)
		}
	})

	t.Run("seeded from the active provider", func(t *testing.T) {
		if ok, err := d.DiscardDraft(); !ok || err != nil {
			t.Fatalf("DiscardDraft = %v, %v", ok, err)
		}
		if ok, err := d.DiscardDraft(); ok || err != nil {
			t.Fatalf("DiscardDraft with none = %v, %v; want false, nil", ok, err)
		}
		idInsertProvider(t, d, "okta-live", ProviderActive, "live-secret")
		in := adminSettings()
		in.SessionTTLSeconds = 7200
		p, changed := adminSaveDraft(t, d, 0, in, "")
		if p.ClientSecret != "live-secret" || p.Revision != 1 || p.ID == "okta-live" {
			t.Errorf("draft seeded from the active provider = %+v, want its secret and its own id", p)
		}
		if !slices.Equal(changed, []string{"session_ttl_seconds"}) {
			t.Errorf("changed = %v, want only what differs from the active provider", changed)
		}
		if raw := adminRawSecret(t, d, ProviderDraft); !strings.HasPrefix(raw, secretPrefix) {
			t.Errorf("seeded secret is stored as %q, want it sealed", raw)
		}
		// The active provider is untouched.
		if a, err := d.GetActiveProvider(); err != nil || a == nil || a.ID != "okta-live" || a.Revision != 1 || a.ClientSecret != "live-secret" {
			t.Errorf("active provider after seeding = %+v, %v", a, err)
		}
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM identity_providers`).Scan(&n); err != nil || n != 2 {
			t.Errorf("%d providers, %v; want the active one and one draft", n, err)
		}
	})
}

// GetDraftProviderMust is a test helper: the draft, which must exist.
func (d *DB) GetDraftProviderMust(t *testing.T) *IdentityProvider {
	t.Helper()
	p, err := d.GetDraftProvider()
	if err != nil || p == nil {
		t.Fatalf("GetDraftProvider = %+v, %v", p, err)
	}
	return p
}

// A test is recorded only for the draft and the revision it ran against.
func TestMarkDraftTestedAndLiveAdmin(t *testing.T) {
	_, d := openScratch(t, "draft_mark")
	admin, err := d.CreateUser(NewUser{Username: "adm"})
	if err != nil {
		t.Fatal(err)
	}
	draft, _ := adminSaveDraft(t, d, 0, adminSettings(), "s")
	if ok, err := d.MarkDraftTested(draft.ID, 7, admin.ID); ok || err != nil {
		t.Errorf("a revision that is not the draft's = %v, %v; want false", ok, err)
	}
	if ok, err := d.MarkDraftTested("idp-other", draft.Revision, admin.ID); ok || err != nil {
		t.Errorf("another draft id = %v, %v; want false", ok, err)
	}
	if ok, err := d.MarkDraftTested(draft.ID, draft.Revision, admin.ID); !ok || err != nil {
		t.Fatalf("MarkDraftTested = %v, %v", ok, err)
	}
	if got := d.GetDraftProviderMust(t); got.TestedRevision == nil || *got.TestedRevision != draft.Revision || got.TestedByUserID == nil || *got.TestedByUserID != admin.ID {
		t.Errorf("draft after the test = %+v", got)
	}

	// A live admin is enabled, holds the global admin role and a live session.
	live := func() bool {
		t.Helper()
		ok, err := d.IsLiveAdmin(admin.ID)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if live() {
		t.Fatal("a user with no role and no session is a live admin")
	}
	if _, err := d.Exec(`INSERT INTO role_bindings (user_id, role, source) VALUES ($1, 'admin', 'local')`, admin.ID); err != nil {
		t.Fatal(err)
	}
	if live() {
		t.Error("an admin without a session is live")
	}
	if _, err := d.CreateSession("adm-1", admin.ID, time.Now().Add(time.Hour), "", ""); err != nil {
		t.Fatal(err)
	}
	if !live() {
		t.Error("an enabled admin with a session is not live")
	}
	if _, err := d.RevokeSession("adm-1"); err != nil {
		t.Fatal(err)
	}
	if live() {
		t.Error("an admin whose only session is revoked is live")
	}
	if _, err := d.CreateSession("adm-2", admin.ID, time.Now().Add(time.Hour), "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE role_bindings SET company_id = NULL, role = 'operator' WHERE user_id=$1`, admin.ID); err != nil {
		t.Fatal(err)
	}
	if live() {
		t.Error("an operator is a live admin")
	}
	if _, err := d.Exec(`UPDATE role_bindings SET role = 'admin' WHERE user_id=$1`, admin.ID); err != nil {
		t.Fatal(err)
	}
	if ok, err := d.DisableUser(admin.ID); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if live() {
		t.Error("a disabled admin is live")
	}
}

type activationFixture struct {
	d      *DB
	caller *User
	other  *User
	draft  *IdentityProvider
}

// activationSetup returns a database with an active provider, a draft tested by
// caller at its revision, and a live session of caller and of someone else.
func activationSetup(t *testing.T, suffix string) *activationFixture {
	t.Helper()
	_, d := openScratch(t, suffix)
	caller, err := d.CreateUser(NewUser{Username: "caller"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := d.CreateUser(NewUser{Username: "other"})
	if err != nil {
		t.Fatal(err)
	}
	for i, u := range []*User{caller, other} {
		if _, err := d.CreateSession("sess-"+u.Username, u.ID, time.Now().Add(time.Hour), "", ""); err != nil {
			t.Fatalf("session %d: %v", i, err)
		}
	}
	idInsertProvider(t, d, "okta-old", ProviderActive, "old-secret")
	in := adminSettings()
	in.Issuer = "https://new-idp.example"
	draft, _ := adminSaveDraft(t, d, 0, in, "new-secret")
	if ok, err := d.MarkDraftTested(draft.ID, draft.Revision, caller.ID); !ok || err != nil {
		t.Fatalf("MarkDraftTested = %v, %v", ok, err)
	}
	return &activationFixture{d: d, caller: caller, other: other, draft: draft}
}

func (f *activationFixture) liveSessions(t *testing.T) int {
	t.Helper()
	var n int
	if err := f.d.QueryRow(`SELECT count(*) FROM user_sessions WHERE revoked_at IS NULL`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (f *activationFixture) auditCount(t *testing.T) int {
	t.Helper()
	var n int
	if err := f.d.QueryRow(`SELECT count(*) FROM identity_audit_log WHERE event='identity.activated'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// wantUnchanged checks that a refused activation changed nothing: the old
// provider is still active, the draft still a draft and no audit event written.
func (f *activationFixture) wantUnchanged(t *testing.T) {
	t.Helper()
	if a, err := f.d.GetActiveProvider(); err != nil || a == nil || a.ID != "okta-old" {
		t.Errorf("active provider = %+v, %v; want okta-old still", a, err)
	}
	if got := f.d.GetDraftProviderMust(t); got.ID != f.draft.ID || got.State != ProviderDraft {
		t.Errorf("draft = %+v, want it still a draft", got)
	}
	if n := f.auditCount(t); n != 0 {
		t.Errorf("%d identity.activated events, want none", n)
	}
}

// Activation swaps the providers and writes its audit event in one
// transaction, and revokes no session; a draft that was not tested at its
// revision by the caller changes nothing.
func TestActivateDraft(t *testing.T) {
	t.Run("happy path", func(t *testing.T) {
		f := activationSetup(t, "activate_ok")
		if err := f.d.ActivateDraft(f.draft.Revision, f.caller.ID); err != nil {
			t.Fatalf("ActivateDraft: %v", err)
		}
		a, err := f.d.GetActiveProvider()
		if err != nil || a == nil || a.ID != f.draft.ID || a.Issuer != "https://new-idp.example" || a.ClientSecret != "new-secret" ||
			a.Revision != f.draft.Revision || a.TestedRevision == nil || *a.TestedRevision != a.Revision {
			t.Fatalf("active provider = %+v, %v; want the former draft, tested", a, err)
		}
		var n int
		if err := f.d.QueryRow(`SELECT count(*) FROM identity_providers`).Scan(&n); err != nil || n != 1 {
			t.Errorf("%d providers after activation (%v), want only the new active one", n, err)
		}
		if got := f.liveSessions(t); got != 2 {
			t.Errorf("%d live sessions, want both kept: activation revokes none", got)
		}
		events, err := f.d.ListAudit(0, 10, AuditEventActivated)
		if err != nil || len(events) != 1 {
			t.Fatalf("audit = %+v, %v; want one identity.activated", events, err)
		}
		e := events[0]
		if e.Outcome != AuditSuccess || e.ActorUserID == nil || *e.ActorUserID != f.caller.ID || e.ActorUsername != "caller" ||
			e.Detail["issuer"] != "https://new-idp.example" || e.Detail["client_id"] != "client-1" || e.Detail["revision"] != float64(f.draft.Revision) {
			t.Errorf("audit event = %+v", e)
		}
		if strings.Contains(strings.ToLower(e.ActorUsername+e.Reason+strings.Join(mapKeys(e.Detail), ",")), "secret") {
			t.Errorf("audit event mentions a secret: %+v", e)
		}
		if err := f.d.ActivateDraft(f.draft.Revision, f.caller.ID); !errors.Is(err, ErrNotTested) {
			t.Errorf("a second activation: err = %v, want ErrNotTested (there is no draft)", err)
		}
	})

	t.Run("refused", func(t *testing.T) {
		f := activationSetup(t, "activate_refused")
		for name, c := range map[string]struct {
			revision int64
			caller   int64
		}{
			"another user than the tester": {f.draft.Revision, f.other.ID},
			"a revision ahead":             {f.draft.Revision + 1, f.caller.ID},
			"a revision behind":            {f.draft.Revision - 1, f.caller.ID},
			"no such user":                 {f.draft.Revision, 987654321},
		} {
			if err := f.d.ActivateDraft(c.revision, c.caller); !errors.Is(err, ErrNotTested) {
				t.Errorf("%s: err = %v, want ErrNotTested", name, err)
			}
			f.wantUnchanged(t)
		}
		// An edit after the test un-tests the draft.
		edited := f.draft.Settings()
		edited.AdminGroup = "edited-admins"
		adminSaveDraft(t, f.d, f.draft.Revision, edited, "")
		f.draft = f.d.GetDraftProviderMust(t)
		if err := f.d.ActivateDraft(f.draft.Revision, f.caller.ID); !errors.Is(err, ErrNotTested) {
			t.Errorf("an edited draft: err = %v, want ErrNotTested", err)
		}
		f.wantUnchanged(t)
		// No draft at all.
		if ok, err := f.d.DiscardDraft(); !ok || err != nil {
			t.Fatal(ok, err)
		}
		if err := f.d.ActivateDraft(1, f.caller.ID); !errors.Is(err, ErrNotTested) {
			t.Errorf("no draft: err = %v, want ErrNotTested", err)
		}
		if a, err := f.d.GetActiveProvider(); err != nil || a == nil || a.ID != "okta-old" {
			t.Errorf("active provider = %+v, %v; want okta-old still", a, err)
		}
	})

	t.Run("an audit write that fails undoes the activation", func(t *testing.T) {
		f := activationSetup(t, "activate_audit_fail")
		if _, err := f.d.Exec(`ALTER TABLE identity_audit_log RENAME TO identity_audit_log_x`); err != nil {
			t.Fatal(err)
		}
		err := f.d.ActivateDraft(f.draft.Revision, f.caller.ID)
		if _, e := f.d.Exec(`ALTER TABLE identity_audit_log_x RENAME TO identity_audit_log`); e != nil {
			t.Fatal(e)
		}
		if err == nil || errors.Is(err, ErrNotTested) {
			t.Fatalf("ActivateDraft with a failing audit write: err = %v, want a store error", err)
		}
		f.wantUnchanged(t)
	})
}

func mapKeys(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// Many activations of one tested draft at once end in exactly one active
// provider and one winner.
func TestActivateDraftRace(t *testing.T) {
	f := activationSetup(t, "activate_race")
	const n = 8
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = f.d.ActivateDraft(f.draft.Revision, f.caller.ID)
		}()
	}
	wg.Wait()
	won := 0
	for _, err := range errs {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, ErrNotTested):
			t.Errorf("an activation failed with %v, want success or ErrNotTested", err)
		}
	}
	if won != 1 {
		t.Fatalf("%d activations won, want 1", won)
	}
	var active, other int
	if err := f.d.QueryRow(`SELECT count(*) FILTER (WHERE state='active'), count(*) FILTER (WHERE state<>'active') FROM identity_providers`).Scan(&active, &other); err != nil {
		t.Fatal(err)
	}
	if active != 1 || other != 0 || f.auditCount(t) != 1 {
		t.Errorf("%d active, %d other providers, %d audit events; want 1, 0, 1", active, other, f.auditCount(t))
	}
}

// An edit racing an activation either lands first (the activation fails: the
// draft is untested) or the activation does (the edit fails: the draft is gone).
// Whichever it is, no active provider is left that was not tested at its revision.
func TestActivateDraftRacesAnEdit(t *testing.T) {
	_, d := openScratch(t, "activate_edit_race")
	caller, err := d.CreateUser(NewUser{Username: "caller"})
	if err != nil {
		t.Fatal(err)
	}
	idInsertProvider(t, d, "okta-old", ProviderActive, "old")
	editWon, activationWon := 0, 0
	for round := range 12 {
		if _, err := d.Exec(`DELETE FROM identity_providers WHERE state='draft'`); err != nil {
			t.Fatal(err)
		}
		draft, _ := adminSaveDraft(t, d, 0, adminSettings(), "s")
		if ok, err := d.MarkDraftTested(draft.ID, draft.Revision, caller.ID); !ok || err != nil {
			t.Fatal(ok, err)
		}
		var editErr, activateErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			in := adminSettings()
			in.AdminGroup = "edited"
			_, _, editErr = d.SaveDraft(draft.Revision, in, "")
		}()
		go func() {
			defer wg.Done()
			activateErr = d.ActivateDraft(draft.Revision, caller.ID)
		}()
		wg.Wait()
		if (editErr == nil) == (activateErr == nil) {
			t.Fatalf("round %d: edit err %v, activation err %v; exactly one must win", round, editErr, activateErr)
		}
		a, err := d.GetActiveProvider()
		if err != nil || a == nil {
			t.Fatalf("round %d: no active provider: %v", round, err)
		}
		if activateErr == nil {
			activationWon++
			if !errors.Is(editErr, ErrDraftStale) || a.ID != draft.ID || a.TestedRevision == nil || *a.TestedRevision != a.Revision || a.AdminGroup == "edited" {
				t.Fatalf("round %d: activation won but edit err = %v, active = %+v", round, editErr, a)
			}
			// Put the old provider back for the next round.
			if _, err := d.Exec(`DELETE FROM identity_providers WHERE state='active'`); err != nil {
				t.Fatal(err)
			}
			idInsertProvider(t, d, "okta-old", ProviderActive, "old")
		} else {
			editWon++
			if !errors.Is(activateErr, ErrNotTested) || a.ID != "okta-old" {
				t.Fatalf("round %d: edit won but activation err = %v, active = %+v", round, activateErr, a)
			}
		}
	}
	t.Logf("edit won %d rounds, activation %d", editWon, activationWon)
}

// The stored client secret never follows another issuer or client ID: a draft
// seeded from the active provider, or an update with an empty secret, whose
// issuer or client ID differs from the row the secret came from is
// ErrSecretRequired and writes nothing.
func TestSaveDraftSecretRequired(t *testing.T) {
	_, d := openScratch(t, "draft_secret_required")
	idInsertProvider(t, d, "okta-live", ProviderActive, "live-secret") // issuer https://idp.example, client-1
	moved := func(f func(*ProviderSettings)) ProviderSettings {
		in := adminSettings()
		f(&in)
		return in
	}
	otherIssuer := moved(func(s *ProviderSettings) { s.Issuer = "https://elsewhere.example" })
	otherClient := moved(func(s *ProviderSettings) { s.ClientID = "client-2" })

	for name, in := range map[string]ProviderSettings{"issuer": otherIssuer, "client ID": otherClient} {
		if _, _, err := d.SaveDraft(0, in, ""); !errors.Is(err, ErrSecretRequired) {
			t.Fatalf("seeding with another %s and no secret: err = %v, want ErrSecretRequired", name, err)
		}
		if got, err := d.GetDraftProvider(); err != nil || got != nil {
			t.Fatalf("a refused seed left a draft %+v (%v)", got, err)
		}
	}
	// With a secret entered, the draft has that one, never the active provider's.
	p, _ := adminSaveDraft(t, d, 0, otherIssuer, "entered-secret")
	if p.ClientSecret != "entered-secret" {
		t.Fatalf("draft secret = %q, want the entered one", p.ClientSecret)
	}
	// An update to another issuer or client ID without one is refused whole.
	third := moved(func(s *ProviderSettings) { s.Issuer = otherIssuer.Issuer; s.ClientID = "client-3" })
	for name, in := range map[string]ProviderSettings{"issuer": adminSettings(), "client ID": third} {
		if _, _, err := d.SaveDraft(1, in, ""); !errors.Is(err, ErrSecretRequired) {
			t.Fatalf("updating to another %s with no secret: err = %v, want ErrSecretRequired", name, err)
		}
		if got := d.GetDraftProviderMust(t); got.Revision != 1 || got.Issuer != otherIssuer.Issuer || got.ClientSecret != "entered-secret" {
			t.Fatalf("a refused update changed the draft: %+v", got)
		}
	}
	// The same issuer and client ID keep the secret; a new one replaces it.
	if p, _ := adminSaveDraft(t, d, 1, otherIssuer, ""); p.ClientSecret != "entered-secret" || p.Revision != 2 {
		t.Errorf("unchanged issuer, empty secret: %+v, want the secret kept", p)
	}
	if p, _ := adminSaveDraft(t, d, 2, adminSettings(), "back-again"); p.ClientSecret != "back-again" || p.Issuer != adminSettings().Issuer {
		t.Errorf("issuer changed with a secret: %+v", p)
	}
}

// blockedUntil runs f in a goroutine and reports whether it was still waiting
// after a moment; it then calls release and waits for f to finish.
func blockedUntil(t *testing.T, release func(), f func()) (wasBlocked bool) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
		return false
	case <-time.After(400 * time.Millisecond):
	}
	release()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("the operation never finished after the lock was released")
	}
	return true
}

// Every writer of identity_providers (SaveDraft, DiscardDraft, ActivateDraft)
// takes the table lock first, so it waits for a transaction that holds it.
func TestProviderWritersTakeTheTableLock(t *testing.T) {
	f := activationSetup(t, "provider_table_lock")
	for name, op := range map[string]func(){
		"SaveDraft":     func() { _, _, _ = f.d.SaveDraft(f.draft.Revision, f.draft.Settings(), "") },
		"DiscardDraft":  func() { _, _ = f.d.DiscardDraft() },
		"ActivateDraft": func() { _ = f.d.ActivateDraft(f.draft.Revision+100, f.caller.ID) },
	} {
		holder, err := f.d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := holder.Exec(lockProviders); err != nil {
			t.Fatal(err)
		}
		if !blockedUntil(t, func() { _ = holder.Rollback() }, op) {
			_ = holder.Rollback()
			t.Errorf("%s did not wait for a transaction holding the provider lock", name)
		}
	}
	// A plain read is not blocked by it.
	holder, err := f.d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback() //nolint:errcheck
	if _, err := holder.Exec(lockProviders); err != nil {
		t.Fatal(err)
	}
	if blockedUntil(t, func() {}, func() { _, _ = f.d.GetActiveProvider() }) {
		t.Error("the provider lock blocks plain reads")
	}
}

// A session of a single sign-on sign-in is created only under the active
// provider the callback saw (id and revision), checked in the same transaction
// as the insert: a replaced provider fails it with no row, and a change that is
// mid-way makes it wait, then fail.
func TestCreateSessionUnderProvider(t *testing.T) {
	_, d := openScratch(t, "session_under_provider")
	idInsertProvider(t, d, "okta-live", ProviderActive, "s")
	u, err := d.CreateUser(NewUser{Username: "sso-user"})
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(time.Hour)
	sessions := func() int {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM user_sessions`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if _, err := d.CreateSessionUnderProvider("okta-live", 1, "s-ok", u.ID, exp, "", ""); err != nil || sessions() != 1 {
		t.Fatalf("under the active provider: %v, %d sessions", err, sessions())
	}
	for name, c := range map[string]struct {
		id  string
		rev int64
	}{"another revision": {"okta-live", 2}, "another provider": {"okta-other", 1}} {
		if _, err := d.CreateSessionUnderProvider(c.id, c.rev, "s-"+name, u.ID, exp, "", ""); !errors.Is(err, ErrProviderChanged) {
			t.Errorf("%s: err = %v, want ErrProviderChanged", name, err)
		}
	}
	// A draft of that revision is not the active provider.
	draft, _ := adminSaveDraft(t, d, 0, adminSettings(), "")
	if _, err := d.CreateSessionUnderProvider(draft.ID, 1, "s-draft", u.ID, exp, "", ""); !errors.Is(err, ErrProviderChanged) {
		t.Errorf("draft provider: err = %v, want ErrProviderChanged", err)
	}
	if sessions() != 1 {
		t.Errorf("%d sessions after the refused ones, want 1", sessions())
	}

	// A provider change in flight holds the row; the session waits for it and
	// then sees the new revision.
	u2, err := d.CreateUser(NewUser{Username: "sso-user-2"})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`UPDATE identity_providers SET revision=revision+1 WHERE state=$1`, ProviderActive); err != nil {
		t.Fatal(err)
	}
	var gotErr error
	waited := blockedUntil(t, func() { _ = tx.Commit() }, func() {
		_, gotErr = d.CreateSessionUnderProvider("okta-live", 1, "s-race", u2.ID, exp, "", "")
	})
	if !waited || !errors.Is(gotErr, ErrProviderChanged) {
		t.Errorf("during a provider change: waited %v, err %v; want it to wait and then fail with ErrProviderChanged", waited, gotErr)
	}
}
