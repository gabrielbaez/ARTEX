package db

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// idInsertProvider writes a provider row with its secret sealed, as the code
// that saves a provider does.
func idInsertProvider(t *testing.T, d *DB, id, state, secret string) {
	t.Helper()
	sealed, err := sealSecret(colIdentityClientSecret, secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO identity_providers (id, state, issuer, client_id, client_secret, redirect_url, admin_group)
VALUES ($1, $2, 'https://idp.example', 'client-1', $3, 'https://artex.example/api/auth/oidc/callback', 'artex-admins')`,
		id, state, sealed); err != nil {
		t.Fatalf("insert provider %s: %v", id, err)
	}
}

// idIssuer is the issuer the provisioning tests sign users in at: the ID
// token's iss, which user_identities.provider_id holds.
const idIssuer = "https://idp.example"

func idProvision(t *testing.T, d *DB, sub string, c OIDCClaims, roles ...string) *User {
	t.Helper()
	u, err := d.ProvisionOIDCUser(idIssuer, sub, c, roles)
	if err != nil {
		t.Fatalf("ProvisionOIDCUser(%q): %v", sub, err)
	}
	return u
}

// idRoles lists the user's bindings as "role/source", or "role/source/company".
func idRoles(t *testing.T, d *DB, userID int64) []string {
	t.Helper()
	bindings, err := d.ListRoles(userID)
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, b := range bindings {
		s := b.Role + "/" + b.Source
		if b.CompanyID != nil {
			s += fmt.Sprintf("/%d", *b.CompanyID)
		}
		out = append(out, s)
	}
	return out
}

func idWantRoles(t *testing.T, d *DB, userID int64, want ...string) {
	t.Helper()
	if got := idRoles(t, d, userID); !slices.Equal(got, want) {
		t.Fatalf("roles of user %d = %v, want %v", userID, got, want)
	}
}

// The migrations seed ARTEX with local admin, operator and approver bindings,
// keep the provider and binding rules in the database, and run again over
// existing tables without changing them.
func TestIdentityMigration(t *testing.T) {
	dsn, d := openScratch(t, "identity_mig")
	artex := mustBreakGlass(t, d)
	idWantRoles(t, d, artex.ID, "admin/local", "operator/local", "approver/local")

	t.Run("one provider per state", func(t *testing.T) {
		idInsertProvider(t, d, "okta-live", ProviderActive, "s")
		idInsertProvider(t, d, "okta-draft", ProviderDraft, "s")
		for _, state := range []string{ProviderActive, ProviderDraft} {
			_, err := d.Exec(`INSERT INTO identity_providers (id, state) VALUES ($1, $2)`, "second-"+state, state)
			if !userUniqueViolation(err, "uq_identity_providers_"+state) {
				t.Errorf("a second %s provider: err = %v, want the unique index to refuse it", state, err)
			}
		}
		_, err := d.Exec(`INSERT INTO identity_providers (id, state) VALUES ('retired', 'retired')`)
		if !userCheckViolation(err, "identity_providers_state_valid") {
			t.Errorf("an unknown state: err = %v, want identity_providers_state_valid", err)
		}
		p, err := d.GetActiveProvider()
		if err != nil || p == nil || p.ID != "okta-live" {
			t.Fatalf("GetActiveProvider = %+v, %v; want okta-live", p, err)
		}
		if p.GroupsClaim != "groups" || p.SessionTTLSeconds != 28800 || p.IdleTTLSeconds != 3600 || p.Revision != 1 ||
			p.Scopes != "openid profile email" || p.TestedRevision != nil || p.TestedByUserID != nil || p.AdminGroup != "artex-admins" ||
			p.OperatorGroup != "" || p.ApproverGroup != "" {
			t.Errorf("provider defaults = %+v", p)
		}
	})

	t.Run("role bindings", func(t *testing.T) {
		_, err := d.Exec(`INSERT INTO role_bindings (user_id, role, source) VALUES ($1, 'root', 'local')`, artex.ID)
		if !userCheckViolation(err, "role_bindings_role_valid") {
			t.Errorf("an unknown role: err = %v, want role_bindings_role_valid", err)
		}
		_, err = d.Exec(`INSERT INTO role_bindings (user_id, role, source) VALUES ($1, 'admin', 'saml')`, artex.ID)
		if !userCheckViolation(err, "role_bindings_source_valid") {
			t.Errorf("an unknown source: err = %v, want role_bindings_source_valid", err)
		}
		// A global binding is unique per user, role and source although NULL
		// never equals NULL.
		_, err = d.Exec(`INSERT INTO role_bindings (user_id, role, company_id, source) VALUES ($1, 'admin', NULL, 'local')`, artex.ID)
		if !userUniqueViolation(err, "uq_role_bindings_scope") {
			t.Errorf("a second global binding: err = %v, want uq_role_bindings_scope", err)
		}
		var companyID int64
		if err := d.QueryRow(`INSERT INTO companies (name, nkey) VALUES ('Acme', 'acme-identity') RETURNING id`).Scan(&companyID); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO role_bindings (user_id, role, company_id, source) VALUES ($1, 'admin', $2, 'local')`, artex.ID, companyID); err != nil {
			t.Errorf("a company-scoped binding next to the global one: %v", err)
		}
		if _, err := d.Exec(`DELETE FROM companies WHERE id=$1`, companyID); err != nil {
			t.Fatal(err)
		}
		idWantRoles(t, d, artex.ID, "admin/local", "operator/local", "approver/local")
	})

	t.Run("every CHECK constraint is named", func(t *testing.T) {
		rows, err := d.Query(`SELECT conname FROM pg_constraint
WHERE contype='c' AND conrelid IN ('identity_providers'::regclass, 'role_bindings'::regclass) ORDER BY conname`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var names []string
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				t.Fatal(err)
			}
			names = append(names, n)
		}
		want := []string{
			"identity_providers_groups_claim_nonblank", "identity_providers_id_nonblank", "identity_providers_idle_ttl_positive",
			"identity_providers_revision_positive", "identity_providers_session_ttl_positive", "identity_providers_state_valid",
			"role_bindings_role_valid", "role_bindings_source_valid",
		}
		if !slices.Equal(names, want) {
			t.Errorf("CHECK constraints = %v, want %v", names, want)
		}
	})

	t.Run("running it again changes nothing", func(t *testing.T) {
		// The seed is not written twice, and the providers stay.
		d := rerunUsersMigration(t, d, dsn)
		idWantRoles(t, d, mustBreakGlass(t, d).ID, "admin/local", "operator/local", "approver/local")
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM identity_providers`).Scan(&n); err != nil || n != 2 {
			t.Fatalf("providers after the rerun = %d, %v; want 2", n, err)
		}
	})
}

// A deleted user takes its bindings with it, and a deleted tester only clears
// the link on the provider.
func TestIdentityForeignKeys(t *testing.T) {
	_, d := openScratch(t, "identity_fk")
	u := idProvision(t, d, "sub-fk", OIDCClaims{PreferredUsername: "tester"}, RoleOperator)
	idInsertProvider(t, d, "okta", ProviderActive, "s")
	if _, err := d.Exec(`UPDATE identity_providers SET tested_by_user_id=$1, tested_revision=1`, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM users WHERE id=$1`, u.ID); err != nil {
		t.Fatal(err)
	}
	var bindings int
	if err := d.QueryRow(`SELECT count(*) FROM role_bindings WHERE user_id=$1`, u.ID).Scan(&bindings); err != nil || bindings != 0 {
		t.Fatalf("bindings of the deleted user = %d, %v; want 0", bindings, err)
	}
	p, err := d.GetActiveProvider()
	if err != nil || p == nil || p.TestedByUserID != nil || p.TestedRevision == nil || *p.TestedRevision != 1 {
		t.Fatalf("provider after its tester was deleted = %+v, %v", p, err)
	}
}

func TestGetActiveProvider(t *testing.T) {
	_, d := openScratch(t, "identity_active")
	if p, err := d.GetActiveProvider(); err != nil || p != nil {
		t.Fatalf("no provider: GetActiveProvider = %+v, %v; want nil", p, err)
	}
	if on, err := d.HasActiveProvider(); err != nil || on {
		t.Fatalf("no provider: HasActiveProvider = %v, %v; want false", on, err)
	}
	idInsertProvider(t, d, "okta-draft", ProviderDraft, "draft-secret")
	if p, err := d.GetActiveProvider(); err != nil || p != nil {
		t.Fatalf("draft only: GetActiveProvider = %+v, %v; want nil", p, err)
	}
	if on, err := d.HasActiveProvider(); err != nil || on {
		t.Fatalf("draft only: HasActiveProvider = %v, %v; want false", on, err)
	}
	idInsertProvider(t, d, "okta", ProviderActive, "live-secret")
	p, err := d.GetActiveProvider()
	if err != nil || p == nil || p.ID != "okta" || p.ClientSecret != "live-secret" || p.GroupFor(RoleAdmin) != "artex-admins" || p.GroupFor("root") != "" {
		t.Fatalf("active: GetActiveProvider = %+v, %v", p, err)
	}
	if on, err := d.HasActiveProvider(); err != nil || !on {
		t.Fatalf("active: HasActiveProvider = %v, %v; want true", on, err)
	}

	// A secret sealed for another column, as a ciphertext moved between rows
	// would be, is an error and never passes through as text. HasActiveProvider
	// still says SSO is on, so a broken secret cannot reopen the password login.
	other, err := sealSecret(colLLMKey, "stolen")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE identity_providers SET client_secret=$1 WHERE id='okta'`, other); err != nil {
		t.Fatal(err)
	}
	if p, err := d.GetActiveProvider(); err == nil || p != nil || strings.Contains(err.Error(), "stolen") {
		t.Fatalf("a secret sealed for another column: GetActiveProvider = %+v, %v; want an error", p, err)
	}
	if on, err := d.HasActiveProvider(); err != nil || !on {
		t.Fatalf("a secret that cannot be opened: HasActiveProvider = %v, %v; want true", on, err)
	}
}

// The client secret is in secretColumns: the startup backfill seals a row
// written in clear, the sealed value reads back, and -rotate-secrets
// re-encrypts it under the new key.
func TestIdentityClientSecretSealed(t *testing.T) {
	prevBox, prevTrace := activeSecretBox.Load(), trafficTraceKey.Load()
	t.Cleanup(func() {
		activeSecretBox.Store(prevBox)
		trafficTraceKey.Store(prevTrace)
	})
	_, d := openScratch(t, "identity_secret")
	const secret = "okta-client-secret-plain"
	if _, err := d.Exec(`INSERT INTO identity_providers (id, state, client_secret) VALUES ('okta', 'active', $1)`, secret); err != nil {
		t.Fatal(err)
	}
	stored := func() string {
		t.Helper()
		var v string
		if err := d.QueryRow(`SELECT client_secret FROM identity_providers WHERE id='okta'`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	readsBack := func(when string) {
		t.Helper()
		if p, err := d.GetActiveProvider(); err != nil || p == nil || p.ClientSecret != secret {
			t.Fatalf("%s: GetActiveProvider = %+v, %v; want the secret back", when, p, err)
		}
	}
	readsBack("a row written in clear passes through until the backfill")

	keyA, keyB := make([]byte, 32), make([]byte, 32)
	for _, k := range [][]byte{keyA, keyB} {
		if _, err := rand.Read(k); err != nil {
			t.Fatal(err)
		}
	}
	keyDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(keyDir, "secret.key"), []byte(base64.StdEncoding.EncodeToString(keyA)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_SECRET_KEY", "")
	if err := d.InitSecrets(keyDir); err != nil {
		t.Fatal(err)
	}
	sealed := stored()
	if !strings.HasPrefix(sealed, secretPrefix) || strings.Contains(sealed, secret) {
		t.Fatalf("stored client_secret = %q, want it sealed", sealed)
	}
	readsBack("after the backfill")

	if _, _, err := d.RotateSecretKey(context.Background(), keyA, keyB, false); err != nil {
		t.Fatal(err)
	}
	if rotated := stored(); !strings.HasPrefix(rotated, secretPrefix) || rotated == sealed || strings.Contains(rotated, secret) {
		t.Fatalf("client_secret after rotation = %q, want a new ciphertext", rotated)
	}
	readsBack("after the rotation")
}

func TestOIDCUsernameDerivation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		claims OIDCClaims
		sub    string
		want   string
	}{
		{"preferred username", OIDCClaims{PreferredUsername: "alice", Email: "a@x.example"}, "00u1", "alice"},
		{"kept as typed, case and all", OIDCClaims{PreferredUsername: "Alice.Smith@corp.example"}, "00u1", "Alice.Smith@corp.example"},
		{"decomposed accents become NFC", OIDCClaims{PreferredUsername: "Amélie"}, "00u1", "Amélie"},
		{"email local part", OIDCClaims{Email: "bob.jones@corp.example"}, "00u1", "bob.jones"},
		{"the local part is before the last at-sign", OIDCClaims{Email: "a@b@corp.example"}, "00u1", "a@b"},
		{"subject when no claim", OIDCClaims{}, "00u1abc", "00u1abc"},
		{"blank preferred username falls through", OIDCClaims{PreferredUsername: " \t ", Email: "carol@x.example"}, "00u1", "carol"},
		{"control characters are dropped", OIDCClaims{PreferredUsername: "al\x00ic\x07e"}, "00u1", "alice"},
		{"right-to-left override is dropped", OIDCClaims{PreferredUsername: "admin‮evil"}, "00u1", "adminevil"},
		{"zero-width characters are dropped", OIDCClaims{PreferredUsername: "ali​ce"}, "00u1", "alice"},
		{"only invalid characters falls through", OIDCClaims{PreferredUsername: "\x00‮", Email: "dave@x.example"}, "00u1", "dave"},
		{"white space runs are one space", OIDCClaims{PreferredUsername: "  Eve   Adams "}, "00u1", "Eve Adams"},
		{"invalid UTF-8 is dropped", OIDCClaims{PreferredUsername: "fr\xffank"}, "00u1", "frank"},
		{"email without a local part", OIDCClaims{Email: "@corp.example"}, "00u1", "00u1"},
		{"email without an at-sign", OIDCClaims{Email: "not-an-email"}, "00u1", "00u1"},
		{"nothing usable at all", OIDCClaims{PreferredUsername: "\x00"}, "\x01", "user"},
		{"too long is cut to the limit", OIDCClaims{PreferredUsername: strings.Repeat("é", 300)}, "00u1", strings.Repeat("é", UsernameMaxChars)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := oidcUsername(tc.claims, tc.sub)
			if got != tc.want {
				t.Errorf("oidcUsername = %q, want %q", got, tc.want)
			}
			if err := validUsername(got); err != nil {
				t.Errorf("%q is not a valid username: %v", got, err)
			}
		})
	}
}

func TestOIDCUsernameForms(t *testing.T) {
	long := strings.Repeat("x", UsernameMaxChars)
	seen := map[string]bool{}
	for attempt := 0; ; attempt++ {
		name, ok := oidcUsernameForm(long, idIssuer, "sub-1", attempt)
		if !ok {
			if attempt < 20 {
				t.Fatalf("only %d forms before the hash is used up", attempt)
			}
			break
		}
		if err := validUsername(name); err != nil || utf8.RuneCountInString(name) > UsernameMaxChars {
			t.Fatalf("form %d = %q: %v", attempt, name, err)
		}
		if seen[name] {
			t.Fatalf("form %d repeats %q", attempt, name)
		}
		seen[name] = true
		if again, _ := oidcUsernameForm(long, idIssuer, "sub-1", attempt); again != name {
			t.Fatalf("form %d is not deterministic: %q then %q", attempt, name, again)
		}
	}
	one, _ := oidcUsernameForm("carol", idIssuer, "sub-1", 1)
	two, _ := oidcUsernameForm("carol", idIssuer, "sub-2", 1)
	if one == two {
		t.Fatalf("two identities got the same username %q", one)
	}
	for _, name := range []string{"ARTEX", "artex", "ArTeX", "ＡＲＴＥＸ"} {
		if !isReservedUsername(name) {
			t.Errorf("%q is not reserved", name)
		}
	}
	for _, name := range []string{"artex-1a2b3c", "artexx", "xartex", ""} {
		if isReservedUsername(name) {
			t.Errorf("%q is reserved", name)
		}
	}
}

func TestProvisionOIDCUserCreatesAndSyncs(t *testing.T) {
	_, d := openScratch(t, "identity_prov")
	u := idProvision(t, d, "00u-alice", OIDCClaims{PreferredUsername: "alice", Email: "alice@corp.example", Name: "Alice A."}, RoleAdmin, RoleOperator)
	if u.Username != "alice" || u.DisplayName != "Alice A." || u.Source != UserSourceOIDC || u.IsBreakGlass ||
		u.PasswordHash != "" || u.DisabledAt != nil || u.LastLoginAt == nil || u.Email == nil || *u.Email != "alice@corp.example" {
		t.Fatalf("new user = %+v", u)
	}
	linked, err := d.GetUserByIdentity(idIssuer, "00u-alice")
	if err != nil || linked == nil || linked.ID != u.ID {
		t.Fatalf("GetUserByIdentity = %+v, %v; want user %d", linked, err, u.ID)
	}
	idWantRoles(t, d, u.ID, "admin/oidc", "operator/oidc")

	// The next sign-in finds the same user and syncs what the provider says.
	if _, err := d.Exec(`UPDATE users SET last_login_at=now() - interval '1 day' WHERE id=$1`, u.ID); err != nil {
		t.Fatal(err)
	}
	again := idProvision(t, d, "00u-alice", OIDCClaims{PreferredUsername: "alice-renamed", Email: "alice.new@corp.example", Name: "Alice Adams"}, RoleApprover)
	if again.ID != u.ID || again.Username != "alice" || again.DisplayName != "Alice Adams" ||
		again.Email == nil || *again.Email != "alice.new@corp.example" || !again.LastLoginAt.After(*u.LastLoginAt) {
		t.Fatalf("second sign-in = %+v, want user %d with the synced profile", again, u.ID)
	}
	idWantRoles(t, d, u.ID, "approver/oidc")

	// No name, no email: the display name stays, the email is cleared.
	bare := idProvision(t, d, "00u-alice", OIDCClaims{}, RoleApprover)
	if bare.DisplayName != "Alice Adams" || bare.Email != nil {
		t.Fatalf("sign-in without profile claims = %+v", bare)
	}
	if n := countUsers(t, d); n != 2 { // ARTEX and alice
		t.Fatalf("users = %d, want 2", n)
	}

	// A new user without a name claim shows its username.
	noName := idProvision(t, d, "00u-erin", OIDCClaims{PreferredUsername: "erin"}, RoleApprover)
	if noName.DisplayName != "erin" {
		t.Fatalf("display name = %q, want the username", noName.DisplayName)
	}
}

func TestProvisionOIDCUserValidation(t *testing.T) {
	_, d := openScratch(t, "identity_valid")
	for name, call := range map[string]func() error{
		"no issuer": func() error { _, err := d.ProvisionOIDCUser("", "s", OIDCClaims{}, []string{RoleAdmin}); return err },
		"no subject": func() error {
			_, err := d.ProvisionOIDCUser(idIssuer, "", OIDCClaims{}, []string{RoleAdmin})
			return err
		},
		"no role": func() error { _, err := d.ProvisionOIDCUser(idIssuer, "s", OIDCClaims{}, nil); return err },
		"unknown role": func() error {
			_, err := d.ProvisionOIDCUser(idIssuer, "s", OIDCClaims{PreferredUsername: "mallory"}, []string{RoleAdmin, "root"})
			return err
		},
	} {
		if err := call(); !errors.Is(err, ErrUserInvalid) {
			t.Errorf("%s: err = %v, want ErrUserInvalid", name, err)
		}
	}
	// The refused sign-in left nothing behind, not even the user row.
	var users, identities int
	if err := d.QueryRow(`SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM user_identities)`).Scan(&users, &identities); err != nil {
		t.Fatal(err)
	}
	if users != 1 || identities != 0 {
		t.Fatalf("users = %d, identities = %d after refused sign-ins; want 1 (ARTEX) and 0", users, identities)
	}
}

// A provider's email or username never selects a user: only the pair
// (provider, subject) does.
func TestProvisionOIDCUserNeverLinksByEmailOrUsername(t *testing.T) {
	_, d := openScratch(t, "identity_nolink")
	email := "boss@corp.example"
	boss, err := d.CreateUser(NewUser{Username: "boss", DisplayName: "The Boss", Email: &email, PasswordHash: "hash"})
	if err != nil {
		t.Fatal(err)
	}
	idWantRoles(t, d, boss.ID)

	// Same email and same username as the local account, a different subject.
	imp := idProvision(t, d, "00u-imposter", OIDCClaims{PreferredUsername: "boss", Email: email, Name: "The Boss"}, RoleAdmin)
	if imp.ID == boss.ID || imp.Source != UserSourceOIDC || imp.PasswordHash != "" || strings.EqualFold(imp.Username, "boss") {
		t.Fatalf("a provider account named like a local user = %+v; want a new user with another username", imp)
	}
	idWantRoles(t, d, boss.ID)
	got, err := d.GetUserByUsername("boss")
	if err != nil || got.ID != boss.ID || got.PasswordHash != "hash" || got.Source != UserSourceLocal || got.DisplayName != "The Boss" {
		t.Fatalf("the local user changed: %+v, %v", got, err)
	}

	// Two subjects with one email are two users, and the same subject at
	// another provider is a third.
	a := idProvision(t, d, "00u-a", OIDCClaims{Email: "shared@corp.example"}, RoleApprover)
	b := idProvision(t, d, "00u-b", OIDCClaims{Email: "shared@corp.example"}, RoleApprover)
	other, err := d.ProvisionOIDCUser("another-idp", "00u-a", OIDCClaims{Email: "shared@corp.example"}, []string{RoleApprover})
	if err != nil {
		t.Fatal(err)
	}
	if a.ID == b.ID || a.ID == other.ID || b.ID == other.ID {
		t.Fatalf("users %d, %d, %d: want three distinct users", a.ID, b.ID, other.ID)
	}
	names := map[string]bool{a.Username: true, b.Username: true, other.Username: true}
	if len(names) != 3 {
		t.Fatalf("usernames %q %q %q are not distinct", a.Username, b.Username, other.Username)
	}
}

func TestProvisionOIDCUsernameCollisions(t *testing.T) {
	_, d := openScratch(t, "identity_names")
	// Nothing provisioned from a provider ever takes the break-glass name.
	for i, preferred := range []string{"ARTEX", "artex", "ＡＲＴＥＸ", " ArTeX "} {
		u := idProvision(t, d, fmt.Sprintf("00u-artex-%d", i), OIDCClaims{PreferredUsername: preferred}, RoleAdmin)
		if isReservedUsername(u.Username) || validUsername(u.Username) != nil || u.IsBreakGlass || !strings.Contains(u.Username, "-") {
			t.Errorf("preferred username %q became %q", preferred, u.Username)
		}
	}
	artex := mustBreakGlass(t, d)
	idWantRoles(t, d, artex.ID, "admin/local", "operator/local", "approver/local")

	// Equal names get a suffix that depends on the identity, in any letter case.
	first := idProvision(t, d, "00u-c1", OIDCClaims{PreferredUsername: "Carol"}, RoleApprover)
	second := idProvision(t, d, "00u-c2", OIDCClaims{PreferredUsername: "carol"}, RoleApprover)
	third := idProvision(t, d, "00u-c3", OIDCClaims{PreferredUsername: "CAROL"}, RoleApprover)
	want2, _ := oidcUsernameForm("carol", idIssuer, "00u-c2", 1)
	want3, _ := oidcUsernameForm("CAROL", idIssuer, "00u-c3", 1)
	if first.Username != "Carol" || second.Username != want2 || third.Username != want3 {
		t.Fatalf("usernames = %q %q %q, want Carol %q %q", first.Username, second.Username, third.Username, want2, want3)
	}

	// A taken suffixed name moves on to a longer one, deterministically.
	taken, _ := oidcUsernameForm("dave", idIssuer, "00u-d2", 1)
	if _, err := d.CreateUser(NewUser{Username: "dave"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateUser(NewUser{Username: taken}); err != nil {
		t.Fatal(err)
	}
	dave := idProvision(t, d, "00u-d2", OIDCClaims{PreferredUsername: "dave"}, RoleApprover)
	if want, _ := oidcUsernameForm("dave", idIssuer, "00u-d2", 2); dave.Username != want {
		t.Fatalf("username = %q, want %q", dave.Username, want)
	}

	// A name at the length limit stays within it once suffixed.
	long := strings.Repeat("y", UsernameMaxChars)
	idProvision(t, d, "00u-l1", OIDCClaims{PreferredUsername: long}, RoleApprover)
	l2 := idProvision(t, d, "00u-l2", OIDCClaims{PreferredUsername: long}, RoleApprover)
	if utf8.RuneCountInString(l2.Username) != UsernameMaxChars || !strings.HasPrefix(l2.Username, "yyy") || l2.Username == long {
		t.Fatalf("suffixed long username = %q", l2.Username)
	}
}

// Many first sign-ins of one identity at once create one user and no error.
func TestProvisionOIDCUserConcurrentFirstLogin(t *testing.T) {
	_, d := openScratch(t, "identity_race")
	const n = 12
	start := make(chan struct{})
	ids := make([]int64, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			u, err := d.ProvisionOIDCUser(idIssuer, "00u-race", OIDCClaims{PreferredUsername: "racer", Email: "racer@corp.example", Name: "Racer"}, []string{RoleOperator})
			if err == nil {
				ids[i] = u.ID
			}
			errs[i] = err
		}()
	}
	close(start)
	wg.Wait()
	for i := range n {
		if errs[i] != nil {
			t.Fatalf("sign-in %d: %v", i, errs[i])
		}
		if ids[i] != ids[0] {
			t.Fatalf("sign-ins returned users %v, want one", ids)
		}
	}
	var users, identities int
	if err := d.QueryRow(`SELECT (SELECT count(*) FROM users WHERE source='oidc'), (SELECT count(*) FROM user_identities)`).Scan(&users, &identities); err != nil {
		t.Fatal(err)
	}
	if users != 1 || identities != 1 {
		t.Fatalf("oidc users = %d, identities = %d; want 1 and 1", users, identities)
	}
	idWantRoles(t, d, ids[0], "operator/oidc")
	if u, err := d.GetUserByID(ids[0]); err != nil || u.Username != "racer" {
		t.Fatalf("user = %+v, %v; want the unsuffixed username", u, err)
	}
}

// Different identities that want one username at once all succeed with
// different usernames.
func TestProvisionOIDCUserConcurrentSameUsername(t *testing.T) {
	_, d := openScratch(t, "identity_race_names")
	const n = 8
	start := make(chan struct{})
	users := make([]*User, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			users[i], errs[i] = d.ProvisionOIDCUser(idIssuer, fmt.Sprintf("00u-%d", i), OIDCClaims{PreferredUsername: "sam"}, []string{RoleApprover})
		}()
	}
	close(start)
	wg.Wait()
	names := map[string]bool{}
	for i := range n {
		if errs[i] != nil {
			t.Fatalf("sign-in %d: %v", i, errs[i])
		}
		names[strings.ToLower(users[i].Username)] = true
	}
	if len(names) != n {
		t.Fatalf("usernames = %v, want %d distinct", names, n)
	}
}

// A user an operator disabled is handed back as found and nothing changes.
func TestProvisionOIDCUserDisabledSurvivesLogin(t *testing.T) {
	_, d := openScratch(t, "identity_disabled")
	u := idProvision(t, d, "00u-frank", OIDCClaims{PreferredUsername: "frank", Email: "frank@corp.example", Name: "Frank"}, RoleAdmin)
	if ok, err := d.DisableUser(u.ID); err != nil || !ok {
		t.Fatalf("DisableUser = %v, %v", ok, err)
	}
	before, err := d.GetUserByID(u.ID)
	if err != nil || before.DisabledAt == nil {
		t.Fatalf("disabled user = %+v, %v", before, err)
	}
	for range 2 {
		got := idProvision(t, d, "00u-frank", OIDCClaims{PreferredUsername: "frank2", Email: "other@corp.example", Name: "Someone Else"}, RoleApprover)
		if got.ID != u.ID || got.DisabledAt == nil {
			t.Fatalf("sign-in of a disabled user = %+v, want it returned disabled", got)
		}
	}
	after, err := d.GetUserByID(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.DisabledAt == nil || !after.DisabledAt.Equal(*before.DisabledAt) || after.DisplayName != "Frank" ||
		after.Email == nil || *after.Email != "frank@corp.example" ||
		!after.UpdatedAt.Equal(before.UpdatedAt) || !after.LastLoginAt.Equal(*before.LastLoginAt) {
		t.Fatalf("the user changed: before %+v, after %+v", before, after)
	}
	idWantRoles(t, d, u.ID, "admin/oidc")
}

func TestReplaceOIDCRolesKeepsLocalBindings(t *testing.T) {
	_, d := openScratch(t, "identity_roles")
	u := idProvision(t, d, "00u-gina", OIDCClaims{PreferredUsername: "gina"}, RoleAdmin, RoleApprover)
	var companyID int64
	if err := d.QueryRow(`INSERT INTO companies (name, nkey) VALUES ('Acme', 'acme-roles') RETURNING id`).Scan(&companyID); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO role_bindings (user_id, role, company_id, source) VALUES ($1, 'operator', NULL, 'local')`,
		`INSERT INTO role_bindings (user_id, role, company_id, source) VALUES ($1, 'approver', ` + fmt.Sprint(companyID) + `, 'oidc')`,
		`INSERT INTO role_bindings (user_id, role, company_id, source) VALUES ($1, 'admin', ` + fmt.Sprint(companyID) + `, 'local')`,
	} {
		if _, err := d.Exec(q, u.ID); err != nil {
			t.Fatal(err)
		}
	}
	scoped := fmt.Sprintf("/%d", companyID)
	idWantRoles(t, d, u.ID, "admin/oidc", "admin/local"+scoped, "operator/local", "approver/oidc", "approver/oidc"+scoped)

	// Every 'oidc' binding goes, the scoped one too, and the 'local' ones stay.
	idProvision(t, d, "00u-gina", OIDCClaims{PreferredUsername: "gina"}, RoleOperator, RoleOperator)
	idWantRoles(t, d, u.ID, "admin/local"+scoped, "operator/local", "operator/oidc")

	// The roles are written in the order of RoleOrder whatever order they come in.
	idProvision(t, d, "00u-gina", OIDCClaims{PreferredUsername: "gina"}, RoleApprover, RoleAdmin)
	idWantRoles(t, d, u.ID, "admin/oidc", "admin/local"+scoped, "operator/local", "approver/oidc")

	// Losing every group removes the 'oidc' bindings and nothing else.
	// The user's sessions end with the roles, in the same transaction.
	for _, id := range []string{"sess-gina-1", "sess-gina-2"} {
		if _, err := d.CreateSession(id, u.ID, time.Now().Add(time.Hour), "ua", "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := d.DropOIDCRoles(idIssuer, "00u-gina"); err != nil || got != u.ID {
		t.Fatalf("DropOIDCRoles = %d, %v; want user %d", got, err, u.ID)
	}
	idWantRoles(t, d, u.ID, "admin/local"+scoped, "operator/local")
	for _, id := range []string{"sess-gina-1", "sess-gina-2"} {
		if s, err := d.GetSession(id); err != nil || s == nil || s.RevokedAt == nil {
			t.Errorf("session %s after losing every group = %+v, %v; want revoked", id, s, err)
		}
	}
	// An identity that is not linked, or linked at another issuer, is left alone.
	if _, err := d.CreateSession("sess-gina-3", u.ID, time.Now().Add(time.Hour), "ua", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{idIssuer, "00u-nobody"}, {"another-idp", "00u-gina"}} {
		if got, err := d.DropOIDCRoles(c[0], c[1]); err != nil || got != 0 {
			t.Fatalf("DropOIDCRoles(%q, %q) = %d, %v; want 0 and nothing done", c[0], c[1], got, err)
		}
	}
	if s, _ := d.GetSession("sess-gina-3"); s == nil || s.RevokedAt != nil {
		t.Errorf("a session of a user whose identity was not dropped = %+v, want live", s)
	}
	idWantRoles(t, d, u.ID, "admin/local"+scoped, "operator/local")
}

// A role set that is refused, or a transaction that is rolled back, leaves the
// bindings as they were.
func TestReplaceOIDCRolesRefusalsAndRollback(t *testing.T) {
	_, d := openScratch(t, "identity_atomic")
	u := idProvision(t, d, "00u-hank", OIDCClaims{PreferredUsername: "hank"}, RoleAdmin)
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := d.ReplaceOIDCRoles(tx, u.ID, []string{RoleOperator, "root"}); !errors.Is(err, ErrUserInvalid) {
		t.Fatalf("unknown role: err = %v, want ErrUserInvalid", err)
	}
	if err := d.ReplaceOIDCRoles(tx, u.ID+1000, []string{RoleOperator}); !errors.Is(err, ErrUserInvalid) {
		t.Fatalf("unknown user: err = %v, want ErrUserInvalid", err)
	}
	if err := d.ReplaceOIDCRoles(tx, u.ID, []string{RoleApprover}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	idWantRoles(t, d, u.ID, "admin/oidc")
}

// Users are linked by the issuer the ID token names and the subject, not by a
// provider row: the same subject at another issuer is another user, and the
// same issuer finds its user whichever provider row is configured.
func TestProvisionOIDCUserIsKeyedByIssuer(t *testing.T) {
	_, d := openScratch(t, "identity_issuer")
	first := idProvision(t, d, "00u-same", OIDCClaims{PreferredUsername: "erin"}, RoleAdmin)
	other, err := d.ProvisionOIDCUser("https://other-idp.example", "00u-same", OIDCClaims{PreferredUsername: "erin"}, []string{RoleAdmin})
	if err != nil || other.ID == first.ID {
		t.Fatalf("the same subject at another issuer = %+v, %v; want a new user", other, err)
	}
	// A provider row that is replaced does not change who its users are.
	idInsertProvider(t, d, "okta-draft", ProviderDraft, "s")
	if _, err := d.Exec(`UPDATE identity_providers SET state='active' WHERE id='okta-draft'`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM identity_providers`); err != nil {
		t.Fatal(err)
	}
	idInsertProvider(t, d, "okta-recreated", ProviderActive, "s")
	if again := idProvision(t, d, "00u-same", OIDCClaims{PreferredUsername: "erin"}, RoleAdmin); again.ID != first.ID {
		t.Fatalf("after the provider row was recreated: user %d, want %d", again.ID, first.ID)
	}
}
