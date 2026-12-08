//go:build unix

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

const resetScript = "../../reset-password.sh"

// ssoGuardSQL returns the guard reset-password.sh sends to psql before it
// writes anything, as plain SQL (the script escapes the dollar signs for its
// here-document).
func ssoGuardSQL(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(resetScript)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	begin := strings.Index(text, "-- BEGIN SSO GUARD")
	end := strings.Index(text, "-- END SSO GUARD")
	if begin < 0 || end < begin {
		t.Fatal("reset-password.sh has no SSO guard")
	}
	return strings.ReplaceAll(text[begin:end], `\$`, `$`)
}

// The guard raises while an identity provider is active and passes otherwise.
// It runs against the real schema, in a transaction that is rolled back.
func TestResetPasswordGuardSQL(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	tx, err := pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // the whole point
	guard := ssoGuardSQL(t)

	if _, err := tx.Exec(`DELETE FROM identity_providers`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(guard); err != nil {
		t.Fatalf("guard with no provider: %v", err)
	}
	if _, err := tx.Exec(`INSERT INTO identity_providers (id, state, issuer, client_id, redirect_url, admin_group)
VALUES ('draft-only', 'draft', 'https://idp.example', 'c', 'https://artex.example/api/auth/oidc/callback', 'g')`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(guard); err != nil {
		t.Fatalf("guard with only a draft: %v", err)
	}
	if _, err := tx.Exec(`INSERT INTO identity_providers (id, state, issuer, client_id, redirect_url, admin_group)
VALUES ('live', 'active', 'https://idp.example', 'c', 'https://artex.example/api/auth/oidc/callback', 'g')`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(guard); err == nil || !strings.Contains(err.Error(), "artex-sso-active") {
		t.Fatalf("guard with an active provider: err = %v, want artex-sso-active", err)
	}
}

// runReset runs reset-password.sh (local mode, no prompts) with a psql stub
// that saves its input and answers with stderr and exit code. It returns the
// script's combined output, whether it succeeded, and what it sent to psql.
func runReset(t *testing.T, stubStderr string, stubExit int) (out string, ok bool, sql string) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	dir := t.TempDir()
	sqlFile := filepath.Join(dir, "sql.txt")
	stub := "#!/bin/sh\ncat > '" + sqlFile + "'\nprintf '%s\\n' '" + stubStderr + "' >&2\nexit " + string(rune('0'+stubExit)) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "psql"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs(resetScript)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", script, "-m", "local", "--dsn", "postgres://stub@localhost/artex", "-p", "a-long-enough-password-1", "-y")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	b, err := cmd.CombinedOutput()
	sent, _ := os.ReadFile(sqlFile)
	return string(b), err == nil, string(sent)
}

// While single sign-on is active the script stops with a pointer to the host
// command, after a guard that comes before anything is written.
func TestResetPasswordRefusesWhileSSOIsActive(t *testing.T) {
	out, ok, sent := runReset(t, "ERROR:  artex-sso-active", 3)
	if ok {
		t.Fatalf("the script succeeded while single sign-on is active: %s", out)
	}
	if !strings.Contains(out, "-identity-recover") || !strings.Contains(out, "nothing was changed") || strings.Contains(out, "write failed") {
		t.Errorf("output = %q, want the pointer to artex -identity-recover", out)
	}
	// The guard runs inside the transaction, after the lock and before the first write.
	begin, guard, write := strings.Index(sent, "BEGIN;"), strings.Index(sent, "-- BEGIN SSO GUARD"), strings.Index(sent, "INSERT INTO settings")
	lock := strings.Index(sent, "LOCK TABLE identity_providers IN SHARE MODE")
	if begin < 0 || guard < begin || lock < guard || write < lock {
		t.Errorf("order: BEGIN %d, guard %d, lock %d, first write %d; want it in that order:\n%s", begin, guard, lock, write, sent)
	}
	if !strings.Contains(sent, "RAISE EXCEPTION 'artex-sso-active'") || strings.Contains(sent, "a-long-enough-password-1") {
		t.Errorf("SQL sent to psql = %q", sent)
	}
}

// Any other failure keeps its own message and shows what psql said; success is
// as before.
func TestResetPasswordOtherOutcomes(t *testing.T) {
	out, ok, _ := runReset(t, "ERROR:  permission denied to create extension", 3)
	if ok || !strings.Contains(out, "write failed") || !strings.Contains(out, "permission denied to create extension") || strings.Contains(out, "identity-recover") {
		t.Errorf("another failure: ok=%v output=%q", ok, out)
	}
	out, ok, _ = runReset(t, "", 0)
	if !ok || !strings.Contains(out, "ARTEX admin password has been reset") {
		t.Errorf("success: ok=%v output=%q", ok, out)
	}
}
