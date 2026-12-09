//go:build unix

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestRotateSecretsScriptAtomicFilesAndPermissions(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	script := filepath.Join("..", "..", "scripts", "rotate-secrets.sh")
	keyDir := filepath.Join(t.TempDir(), "keys")
	// Simulate a host bind mount with overly permissive 0755 mode.
	if err := os.MkdirAll(keyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	oldJWT := "oldjwtkey0123456789abcdef0123456789"
	oldSec := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
	if err := os.WriteFile(filepath.Join(keyDir, "jwt.key"), []byte(oldJWT), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "secret.key"), []byte(oldSec), 0o644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("bash", script, "--key-dir", keyDir, "--files-only")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("rotate-secrets.sh failed: %v\n%s", err, out)
	}

	fi, err := os.Stat(keyDir)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("keyDir mode = %v err=%v, want 0700", fi.Mode().Perm(), err)
	}
	newJWTBytes, err := os.ReadFile(filepath.Join(keyDir, "jwt.key"))
	if err != nil {
		t.Fatal(err)
	}
	newJWT := strings.TrimSpace(string(newJWTBytes))
	if len(newJWT) < 32 || newJWT == oldJWT {
		t.Fatalf("jwt.key not rotated properly: len=%d", len(newJWT))
	}
	newSecBytes, err := os.ReadFile(filepath.Join(keyDir, "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	if string(newSecBytes) == oldSec {
		t.Fatal("secret.key was not rotated")
	}
	if _, err := db.ParseSecretKey(string(newSecBytes)); err != nil {
		t.Fatalf("rotated secret.key invalid: %v", err)
	}
	for _, name := range []string{"jwt.key", "secret.key"} {
		st, err := os.Stat(filepath.Join(keyDir, name))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %#o err=%v, want 0600", name, st.Mode().Perm(), err)
		}
	}
	// Ensure no staged temp files were left behind.
	entries, err := os.ReadDir(keyDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("unexpected extra files in keyDir: %v", entries)
	}
}

// Without --files-only the script always runs the database step, whatever
// way the database is configured (a DSN, ARTEX_PG_* parts, the config file),
// and stops with the key files untouched when that step fails: it never
// rotates only the files, which would leave the database sealed with a key
// that is gone. A stub stands in for the artex binary and records its calls.
func TestRotateSecretsScriptNeverRotatesFilesWithoutTheDatabase(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "rotate-secrets.sh"))
	if err != nil {
		t.Fatal(err)
	}
	const oldJWT, oldSec = "oldjwtkey0123456789abcdef0123456789", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
	run := func(t *testing.T, stubExit int, env ...string) (out string, err error, keyDir, calls string) {
		t.Helper()
		dir := t.TempDir()
		keyDir, calls = filepath.Join(dir, "keys"), filepath.Join(dir, "calls")
		if err := os.MkdirAll(keyDir, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, v := range map[string]string{"jwt.key": oldJWT, "secret.key": oldSec} {
			if err := os.WriteFile(filepath.Join(keyDir, name), []byte(v), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		stub := filepath.Join(dir, "artex-stub")
		body := "#!/bin/sh\necho \"dsn=$ARTEX_PG_DSN host=$ARTEX_PG_HOST $*\" >> " + calls + "\nexit " + strconv.Itoa(stubExit) + "\n"
		if err := os.WriteFile(stub, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("bash", script, "--key-dir", keyDir, "--artex-bin", stub)
		for _, e := range os.Environ() {
			if !strings.HasPrefix(e, "ARTEX_") {
				cmd.Env = append(cmd.Env, e)
			}
		}
		cmd.Env = append(cmd.Env, env...)
		b, err := cmd.CombinedOutput()
		return string(b), err, keyDir, calls
	}
	unchanged := func(t *testing.T, keyDir string) {
		t.Helper()
		for name, want := range map[string]string{"jwt.key": oldJWT, "secret.key": oldSec} {
			if got, err := os.ReadFile(filepath.Join(keyDir, name)); err != nil || string(got) != want {
				t.Fatalf("%s changed (%q, %v), want it untouched", name, got, err)
			}
		}
	}

	t.Run("no DSN: the database step still runs, and its failure stops the rotation", func(t *testing.T) {
		out, err, keyDir, calls := run(t, 1)
		if err == nil {
			t.Fatalf("the script succeeded with a failing database step:\n%s", out)
		}
		if got, _ := os.ReadFile(calls); !strings.Contains(string(got), "-rotate-secrets") {
			t.Fatalf("the database step did not run (calls: %q)", got)
		}
		unchanged(t, keyDir)
	})
	t.Run("ARTEX_PG parts reach the database step", func(t *testing.T) {
		out, err, keyDir, calls := run(t, 0, "ARTEX_PG_HOST=db.example")
		if err != nil {
			t.Fatalf("rotate: %v\n%s", err, out)
		}
		if got, _ := os.ReadFile(calls); !strings.Contains(string(got), "host=db.example") || !strings.Contains(string(got), "-rotate-old-secret-file "+filepath.Join(keyDir, "secret.key")) {
			t.Fatalf("calls %q: want the host and the old secret.key", got)
		}
		if got, _ := os.ReadFile(filepath.Join(keyDir, "secret.key")); string(got) == oldSec {
			t.Fatal("secret.key was not rotated")
		}
	})
	t.Run("ARTEX_SECRET_KEY set: refused before anything is touched", func(t *testing.T) {
		out, err, keyDir, calls := run(t, 0, "ARTEX_SECRET_KEY="+strings.TrimSpace(oldSec))
		if err == nil || !strings.Contains(out, "ARTEX_SECRET_KEY") {
			t.Fatalf("err = %v, output %q; want a refusal naming ARTEX_SECRET_KEY", err, out)
		}
		if _, statErr := os.Stat(calls); statErr == nil {
			t.Fatal("the database step ran")
		}
		unchanged(t, keyDir)
	})
}
