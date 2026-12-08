package db

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// InsertSettingIfAbsent is the fallback guarantee for auth.password_hash: the caller's
// GetSetting check may be defeated by a database error, or preempted by a concurrent
// request (bcrypt takes tens of milliseconds), so the "settable only once" guarantee must
// rest on the primary-key constraint, not on an upper-layer if.
func TestInsertSettingIfAbsentDoesNotOverwrite(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	// Use a test-only key; never touch the real auth.password_hash in the dev database.
	key := fmt.Sprintf("test.insert_if_absent.%d", time.Now().UnixNano())
	defer func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, key) }()

	inserted, err := d.InsertSettingIfAbsent(key, "first")
	if err != nil {
		t.Fatal(err)
	}
	if !inserted {
		t.Fatal("first write should return inserted=true")
	}

	inserted, err = d.InsertSettingIfAbsent(key, "second")
	if err != nil {
		t.Fatal(err)
	}
	if inserted {
		t.Fatal("an existing key should return inserted=false")
	}

	got, ok, err := d.GetSetting(key)
	if err != nil || !ok {
		t.Fatalf("GetSetting: ok=%v err=%v", ok, err)
	}
	if got != "first" {
		t.Fatalf("value was overwritten to %q, should stay %q", got, "first")
	}
}

// passwordUser creates a user with an optional password hash and removes it
// (and its sessions) at the end of the test.
func passwordUser(t *testing.T, d *DB, name, hash string) *User {
	t.Helper()
	u, err := d.CreateUser(NewUser{Username: name, PasswordHash: hash})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM users WHERE id=$1`, u.ID) })
	return u
}

func userHash(t *testing.T, d *DB, id int64) string {
	t.Helper()
	u, err := d.GetUserByID(id)
	if err != nil || u == nil {
		t.Fatalf("GetUserByID(%d) = %v, %v", id, u, err)
	}
	return u.PasswordHash
}

// A version row that cannot increment must roll the hash write back with it,
// the user's and the mirror's.
func TestRotatePasswordRollsBackHashWhenVersionCannotIncrement(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	stamp := time.Now().UnixNano()
	u := passwordUser(t, d, fmt.Sprintf("rotate-rollback-%d", stamp), "old-hash")
	mirrorKey := fmt.Sprintf("test.rotate_mirror.%d", stamp)
	versionKey := fmt.Sprintf("test.rotate_version.%d", stamp)
	freshKey := fmt.Sprintf("test.rotate_fresh.%d", stamp)
	defer func() {
		_, _ = d.Exec(`DELETE FROM settings WHERE key=$1 OR key=$2 OR key=$3`, mirrorKey, versionKey, freshKey)
	}()
	if err := d.SetSetting(versionKey, "not-a-number"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RotatePassword(u.Username, "new-hash", versionKey, mirrorKey); err == nil {
		t.Fatal("increment of a non-numeric version should fail")
	}
	if got := userHash(t, d, u.ID); got != "old-hash" {
		t.Fatalf("hash=%q, want the previous hash", got)
	}
	if _, ok, err := d.GetSetting(mirrorKey); err != nil || ok {
		t.Fatalf("mirror written by a rolled back change: ok=%v err=%v", ok, err)
	}
	ver, _, err := d.GetSetting(versionKey)
	if err != nil || ver != "not-a-number" {
		t.Fatalf("version=%q err=%v, want the previous value", ver, err)
	}

	n, err := d.RotatePassword(u.Username, "new-hash", freshKey, mirrorKey)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("first version=%d want 1", n)
	}
	n, err = d.RotatePassword(u.Username, "newer-hash", freshKey, "")
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("second version=%d want 2", n)
	}
	if got := userHash(t, d, u.ID); got != "newer-hash" {
		t.Fatalf("hash=%q, want newer-hash", got)
	}
	// Only the first call named a mirror, so the setting keeps its value.
	if got, _, err := d.GetSetting(mirrorKey); err != nil || got != "new-hash" {
		t.Fatalf("mirror=%q err=%v, want new-hash", got, err)
	}
	if _, err := d.RotatePassword(fmt.Sprintf("nobody-%d", stamp), "h", freshKey, ""); err == nil {
		t.Fatal("rotating the password of a user that does not exist should fail")
	}
}

// RotatePassword and InsertPassword revoke the named user's sessions (any
// letter case) in their transaction, and no one else's.
func TestPasswordWritesRevokeUserSessions(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	stamp := time.Now().UnixNano()
	name := fmt.Sprintf("Rotate-User-%d", stamp)
	u := passwordUser(t, d, name, "")
	other := passwordUser(t, d, name+"-other", "")
	versionKey := fmt.Sprintf("test.revoke_version.%d", stamp)
	defer func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, versionKey) }()

	newSession := func(userID int64, id string) {
		t.Helper()
		if _, err := d.CreateSession(id, userID, time.Now().Add(time.Hour), "", ""); err != nil {
			t.Fatal(err)
		}
	}
	revoked := func(id string) bool {
		t.Helper()
		s, err := d.GetSession(id)
		if err != nil || s == nil {
			t.Fatalf("session %s: %v, %v", id, s, err)
		}
		return s.RevokedAt != nil
	}

	newSession(u.ID, fmt.Sprintf("init-mine-%d", stamp))
	newSession(other.ID, fmt.Sprintf("init-other-%d", stamp))
	if _, inserted, err := d.InsertPassword(strings.ToLower(name), "h1", versionKey, ""); err != nil || !inserted {
		t.Fatalf("InsertPassword: inserted=%v err=%v", inserted, err)
	}
	if !revoked(fmt.Sprintf("init-mine-%d", stamp)) || revoked(fmt.Sprintf("init-other-%d", stamp)) {
		t.Error("InsertPassword did not revoke exactly the user's sessions")
	}
	if userHash(t, d, u.ID) != "h1" || userHash(t, d, other.ID) != "" {
		t.Error("InsertPassword did not set exactly the user's password")
	}

	newSession(u.ID, fmt.Sprintf("rot-mine-%d", stamp))
	newSession(other.ID, fmt.Sprintf("rot-other-%d", stamp))
	if _, err := d.RotatePassword(name, "h2", versionKey, ""); err != nil {
		t.Fatal(err)
	}
	if !revoked(fmt.Sprintf("rot-mine-%d", stamp)) || revoked(fmt.Sprintf("rot-other-%d", stamp)) {
		t.Error("RotatePassword did not revoke exactly the user's sessions")
	}
}

// InsertPassword sets a password only while the user has none, and never
// moves the version back: after the hash is removed (to run the first-time
// setup again), the next insert continues from the stored version.
func TestInsertPasswordKeepsVersionIncreasing(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	stamp := time.Now().UnixNano()
	u := passwordUser(t, d, fmt.Sprintf("reinit-%d", stamp), "")
	mirrorKey := fmt.Sprintf("test.reinit_mirror.%d", stamp)
	versionKey := fmt.Sprintf("test.reinit_version.%d", stamp)
	defer func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1 OR key=$2`, mirrorKey, versionKey) }()

	if v, inserted, err := d.InsertPassword(u.Username, "h1", versionKey, mirrorKey); err != nil || !inserted || v != 1 {
		t.Fatalf("first InsertPassword = %d, %v, %v; want 1", v, inserted, err)
	}
	if got, _, err := d.GetSetting(mirrorKey); err != nil || got != "h1" {
		t.Fatalf("mirror=%q err=%v, want h1", got, err)
	}
	if v, err := d.RotatePassword(u.Username, "h2", versionKey, mirrorKey); err != nil || v != 2 {
		t.Fatalf("RotatePassword = %d, %v; want 2", v, err)
	}
	if _, inserted, err := d.InsertPassword(u.Username, "h3", versionKey, mirrorKey); err != nil || inserted {
		t.Fatalf("InsertPassword over a hash: inserted=%v err=%v; want false", inserted, err)
	}
	if got := userHash(t, d, u.ID); got != "h2" {
		t.Fatalf("hash=%q after a refused insert, want h2", got)
	}
	if got, _, err := d.GetSetting(mirrorKey); err != nil || got != "h2" {
		t.Fatalf("mirror=%q err=%v after a refused insert, want h2", got, err)
	}
	if _, err := d.Exec(`UPDATE users SET password_hash=NULL WHERE id=$1`, u.ID); err != nil {
		t.Fatal(err)
	}
	if v, inserted, err := d.InsertPassword(u.Username, "h4", versionKey, mirrorKey); err != nil || !inserted || v != 3 {
		t.Fatalf("InsertPassword after the hash was removed = %d, %v, %v; want 3", v, inserted, err)
	}
	if _, _, err := d.InsertPassword(fmt.Sprintf("nobody-%d", stamp), "h", versionKey, ""); err == nil {
		t.Fatal("InsertPassword for a user that does not exist should fail")
	}
}

// CopySettingPassword moves a password from a setting onto a user that has
// none, once per marker: a rerun, even after the user's hash was cleared, a
// user that already has a password, an empty setting and a missing one change
// nothing, and the setting is kept.
func TestCopySettingPassword(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	stamp := time.Now().UnixNano()
	n := 0
	// scenario returns a fresh setting key, marker key and user without a password.
	scenario := func(name string) (key, marker string, u *User) {
		n++
		key = fmt.Sprintf("test.copy_password.%d.%d", stamp, n)
		marker = key + ".migrated"
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1 OR key=$2`, key, marker) })
		return key, marker, passwordUser(t, d, fmt.Sprintf("Copy-%s-%d", name, stamp), "")
	}
	copyOnce := func(key, marker, user string) bool {
		t.Helper()
		copied, err := d.CopySettingPassword(key, marker, user)
		if err != nil {
			t.Fatal(err)
		}
		return copied
	}

	t.Run("copies once and keeps the setting", func(t *testing.T) {
		key, marker, u := scenario("once")
		if err := d.SetSetting(key, "from-setting"); err != nil {
			t.Fatal(err)
		}
		if !copyOnce(key, marker, strings.ToLower(u.Username)) || userHash(t, d, u.ID) != "from-setting" {
			t.Fatal("did not copy the setting onto a user without a password")
		}
		if got, _, err := d.GetSetting(key); err != nil || got != "from-setting" {
			t.Fatalf("setting after the copy = %q, %v; want it kept", got, err)
		}
		// The hash is cleared by hand to run the first-time setup again: a
		// later start must not copy the old one back.
		if _, err := d.Exec(`UPDATE users SET password_hash=NULL WHERE id=$1`, u.ID); err != nil {
			t.Fatal(err)
		}
		if copyOnce(key, marker, u.Username) || userHash(t, d, u.ID) != "" {
			t.Fatal("a second run copied the old password back")
		}
	})
	t.Run("a setting that appears after the first run is not copied", func(t *testing.T) {
		key, marker, u := scenario("late")
		if copyOnce(key, marker, u.Username) {
			t.Fatal("copied without a setting")
		}
		if err := d.SetSetting(key, "from-setting"); err != nil {
			t.Fatal(err)
		}
		if copyOnce(key, marker, u.Username) || userHash(t, d, u.ID) != "" {
			t.Fatal("copied a setting that was not there at the first run")
		}
	})
	t.Run("empty setting, existing password, missing user", func(t *testing.T) {
		key, marker, u := scenario("empty")
		if err := d.SetSetting(key, ""); err != nil {
			t.Fatal(err)
		}
		if copyOnce(key, marker, u.Username) || userHash(t, d, u.ID) != "" {
			t.Fatal("copied an empty setting")
		}

		key, marker, u = scenario("has")
		if _, err := d.Exec(`UPDATE users SET password_hash='own-hash' WHERE id=$1`, u.ID); err != nil {
			t.Fatal(err)
		}
		if err := d.SetSetting(key, "from-setting"); err != nil {
			t.Fatal(err)
		}
		if copyOnce(key, marker, u.Username) || userHash(t, d, u.ID) != "own-hash" {
			t.Fatal("replaced the password the user already has")
		}

		key, marker, _ = scenario("nobody")
		if err := d.SetSetting(key, "from-setting"); err != nil {
			t.Fatal(err)
		}
		if copyOnce(key, marker, fmt.Sprintf("nobody-%d", stamp)) {
			t.Fatal("copied onto a user that does not exist")
		}
	})
	t.Run("concurrent starts copy once", func(t *testing.T) {
		key, marker, u := scenario("race")
		if err := d.SetSetting(key, "from-setting"); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var copied atomic.Int32
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if ok, err := d.CopySettingPassword(key, marker, u.Username); err != nil {
					t.Error(err)
				} else if ok {
					copied.Add(1)
				}
			}()
		}
		wg.Wait()
		if copied.Load() != 1 || userHash(t, d, u.ID) != "from-setting" {
			t.Fatalf("%d runs copied, want exactly 1", copied.Load())
		}
	})
}
