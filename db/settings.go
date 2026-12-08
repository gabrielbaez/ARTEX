package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
)

// Settings is a tiny key-value store for global app config the UI toggles at
// runtime (e.g. traffic_capture). Missing keys fall back to caller defaults.

// GetSetting returns the stored value and ok=false when the key is unset. A
// secret setting (secretSettingKeys) is decrypted.
func (d *DB) GetSetting(key string) (value string, ok bool, err error) {
	err = d.QueryRow(`SELECT value FROM settings WHERE key=$1`, key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if c, secret := secretSetting(key); secret {
		if value, err = openSecret(c, value); err != nil {
			return "", false, err
		}
	}
	return value, true, nil
}

// sealSetting encrypts the value of a secret setting; other values pass as is.
func sealSetting(key, value string) (string, error) {
	if c, secret := secretSetting(key); secret {
		return sealSecret(c, value)
	}
	return value, nil
}

// SetSetting upserts a setting value.
func (d *DB) SetSetting(key, value string) error {
	value, err := sealSetting(key, value)
	if err != nil {
		return err
	}
	_, err = d.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, key, value)
	return err
}

// InsertSettingIfAbsent writes only when the key does not exist yet; an existing key is
// kept as-is and inserted=false is returned.
// For keys like auth.password_hash that "may only be set on first run": the judgment rests
// on the database primary-key constraint. A caller doing GetSetting-then-write is just a
// fast-fail path — on a read error or a concurrent race, the existing value will not be
// silently overwritten by ON CONFLICT DO UPDATE.
func (d *DB) InsertSettingIfAbsent(key, value string) (inserted bool, err error) {
	if value, err = sealSetting(key, value); err != nil {
		return false, err
	}
	res, err := d.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO NOTHING`, key, value)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// RotatePassword stores hash as the password of user username (any letter
// case) and increments the monotonic version in one transaction. A failure
// leaves everything unchanged. The returned version is the value new sessions
// must carry. Every session of that user is revoked in the same transaction.
//
// mirrorKey, when set, also writes hash to that setting. The login that
// predates the users table read auth.password_hash; a release rolled back to
// that one reads it again, so the ARTEX password must not go stale there. No
// current code reads the setting. Pass "" for any other user.
func (d *DB) RotatePassword(username, hash, versionKey, mirrorKey string) (int64, error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	return commitPasswordTx(tx, username, hash, versionKey, mirrorKey)
}

// InsertPassword sets the password of user username only while it has none,
// and in the same transaction sets the version to 1, or to the stored version
// plus one when a version row is left from an earlier password (for example
// the hash was cleared by hand to run the first-time setup again). The
// version never goes back, so a token bound to an earlier password, which may
// have no session row to revoke, is not accepted again. inserted is false when
// the user already has a password; nothing is written then. The user row is
// locked, so of two concurrent calls only one inserts. mirrorKey is as for
// RotatePassword. The user's sessions are revoked in the same transaction.
func (d *DB) InsertPassword(username, hash, versionKey, mirrorKey string) (version int64, inserted bool, err error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()
	var unset bool
	err = tx.QueryRow(`SELECT password_hash IS NULL FROM users WHERE lower(username)=lower($1) FOR UPDATE`, username).Scan(&unset)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, errUserNotFound(username)
	}
	if err != nil || !unset {
		return 0, false, err
	}
	version, err = commitPasswordTx(tx, username, hash, versionKey, mirrorKey)
	return version, err == nil, err
}

// errUserNotFound is the error of a password write for a user that has no
// row in users; nothing was written.
func errUserNotFound(username string) error {
	return fmt.Errorf("user %q does not exist", username)
}

// commitPasswordTx writes the password of the user in tx, mirrors the hash,
// increments the version, revokes the user's sessions and commits. It returns
// the new version, or errUserNotFound when there is no such user.
func commitPasswordTx(tx *sql.Tx, username, hash, versionKey, mirrorKey string) (int64, error) {
	res, err := tx.Exec(`UPDATE users SET password_hash=$2, updated_at=now() WHERE lower(username)=lower($1)`, username, hash)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, errUserNotFound(username)
	}
	if err := mirrorPasswordHash(tx, mirrorKey, hash); err != nil {
		return 0, err
	}
	version, err := bumpPasswordVersion(tx, versionKey)
	if err != nil {
		return 0, err
	}
	if err := revokeSessionsOf(tx, username); err != nil {
		return 0, err
	}
	return version, tx.Commit()
}

// mirrorPasswordHash writes hash, sealed, to the setting mirrorKey in tx (see
// RotatePassword); nothing when mirrorKey is empty.
func mirrorPasswordHash(tx *sql.Tx, mirrorKey, hash string) error {
	if mirrorKey == "" {
		return nil
	}
	sealed, err := sealSetting(mirrorKey, hash)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, mirrorKey, sealed)
	return err
}

// bumpPasswordVersion increments the monotonic password version stored under
// versionKey (1 when none is stored) in tx and returns it. A token is accepted
// only while it carries the current version, so this ends every token issued
// before it, including those without a session row.
func bumpPasswordVersion(tx *sql.Tx, versionKey string) (int64, error) {
	var raw string
	if err := tx.QueryRow(`
INSERT INTO settings(key, value) VALUES ($1, '1')
ON CONFLICT (key) DO UPDATE
SET value = (settings.value::bigint + 1)::text, updated_at = now()
RETURNING value`, versionKey).Scan(&raw); err != nil {
		return 0, err
	}
	return strconv.ParseInt(raw, 10, 64)
}

// revokeSessionsOf revokes every active session of username (any letter
// case) inside tx. An empty username revokes nothing.
func revokeSessionsOf(tx *sql.Tx, username string) error {
	if username == "" {
		return nil
	}
	if _, err := tx.Exec(`UPDATE user_sessions SET revoked_at=now()
WHERE revoked_at IS NULL AND user_id IN (SELECT id FROM users WHERE lower(username)=lower($1))`, username); err != nil {
		return fmt.Errorf("revoke sessions: %w", err)
	}
	return nil
}

// GetBool returns the boolean setting, or def when unset/unparseable.
func (d *DB) GetBool(key string, def bool) bool {
	v, ok, err := d.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	return v == "true" || v == "1"
}

// SetBool stores a boolean setting as "true"/"false".
func (d *DB) SetBool(key string, val bool) error {
	if val {
		return d.SetSetting(key, "true")
	}
	return d.SetSetting(key, "false")
}
