package db

import (
	"database/sql"
	"errors"
	"fmt"
)

// AuditEventRecovered is the audit event of RecoverIdentity.
const AuditEventRecovered = "identity.recovered"

// RecoveryActor is the actor name of the recovery event: it runs on the host,
// outside any session, so there is no user to name.
const RecoveryActor = "host-cli"

// RecoveryResult says what RecoverIdentity found and did.
type RecoveryResult struct {
	WasActive   bool  // single sign-on was active; its provider is now the draft
	CreatedUser bool  // the ARTEX account did not exist and was created
	Version     int64 // the new password version (the legacy-token epoch)
}

// RecoverIdentity is the way back from a broken single sign-on setup, run on
// the host (artex -identity-recover). In one transaction it:
//
//   - moves the active provider, if there is one, back to a draft, replacing
//     any draft, so its settings are kept for fixing; its revision moves on
//     and its test is cleared, so it must be tested again before it can be
//     activated, and a test sign-in under way ends stale;
//   - revokes every session and increments the password version under
//     versionKey (the tokens without a session row);
//   - makes sure the ARTEX break-glass account exists, is enabled, holds the
//     global local admin, operator and approver roles and has passwordHash
//     (mirrored to the setting mirrorKey as for any password change);
//   - appends identity.recovered, with no actor user and the actor name
//     RecoveryActor.
//
// Nothing is written when any step fails. A running server needs no restart to
// see the provider gone (it reads it from the database), and drops revoked
// sessions within sessionRecheck.
func (d *DB) RecoverIdentity(passwordHash, versionKey, mirrorKey string) (*RecoveryResult, error) {
	if passwordHash == "" {
		return nil, errors.New("recovery needs a password hash")
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	res := &RecoveryResult{}
	detail := map[string]any{}

	// The unique indexes allow one active and one draft row: the draft goes
	// first. Locking the active row makes a concurrent activation wait.
	var issuer string
	err = tx.QueryRow(`SELECT issuer FROM identity_providers WHERE state='active' FOR UPDATE`).Scan(&issuer)
	switch {
	case err == nil:
		res.WasActive = true
		detail["issuer"] = issuer
		if _, err := tx.Exec(`DELETE FROM identity_providers WHERE state='draft'`); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`UPDATE identity_providers SET state='draft', revision=revision+1,
tested_revision=NULL, tested_by_user_id=NULL, updated_at=now() WHERE state='active'`); err != nil {
			return nil, err
		}
	case !errors.Is(err, sql.ErrNoRows):
		return nil, err
	}
	detail["was_active"] = res.WasActive

	if _, err := tx.Exec(`UPDATE user_sessions SET revoked_at=now() WHERE revoked_at IS NULL`); err != nil {
		return nil, fmt.Errorf("revoke sessions: %w", err)
	}
	if res.Version, err = bumpPasswordVersion(tx, versionKey); err != nil {
		return nil, err
	}

	var userID int64
	var source string
	err = tx.QueryRow(`SELECT id, source FROM users WHERE lower(username)='artex' FOR UPDATE`).Scan(&userID, &source)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		res.CreatedUser = true
		err = tx.QueryRow(`INSERT INTO users (username, display_name, source, is_break_glass)
VALUES ('ARTEX', 'ARTEX', 'local', TRUE) RETURNING id`).Scan(&userID)
	case err == nil && source != UserSourceLocal:
		return nil, fmt.Errorf("the user named ARTEX is not a local account (source %q); fix or rename it in the database first", source)
	}
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE users SET password_hash=$2, is_break_glass=TRUE, disabled_at=NULL, updated_at=now() WHERE id=$1`, userID, passwordHash); err != nil {
		return nil, err
	}
	for _, role := range RoleOrder {
		if _, err := tx.Exec(`INSERT INTO role_bindings (user_id, role, company_id, source) VALUES ($1, $2, NULL, 'local')
ON CONFLICT DO NOTHING`, userID, role); err != nil {
			return nil, err
		}
	}
	if err := mirrorPasswordHash(tx, mirrorKey, passwordHash); err != nil {
		return nil, err
	}
	detail["created_user"] = res.CreatedUser

	if err := d.AppendAuditTx(tx, AuditEvent{Event: AuditEventRecovered, Outcome: AuditSuccess, ActorUsername: RecoveryActor,
		SubjectUserID: &userID, Detail: detail}); err != nil {
		return nil, err
	}
	return res, tx.Commit()
}
