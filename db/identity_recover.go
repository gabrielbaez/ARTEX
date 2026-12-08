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
	WasActive   bool // single sign-on was active; its provider is now the draft
	CreatedUser bool // the ARTEX account did not exist and was created
}

// RecoverIdentity is the way back from a broken single sign-on setup, run on
// the host (artex -identity-recover). In one transaction, which starts with the
// provider table lock (as every writer of identity_providers does), it:
//
//   - moves the active provider, if there is one, back to a draft, replacing
//     any draft, so its settings are kept for fixing; its revision moves on
//     and its test is cleared, so it must be tested again before it can be
//     activated, and a test sign-in under way ends stale;
//   - revokes every session and increments the password version under
//     versionKey (the tokens without a session row);
//   - makes sure the break-glass account (the one flagged is_break_glass, else
//     the one named ARTEX; created when neither exists) is enabled, holds the
//     global local admin, operator and approver roles and has passwordHash
//     (mirrored to the setting mirrorKey as for any password change);
//   - appends identity.recovered, with no actor user and the actor name
//     RecoveryActor.
//
// Nothing is written when any step fails. A running server needs no restart: it
// reads the provider from the database, and drops revoked sessions and tokens
// of the old password version within sessionRecheck.
func (d *DB) RecoverIdentity(passwordHash, versionKey, mirrorKey string) (*RecoveryResult, error) {
	if passwordHash == "" {
		return nil, errors.New("recovery needs a password hash")
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if _, err := tx.Exec(lockProviders); err != nil {
		return nil, err
	}
	res := &RecoveryResult{}
	detail := map[string]any{}

	// The unique indexes allow one active and one draft row: the draft goes
	// first. Locking the active row makes a concurrent activation wait.
	var issuer string
	err = tx.QueryRow(`SELECT issuer FROM identity_providers WHERE state='` + ProviderActive + `' FOR UPDATE`).Scan(&issuer)
	switch {
	case err == nil:
		res.WasActive = true
		detail["issuer"] = issuer
		if _, err := tx.Exec(`DELETE FROM identity_providers WHERE state='` + ProviderDraft + `'`); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`UPDATE identity_providers SET state='` + ProviderDraft + `', revision=revision+1,
tested_revision=NULL, tested_by_user_id=NULL, updated_at=now() WHERE state='` + ProviderActive + `'`); err != nil {
			return nil, err
		}
	case !errors.Is(err, sql.ErrNoRows):
		return nil, err
	}
	detail["was_active"] = res.WasActive

	if _, err := tx.Exec(`UPDATE user_sessions SET revoked_at=now() WHERE revoked_at IS NULL`); err != nil {
		return nil, fmt.Errorf("revoke sessions: %w", err)
	}
	if _, err = bumpPasswordVersion(tx, versionKey); err != nil {
		return nil, err
	}

	var userID int64
	var source string
	err = tx.QueryRow(`SELECT id, source FROM users WHERE is_break_glass ORDER BY id LIMIT 1 FOR UPDATE`).Scan(&userID, &source)
	if errors.Is(err, sql.ErrNoRows) { // none flagged: the reserved name
		err = tx.QueryRow(`SELECT id, source FROM users WHERE lower(username)=lower($1) FOR UPDATE`, reservedUsername).Scan(&userID, &source)
	}
	switch {
	case errors.Is(err, sql.ErrNoRows):
		res.CreatedUser = true
		err = tx.QueryRow(`INSERT INTO users (username, display_name, source, is_break_glass)
VALUES ($1, $1, 'local', TRUE) RETURNING id`, reservedUsername).Scan(&userID)
	case err == nil && source != UserSourceLocal:
		return nil, fmt.Errorf("the break-glass account is not a local account (source %q); fix or rename it in the database first", source)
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
