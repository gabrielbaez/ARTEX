package db

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
)

// The identity provider draft: edited, tested and activated through the admin
// API. At most one row is active (the one sign-in uses) and one is a draft,
// which becomes the active one only after a test sign-in passed at its revision.

// AuditEventActivated is the audit event of a provider replacing the active
// one; ActivateDraft writes it in its own transaction.
const AuditEventActivated = "identity.activated"

var (
	// ErrDraftStale: the draft the caller saw is not the draft there is (it
	// changed, was discarded or activated, or one appeared meanwhile).
	ErrDraftStale = errors.New("the draft changed since it was read")
	// ErrNotTested: there is no draft at this revision that this user tested.
	ErrNotTested = errors.New("the draft was not tested at this revision by this user")
	// ErrSecretRequired: the issuer or client ID differs from the row the stored
	// client secret belongs to, and no new secret was given.
	ErrSecretRequired = errors.New("the client secret must be entered again when the issuer or client ID changes")
)

// RevisionSeq is the sequence every draft revision is drawn from (migration
// 9004): a revision is never used twice, so a stale save cannot match a draft
// made after the one it saw was discarded or activated.
const RevisionSeq = "identity_provider_revision_seq"

// lockProviders serialises the writers of identity_providers (draft saves,
// discards, activation, recovery); it does not block plain readers.
const lockProviders = `LOCK TABLE identity_providers IN SHARE ROW EXCLUSIVE MODE`

// ProviderSettings are the fields of a provider an admin edits. The client
// secret is not one of them: it is written but never read back (SaveDraft).
type ProviderSettings struct {
	Issuer            string
	ClientID          string
	RedirectURL       string
	Scopes            string
	GroupsClaim       string
	AdminGroup        string
	OperatorGroup     string
	ApproverGroup     string
	SessionTTLSeconds int
	IdleTTLSeconds    int
}

// Settings returns the editable fields of p.
func (p *IdentityProvider) Settings() ProviderSettings {
	return ProviderSettings{p.Issuer, p.ClientID, p.RedirectURL, p.Scopes, p.GroupsClaim,
		p.AdminGroup, p.OperatorGroup, p.ApproverGroup, p.SessionTTLSeconds, p.IdleTTLSeconds}
}

// changedFields names the fields of b that differ from a, in the order of the
// JSON the admin API uses.
func (a ProviderSettings) changedFields(b ProviderSettings) []string {
	var out []string
	for _, f := range []struct {
		name string
		same bool
	}{
		{"issuer", a.Issuer == b.Issuer}, {"client_id", a.ClientID == b.ClientID},
		{"redirect_url", a.RedirectURL == b.RedirectURL}, {"scopes", a.Scopes == b.Scopes},
		{"groups_claim", a.GroupsClaim == b.GroupsClaim}, {"admin_group", a.AdminGroup == b.AdminGroup},
		{"operator_group", a.OperatorGroup == b.OperatorGroup}, {"approver_group", a.ApproverGroup == b.ApproverGroup},
		{"session_ttl_seconds", a.SessionTTLSeconds == b.SessionTTLSeconds}, {"idle_ttl_seconds", a.IdleTTLSeconds == b.IdleTTLSeconds},
	} {
		if !f.same {
			out = append(out, f.name)
		}
	}
	return out
}

// GetDraftProvider returns the draft with its client secret opened, or nil
// when there is none.
func (d *DB) GetDraftProvider() (*IdentityProvider, error) {
	return d.getProvider(ProviderDraft)
}

// SaveDraft writes the draft, in one transaction, and returns it with the names
// of the fields that changed ("client_secret" among them when secret is set;
// never a value).
//
// revision is the draft revision the caller saw, 0 for none. With no draft a
// revision of 0 creates one from in, seeded from the active provider; with a
// draft, revision must be its revision. Anything else, or a draft created by
// someone else meanwhile, is ErrDraftStale and nothing is written. Every save
// bumps the revision and clears the test (what was tested is not what is saved).
//
// A secret that is not empty replaces the stored one (sealed like every secret
// column). An empty one keeps the stored one (the active provider's, for a new
// draft) only while the issuer and client ID are those of the row it came from;
// otherwise ErrSecretRequired.
func (d *DB) SaveDraft(revision int64, in ProviderSettings, secret string) (*IdentityProvider, []string, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if _, err := tx.Exec(lockProviders); err != nil {
		return nil, nil, err
	}
	replaced := secret != ""
	cur, err := scanProvider(tx.QueryRow(`SELECT ` + providerCols + ` FROM identity_providers WHERE state='` + ProviderDraft + `' FOR UPDATE`))
	var saved *IdentityProvider
	var changed []string
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if revision != 0 {
			return nil, nil, ErrDraftStale
		}
		base := &IdentityProvider{}
		active, err := scanProvider(tx.QueryRow(`SELECT ` + providerCols + ` FROM identity_providers WHERE state='` + ProviderActive + `'`))
		if err == nil {
			base = active
		} else if !errors.Is(err, sql.ErrNoRows) {
			return nil, nil, err
		}
		if secret == "" {
			if base.Issuer != in.Issuer || base.ClientID != in.ClientID {
				return nil, nil, ErrSecretRequired
			}
			secret = base.ClientSecret
		}
		sealed, err := sealSecret(colIdentityClientSecret, secret)
		if err != nil {
			return nil, nil, err
		}
		id, err := newProviderID()
		if err != nil {
			return nil, nil, err
		}
		saved, err = scanProvider(tx.QueryRow(`INSERT INTO identity_providers (id, state, issuer, client_id, client_secret, redirect_url,
scopes, groups_claim, admin_group, operator_group, approver_group, session_ttl_seconds, idle_ttl_seconds, revision)
VALUES ($1, '`+ProviderDraft+`', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, nextval('`+RevisionSeq+`')) RETURNING `+providerCols,
			id, in.Issuer, in.ClientID, sealed, in.RedirectURL, in.Scopes, in.GroupsClaim, in.AdminGroup, in.OperatorGroup,
			in.ApproverGroup, in.SessionTTLSeconds, in.IdleTTLSeconds))
		if userUniqueViolation(err, "uq_identity_providers_draft") {
			return nil, nil, ErrDraftStale
		}
		if err != nil {
			return nil, nil, err
		}
		changed = base.Settings().changedFields(in)
	case err != nil:
		return nil, nil, err
	default:
		if revision != cur.Revision {
			return nil, nil, ErrDraftStale
		}
		if secret == "" && (cur.Issuer != in.Issuer || cur.ClientID != in.ClientID) {
			return nil, nil, ErrSecretRequired
		}
		sealed, err := sealSecret(colIdentityClientSecret, secret)
		if err != nil {
			return nil, nil, err
		}
		saved, err = scanProvider(tx.QueryRow(`UPDATE identity_providers SET issuer=$2, client_id=$3,
client_secret=COALESCE(NULLIF($4, ''), client_secret), redirect_url=$5, scopes=$6, groups_claim=$7, admin_group=$8,
operator_group=$9, approver_group=$10, session_ttl_seconds=$11, idle_ttl_seconds=$12, revision=nextval('`+RevisionSeq+`'),
tested_revision=NULL, tested_by_user_id=NULL, updated_at=now() WHERE id=$1 RETURNING `+providerCols,
			cur.ID, in.Issuer, in.ClientID, sealed, in.RedirectURL, in.Scopes, in.GroupsClaim, in.AdminGroup, in.OperatorGroup,
			in.ApproverGroup, in.SessionTTLSeconds, in.IdleTTLSeconds))
		if err != nil {
			return nil, nil, err
		}
		changed = cur.Settings().changedFields(in)
	}
	if replaced {
		changed = append(changed, "client_secret")
	}
	return saved, changed, tx.Commit()
}

func newProviderID() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "idp-" + hex.EncodeToString(buf), nil
}

// DiscardDraft deletes the draft. ok is false when there was none.
func (d *DB) DiscardDraft() (ok bool, err error) {
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if _, err := tx.Exec(lockProviders); err != nil {
		return false, err
	}
	res, err := tx.Exec(`DELETE FROM identity_providers WHERE state='` + ProviderDraft + `'`)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, tx.Commit()
}

// MarkDraftTested records that userID passed a test sign-in for revision of the
// draft id. ok is false, and nothing is written, when the draft is gone or has
// another revision by now.
func (d *DB) MarkDraftTested(id string, revision, userID int64) (ok bool, err error) {
	res, err := d.Exec(`UPDATE identity_providers SET tested_revision=$2, tested_by_user_id=$3, updated_at=now()
WHERE id=$1 AND state='`+ProviderDraft+`' AND revision=$2`, id, revision, userID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// IsLiveAdmin reports whether the user exists, is enabled, holds the global
// admin role and has a session that is not revoked or expired: what an admin
// who started a test sign-in must still be when it comes back.
func (d *DB) IsLiveAdmin(userID int64) (bool, error) {
	var ok bool
	err := d.QueryRow(`SELECT EXISTS (SELECT 1 FROM users u WHERE u.id=$1 AND u.disabled_at IS NULL
  AND EXISTS (SELECT 1 FROM role_bindings b WHERE b.user_id=u.id AND b.role='`+RoleAdmin+`' AND b.company_id IS NULL)
  AND EXISTS (SELECT 1 FROM user_sessions s WHERE s.user_id=u.id AND s.revoked_at IS NULL AND s.expires_at > now()))`, userID).Scan(&ok)
	return ok, err
}

// ActivateDraft makes the draft the active provider, in one transaction, when it
// is at revision, was tested at that revision (tested_revision) and by
// callerID (tested_by_user_id); otherwise ErrNotTested and nothing changes. The
// previous active provider is deleted. It revokes no session and leaves the
// password version alone: activation only closes the password paths (which an
// active provider does by existing), and every session carries on until it
// expires or an admin revokes it. The identity.activated audit event is
// written in the same transaction.
func (d *DB) ActivateDraft(revision, callerID int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if _, err := tx.Exec(lockProviders); err != nil {
		return err
	}
	// One active row at most (uq_identity_providers_active): the old one goes
	// first, and comes back with the rollback when the draft does not qualify.
	if _, err := tx.Exec(`DELETE FROM identity_providers WHERE state='` + ProviderActive + `'`); err != nil {
		return err
	}
	var issuer, clientID string
	err = tx.QueryRow(`UPDATE identity_providers SET state='`+ProviderActive+`', updated_at=now()
WHERE state='`+ProviderDraft+`' AND revision=$1 AND tested_revision=$1 AND tested_by_user_id=$2
RETURNING issuer, client_id`, revision, callerID).Scan(&issuer, &clientID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotTested
	}
	if err != nil {
		return err
	}
	if err := d.AppendAuditTx(tx, AuditEvent{Event: AuditEventActivated, Outcome: AuditSuccess, ActorUserID: &callerID,
		Detail: map[string]any{"issuer": issuer, "client_id": clientID, "revision": revision}}); err != nil {
		return err
	}
	return tx.Commit()
}

// ErrProviderChanged: the active identity provider is not the one (id and
// revision) a single sign-on sign-in began under.
var ErrProviderChanged = errors.New("the active identity provider changed")

// ProviderPin is the active provider a sign-in began under.
type ProviderPin struct {
	ID       string
	Revision int64
}

// pinActive reads the active provider row FOR SHARE in tx and reports
// ErrProviderChanged when it is not pin. An activation or a recovery, which
// write that row, wait for the transaction or finished first.
func pinActive(tx *sql.Tx, pin ProviderPin) error {
	var one int
	err := tx.QueryRow(`SELECT 1 FROM identity_providers WHERE state=$1 AND id=$2 AND revision=$3 FOR SHARE`,
		ProviderActive, pin.ID, pin.Revision).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrProviderChanged
	}
	return err
}

// SignInOIDC is ProvisionOIDCUser followed by the session row of seed, in one
// transaction that starts by checking the active provider (ErrProviderChanged):
// a callback that began under a provider since replaced leaves no user, link,
// role or session behind. A disabled user is returned with nothing written.
func (d *DB) SignInOIDC(pin ProviderPin, issuer, subject string, claims OIDCClaims, roles []string, seed SessionSeed) (*User, error) {
	return d.provisionWith(issuer, subject, roles, func(tx *sql.Tx) (*User, error) {
		if err := pinActive(tx, pin); err != nil {
			return nil, err
		}
		u, err := d.provisionOIDCUser(tx, issuer, subject, claims, roles)
		if err != nil || u.DisabledAt != nil {
			return u, err
		}
		if _, err := createSession(tx, seed.ID, u.ID, seed.ExpiresAt, seed.UserAgent, seed.ClientIP); err != nil {
			return nil, err
		}
		return u, tx.Commit()
	})
}

// DenyOIDCSignIn is DropOIDCRoles for a sign-in the groups no longer allow,
// under the same provider check as SignInOIDC.
func (d *DB) DenyOIDCSignIn(pin ProviderPin, issuer, subject string) (userID int64, err error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if err := pinActive(tx, pin); err != nil {
		return 0, err
	}
	if userID, err = d.dropOIDCRoles(tx, issuer, subject); err != nil {
		return 0, err
	}
	return userID, tx.Commit()
}
