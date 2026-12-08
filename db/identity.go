package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Identity providers and role bindings (migration 9001_identity.sql). A
// provider's configuration is read here for the OIDC sign-in; nothing in this
// package writes one, an active row is placed by an operator or a test.

// The fixed roles a role binding can carry: the only values the
// role_bindings.role CHECK allows. RoleOrder lists them from the most to the
// least privileged.
const (
	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleApprover = "approver"
)

// RoleOrder is the roles from the most to the least privileged, the order
// ListRoles returns them in.
var RoleOrder = []string{RoleAdmin, RoleOperator, RoleApprover}

// Role binding sources: the only values the role_bindings.source CHECK allows.
const (
	RoleSourceOIDC  = "oidc"
	RoleSourceLocal = "local"
)

// Identity provider states: the only values the identity_providers.state
// CHECK allows.
const (
	ProviderDraft  = "draft"
	ProviderActive = "active"
)

// colIdentityClientSecret is the sealed column of an identity provider's
// client secret (AAD identity_providers.client_secret). It is part of
// secretColumns, so the startup backfill seals a row written in clear and
// -rotate-secrets re-encrypts it.
var colIdentityClientSecret = secretColumn{"identity_providers", "client_secret", false, ""}

// IdentityProvider is one row of identity_providers. ClientSecret is in
// clear; it never goes into a response or a log line.
type IdentityProvider struct {
	ID                string
	State             string
	Issuer            string
	ClientID          string
	ClientSecret      string
	RedirectURL       string
	Scopes            string // space separated; the sign-in needs openid in it
	GroupsClaim       string
	AdminGroup        string
	OperatorGroup     string
	ApproverGroup     string
	SessionTTLSeconds int
	IdleTTLSeconds    int
	Revision          int64
	TestedRevision    *int64
	TestedByUserID    *int64
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// GroupFor returns the group that grants role, "" for a role no slot maps.
func (p *IdentityProvider) GroupFor(role string) string {
	switch role {
	case RoleAdmin:
		return p.AdminGroup
	case RoleOperator:
		return p.OperatorGroup
	case RoleApprover:
		return p.ApproverGroup
	}
	return ""
}

// HasActiveProvider reports whether single sign-on is active, without
// reading the client secret: a secret that cannot be opened must not make an
// active provider look absent.
func (d *DB) HasActiveProvider() (bool, error) {
	var active bool
	err := d.QueryRow(`SELECT EXISTS (SELECT 1 FROM identity_providers WHERE state = 'active')`).Scan(&active)
	return active, err
}

const providerCols = `id, state, issuer, client_id, client_secret, redirect_url, scopes, groups_claim,
admin_group, operator_group, approver_group, session_ttl_seconds, idle_ttl_seconds, revision,
tested_revision, tested_by_user_id, created_at, updated_at`

// scanProvider reads one identity_providers row (providerCols) and opens its
// client secret.
func scanProvider(row interface{ Scan(...any) error }) (*IdentityProvider, error) {
	var p IdentityProvider
	err := row.Scan(&p.ID, &p.State, &p.Issuer, &p.ClientID, &p.ClientSecret, &p.RedirectURL, &p.Scopes, &p.GroupsClaim,
		&p.AdminGroup, &p.OperatorGroup, &p.ApproverGroup, &p.SessionTTLSeconds, &p.IdleTTLSeconds, &p.Revision,
		&p.TestedRevision, &p.TestedByUserID, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if p.ClientSecret, err = openSecret(colIdentityClientSecret, p.ClientSecret); err != nil {
		return nil, fmt.Errorf("identity provider %s: %w", p.ID, err)
	}
	return &p, nil
}

// getProvider returns the provider in state with its client secret opened, or
// nil when there is none.
func (d *DB) getProvider(state string) (*IdentityProvider, error) {
	p, err := scanProvider(d.QueryRow(`SELECT `+providerCols+` FROM identity_providers WHERE state = $1`, state))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return p, err
}

// GetActiveProvider returns the active identity provider with its client
// secret opened, or nil when there is none.
func (d *DB) GetActiveProvider() (*IdentityProvider, error) {
	return d.getProvider(ProviderActive)
}

// RoleBinding is one row of role_bindings. A nil CompanyID is a global role.
type RoleBinding struct {
	Role      string
	CompanyID *int64
	Source    string
}

// ListRoles returns the user's role bindings, the most privileged role first,
// global before company-scoped.
func (d *DB) ListRoles(userID int64) ([]RoleBinding, error) {
	rows, err := d.Query(`SELECT role, company_id, source FROM role_bindings WHERE user_id=$1
ORDER BY CASE role WHEN 'admin' THEN 0 WHEN 'operator' THEN 1 ELSE 2 END, company_id NULLS FIRST, source`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RoleBinding{}
	for rows.Next() {
		var b RoleBinding
		if err := rows.Scan(&b.Role, &b.CompanyID, &b.Source); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// ReplaceOIDCRoles makes roles the user's global bindings from the identity
// provider, in tx: every binding with source 'oidc' is removed and one global
// 'oidc' binding per role is written. Bindings with source 'local' are never
// touched. Each role must be one of RoleOrder (ErrUserInvalid otherwise);
// repeats are ignored; no roles removes them all. The user row is locked, so
// two sign-ins of one user replace the bindings one after the other.
func (d *DB) ReplaceOIDCRoles(tx *sql.Tx, userID int64, roles []string) error {
	for _, r := range roles {
		if !slices.Contains(RoleOrder, r) {
			return fmt.Errorf("%w: unknown role %q", ErrUserInvalid, r)
		}
	}
	var locked int64
	if err := tx.QueryRow(`SELECT id FROM users WHERE id=$1 FOR UPDATE`, userID).Scan(&locked); errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: no such user", ErrUserInvalid)
	} else if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM role_bindings WHERE user_id=$1 AND source='oidc'`, userID); err != nil {
		return err
	}
	for _, r := range RoleOrder {
		if !slices.Contains(roles, r) {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO role_bindings (user_id, role, company_id, source) VALUES ($1, $2, NULL, 'oidc')`, userID, r); err != nil {
			return err
		}
	}
	return nil
}

// DropOIDCRoles removes every 'oidc' binding of the user linked to subject at
// issuer (the ID token's verified iss), for a sign-in that the provider's
// groups no longer allow, and revokes the user's sessions in the same
// transaction, so a user who lost every group does not keep a working session.
// It returns the user's id, or 0 when the identity is not linked and nothing
// was done. A server that caches session checks must drop the user's entries
// after a non-zero return (Server.sessCache.revokedUser).
func (d *DB) DropOIDCRoles(issuer, subject string) (userID int64, err error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	id, err := d.dropOIDCRoles(tx, issuer, subject)
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// dropOIDCRoles is DropOIDCRoles inside tx.
func (d *DB) dropOIDCRoles(tx *sql.Tx, issuer, subject string) (int64, error) {
	var id int64
	err := tx.QueryRow(`SELECT user_id FROM user_identities WHERE provider_id=$1 AND subject=$2`, issuer, subject).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if err := d.ReplaceOIDCRoles(tx, id, nil); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`UPDATE user_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, id); err != nil {
		return 0, err
	}
	return id, nil
}

// OIDCClaims is what the provider says about the account at sign-in. They
// describe the user and never pick one: the user is found by the issuer and
// the subject alone.
type OIDCClaims struct {
	PreferredUsername string
	Email             string
	Name              string
}

const (
	// reservedUsername is the break-glass account, never taken by a provisioned user.
	reservedUsername = "ARTEX"
	emailMaxChars    = 254
	// provisionAttempts bounds the retries of a first sign-in that lost the
	// race to link its identity.
	provisionAttempts = 3
)

var errIdentityRaced = errors.New("identity was linked by a concurrent sign-in")

// ProvisionOIDCUser finds, or on a first sign-in creates, the user for the
// account subject at the issuer, in one transaction, and replaces its 'oidc'
// role bindings with roles (at least one).
//
// issuer is the ID token's iss exactly as it was verified, stored in
// user_identities.provider_id: (iss, sub) is OIDC's own globally unique key, so
// a draft that becomes active, or a provider row that is recreated, keeps its
// users, and another identity provider gives new identities. The user is found
// by (issuer, subject) only, never by email or username. A new user has source
// 'oidc' and no password; its username comes from the claims (see oidcUsername) and is made unique with a short suffix
// derived from the identity. Two first sign-ins of one identity create one
// user: the one that loses the race to link the identity starts again and
// finds it. An existing user gets its display name, email and last_login_at
// synced.
//
// A disabled user is returned as found and nothing is written: the caller
// denies the sign-in, and a disable made here by an operator survives it.
func (d *DB) ProvisionOIDCUser(issuer, subject string, claims OIDCClaims, roles []string) (*User, error) {
	return d.provisionWith(issuer, subject, roles, func(tx *sql.Tx) (*User, error) {
		u, err := d.provisionOIDCUser(tx, issuer, subject, claims, roles)
		if err != nil {
			return nil, err
		}
		return u, tx.Commit()
	})
}

// provisionWith runs f, in a new transaction, for a sign-in of subject at
// issuer with roles, again when it lost the race to link the identity.
func (d *DB) provisionWith(issuer, subject string, roles []string, f func(tx *sql.Tx) (*User, error)) (*User, error) {
	if issuer == "" || subject == "" {
		return nil, fmt.Errorf("%w: issuer and subject are required", ErrUserInvalid)
	}
	if len(roles) == 0 {
		return nil, fmt.Errorf("%w: a signed-in user needs at least one role", ErrUserInvalid)
	}
	for range provisionAttempts {
		tx, err := d.Begin()
		if err != nil {
			return nil, err
		}
		u, err := f(tx)
		_ = tx.Rollback() // no-op after Commit
		if !errors.Is(err, errIdentityRaced) {
			return u, err
		}
	}
	return nil, errors.New("provisioning an identity kept racing another sign-in")
}

// provisionOIDCUser is the body of ProvisionOIDCUser inside tx, which it does
// not commit.
func (d *DB) provisionOIDCUser(tx *sql.Tx, issuer, subject string, claims OIDCClaims, roles []string) (*User, error) {
	displayName := cleanLine(claims.Name, UsernameMaxChars)
	var email *string
	if e := cleanLine(claims.Email, emailMaxChars); e != "" {
		email = &e
	}
	u, err := scanUser(tx.QueryRow(`SELECT `+userCols+` FROM users
WHERE id = (SELECT user_id FROM user_identities WHERE provider_id=$1 AND subject=$2) FOR UPDATE`, issuer, subject))
	switch {
	case err == nil:
		if u.DisabledAt != nil {
			return u, nil
		}
		u, err = scanUser(tx.QueryRow(`UPDATE users SET display_name=COALESCE(NULLIF($2, ''), display_name), email=$3,
last_login_at=now(), updated_at=now() WHERE id=$1 RETURNING `+userCols, u.ID, displayName, email))
	case errors.Is(err, sql.ErrNoRows):
		if u, err = insertOIDCUser(tx, issuer, subject, oidcUsername(claims, subject), displayName, email); err != nil {
			return nil, err
		}
		_, err = tx.Exec(`INSERT INTO user_identities (user_id, provider_id, subject) VALUES ($1, $2, $3)`, u.ID, issuer, subject)
		if userUniqueViolation(err, "uq_user_identities_provider_subject") {
			return nil, errIdentityRaced
		}
	}
	if err != nil {
		return nil, err
	}
	if err := d.ReplaceOIDCRoles(tx, u.ID, roles); err != nil {
		return nil, err
	}
	return u, nil
}

// insertOIDCUser creates the user in tx under the first free form of base
// (oidcUsernameForm). A name taken in any letter case, even by a user another
// transaction has not committed yet, is skipped: the insert waits for that
// transaction and then does nothing.
func insertOIDCUser(tx *sql.Tx, issuer, subject, base, displayName string, email *string) (*User, error) {
	for attempt := 0; ; attempt++ {
		name, ok := oidcUsernameForm(base, issuer, subject, attempt)
		if !ok {
			return nil, fmt.Errorf("no free username for the identity (base %d characters)", utf8.RuneCountInString(base))
		}
		if isReservedUsername(name) {
			continue
		}
		if displayName == "" {
			displayName = name
		}
		u, err := scanUser(tx.QueryRow(`INSERT INTO users (username, display_name, email, source, last_login_at)
VALUES ($1, $2, $3, 'oidc', now()) ON CONFLICT ((lower(username))) DO NOTHING RETURNING `+userCols, name, displayName, email))
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		return u, err
	}
}

// isReservedUsername reports whether name is the break-glass account's name,
// in any letter case or in a compatibility form such as full-width letters.
func isReservedUsername(name string) bool {
	return strings.EqualFold(name, reservedUsername) || strings.EqualFold(norm.NFKC.String(name), reservedUsername)
}

// cleanLine returns s as one plain line of at most max characters: valid
// UTF-8 in Unicode NFC, without control, format (such as the right-to-left
// override U+202E) or line and paragraph separator characters, with runs of
// white space reduced to one space and none at either end.
func cleanLine(s string, max int) string {
	s = strings.Map(func(c rune) rune {
		if unicode.In(c, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return c
	}, strings.ToValidUTF8(s, ""))
	s = norm.NFC.String(strings.Join(strings.Fields(s), " "))
	return strings.TrimSpace(cutRunes(s, max))
}

// cutRunes returns s cut to at most n characters.
func cutRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// oidcUsername derives the username of a first sign-in: the preferred
// username, else the local part of the email, else the subject, each cleaned
// (cleanLine) and used only when something is left. The result satisfies
// validUsername, and is "user" when no claim yields one.
func oidcUsername(c OIDCClaims, subject string) string {
	local := ""
	if at := strings.LastIndex(c.Email, "@"); at > 0 {
		local = c.Email[:at]
	}
	for _, cand := range []string{c.PreferredUsername, local, subject} {
		if name := cleanLine(cand, UsernameMaxChars); name != "" && validUsername(name) == nil {
			return name
		}
	}
	return "user"
}

// oidcUsernameForm returns the attempt'th form of base: base itself, then base
// with a "-" and a hex suffix taken from a hash of the identity: 6 characters
// at attempt 1, two more at each later attempt. The forms depend only on the arguments, so a
// retry produces the same names. ok is false when the hash is used up.
func oidcUsernameForm(base, issuer, subject string, attempt int) (string, bool) {
	if attempt == 0 {
		return base, true
	}
	sum := sha256.Sum256([]byte(issuer + "\x00" + subject))
	digits := hex.EncodeToString(sum[:])
	n := 4 + 2*attempt
	if n > len(digits) {
		return "", false
	}
	return cutRunes(base, UsernameMaxChars-1-n) + "-" + digits[:n], true
}
