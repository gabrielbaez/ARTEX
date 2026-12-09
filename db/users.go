package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
)

// Users, identity-provider links and sessions (migration 0029_users.sql).
// Login, session checks and the ARTEX password use them (server/auth.go); the
// identity-provider links are written by ProvisionOIDCUser (identity.go).

// User sources: the only values the users.source CHECK allows.
const (
	UserSourceLocal = "local"
	UserSourceOIDC  = "oidc"
	UserSourceSAML  = "saml"
	UserSourceLDAP  = "ldap"
	UserSourceSCIM  = "scim"
)

var (
	ErrUsernameTaken   = errors.New("a user with this username already exists")
	ErrIdentityLinked  = errors.New("this identity is already linked to a user")
	ErrUserInvalid     = errors.New("invalid user")
	ErrSessionIDNeeded = errors.New("session id is required")
	// ErrUserDisabled: no session is created for a disabled or missing user.
	ErrUserDisabled = errors.New("user is disabled or does not exist")
	// ErrLastBreakGlass: the last enabled break-glass account cannot be
	// disabled, or no one could sign in when SSO is down.
	ErrLastBreakGlass = errors.New("the last enabled break-glass user cannot be disabled")
	// ErrLastAdmin: the last enabled user who holds the global admin role
	// cannot be disabled, or no one could administer ARTEX.
	ErrLastAdmin = errors.New("the last enabled admin cannot be disabled")
)

// Limits the users and user_sessions CHECK constraints enforce; the store
// functions apply them first so a caller gets ErrUserInvalid or a cut value
// instead of a constraint error.
const (
	UsernameMaxChars    = 128 // users_username_limits
	SessionUserAgentMax = 512 // bytes, user_sessions_user_agent_len
	SessionClientIPMax  = 64  // bytes, user_sessions_client_ip_len
)

// validUsername checks a trimmed username against users_username_nonblank and
// users_username_limits.
// TODO(#790): normalise to Unicode NFC once SCIM/LDAP provisioning writes
// usernames (see 0029_users.sql).
func validUsername(username string) error {
	if username == "" {
		return fmt.Errorf("%w: username is required", ErrUserInvalid)
	}
	if utf8.RuneCountInString(username) > UsernameMaxChars {
		return fmt.Errorf("%w: username is longer than %d characters", ErrUserInvalid, UsernameMaxChars)
	}
	if !utf8.ValidString(username) || strings.IndexFunc(username, unicode.IsControl) >= 0 {
		return fmt.Errorf("%w: username contains a control character", ErrUserInvalid)
	}
	return nil
}

// cutUTF8 returns s cut to at most max bytes, on a character boundary, as
// valid UTF-8.
func cutUTF8(s string, max int) string {
	s = strings.ToValidUTF8(s, "")
	if len(s) <= max {
		return s
	}
	s = s[:max]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// User is one row of users. PasswordHash is "" when the user has no local
// password (an SSO-only account).
type User struct {
	ID           int64      `json:"id"`
	Username     string     `json:"username"`
	DisplayName  string     `json:"display_name"`
	Email        *string    `json:"email,omitempty"`
	PasswordHash string     `json:"-"`
	Source       string     `json:"source"`
	IsBreakGlass bool       `json:"is_break_glass"`
	DisabledAt   *time.Time `json:"disabled_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	LastLoginAt  *time.Time `json:"last_login_at,omitempty"`
}

// NewUser holds the fields CreateUser writes. An empty PasswordHash stores
// NULL; an empty Source means local. The break-glass flag is set only by the
// migration seed, never through this API.
type NewUser struct {
	Username     string
	DisplayName  string
	Email        *string
	PasswordHash string
	Source       string
}

const userCols = `id, username, display_name, email, COALESCE(password_hash, ''), source, is_break_glass, disabled_at, created_at, updated_at, last_login_at`

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	var u User
	if err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.PasswordHash, &u.Source,
		&u.IsBreakGlass, &u.DisabledAt, &u.CreatedAt, &u.UpdatedAt, &u.LastLoginAt); err != nil {
		return nil, err
	}
	return &u, nil
}

// getUser runs a single-row user query and returns nil, nil when no row matches.
func (d *DB) getUser(query string, args ...any) (*User, error) {
	u, err := scanUser(d.QueryRow(query, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return u, err
}

func userUniqueViolation(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == constraint
}

func userCheckViolation(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23514" && pgErr.ConstraintName == constraint
}

// CreateUser inserts a user. The username is trimmed and must not be empty,
// longer than UsernameMaxChars characters or hold a control character
// (ErrUserInvalid); a username that differs from an existing one only in
// letter case is refused with ErrUsernameTaken. Only a local user may have a
// password (ErrUserInvalid otherwise).
func (d *DB) CreateUser(n NewUser) (*User, error) {
	username := strings.TrimSpace(n.Username)
	if err := validUsername(username); err != nil {
		return nil, err
	}
	source := n.Source
	if source == "" {
		source = UserSourceLocal
	}
	if n.PasswordHash != "" && source != UserSourceLocal {
		return nil, fmt.Errorf("%w: only a local user can have a password", ErrUserInvalid)
	}
	u, err := scanUser(d.QueryRow(`INSERT INTO users (username, display_name, email, password_hash, source)
VALUES ($1, $2, $3, NULLIF($4, ''), $5)
RETURNING `+userCols, username, n.DisplayName, n.Email, n.PasswordHash, source))
	if userUniqueViolation(err, "uq_users_username_lower") {
		return nil, ErrUsernameTaken
	}
	return u, err
}

// GetUserByID returns the user, or nil when there is none.
func (d *DB) GetUserByID(id int64) (*User, error) {
	return d.getUser(`SELECT `+userCols+` FROM users WHERE id=$1`, id)
}

// UserBrief is how an attribution field names a user: enough to show who, not
// an account record (no email, roles or status).
type UserBrief struct {
	ID          int64  `json:"id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
}

// UserBriefs returns the brief of every existing user among ids, in one query
// (never one per id). Ids of deleted users are simply absent from the map.
func (d *DB) UserBriefs(ids []int64) (map[int64]UserBrief, error) {
	out := map[int64]UserBrief{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := d.Query(`SELECT id, username, display_name FROM users WHERE id = ANY($1::bigint[])`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var u UserBrief
		if err := rows.Scan(&u.ID, &u.Username, &u.DisplayName); err != nil {
			return nil, err
		}
		out[u.ID] = u
	}
	return out, rows.Err()
}

// GetUserByUsername matches the username case-insensitively, as the unique
// index does, and returns nil when there is no such user. Disabled users are
// returned too: the caller decides what a disabled account may do.
func (d *DB) GetUserByUsername(username string) (*User, error) {
	return d.getUser(`SELECT `+userCols+` FROM users WHERE lower(username)=lower($1)`, strings.TrimSpace(username))
}

// SetUserPassword stores a new bcrypt hash; an empty hash clears the local
// password. A user from an identity provider cannot get one
// (ErrUserInvalid, users_password_local_only). It does not revoke sessions:
// the caller does that with RevokeUserSessions when the change must sign the
// user out. ok is false when the user does not exist.
func (d *DB) SetUserPassword(id int64, hash string) (ok bool, err error) {
	res, err := d.Exec(`UPDATE users SET password_hash=NULLIF($2, ''), updated_at=now() WHERE id=$1`, id, hash)
	if userCheckViolation(err, "users_password_local_only") {
		return false, fmt.Errorf("%w: only a local user can have a password", ErrUserInvalid)
	}
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// TouchLastLogin sets last_login_at to now after a successful sign-in.
func (d *DB) TouchLastLogin(id int64) error {
	_, err := d.Exec(`UPDATE users SET last_login_at=now() WHERE id=$1`, id)
	return err
}

// CopySettingPassword runs, once, the move of the bcrypt hash stored in the
// setting settingKey (auth.password_hash, where releases before the users
// table kept the ARTEX password) onto user username. In one transaction it
// inserts the setting markerKey, and only if that insert is the one that
// created it, copies the hash when the user has no password yet and the
// setting holds one. Later calls, and a second server running this at the
// same time (its insert waits for the first transaction), find the marker and
// change nothing. That keeps the copy from bringing an old password back after
// an operator cleared the user's hash by hand to run the first-time setup
// again. The setting settingKey is left as it is. copied is false when there
// was nothing to copy, or the copy had already been done.
func (d *DB) CopySettingPassword(settingKey, markerKey, username string) (copied bool, err error) {
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO settings(key, value) VALUES ($1, 'done') ON CONFLICT (key) DO NOTHING`, markerKey)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	res, err = tx.Exec(`UPDATE users u SET password_hash=s.value, updated_at=now()
FROM settings s
WHERE s.key=$1 AND s.value <> '' AND lower(u.username)=lower($2) AND u.password_hash IS NULL`, settingKey, username)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, tx.Commit()
}

// DisableUser marks the user disabled and revokes all of its sessions in the
// same transaction, so a disabled user keeps no working session. Disabling a
// disabled user keeps the first disabled_at. ok is false when the user does
// not exist. The last enabled break-glass user (ErrLastBreakGlass) and the last
// enabled user with the global admin role (ErrLastAdmin) are not disabled. A
// server that caches session checks must drop its cache after calling this.
func (d *DB) DisableUser(id int64) (ok bool, err error) {
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	// Lock every enabled break-glass and admin row, in id order, so two
	// concurrent calls cannot each disable one of the last two (two admins
	// disabling each other): the second one waits and then no longer sees the
	// row the first one disabled.
	rows, err := tx.Query(`SELECT u.id, u.is_break_glass,
  EXISTS (SELECT 1 FROM role_bindings b WHERE b.user_id=u.id AND b.role=$1 AND b.company_id IS NULL)
FROM users u WHERE u.disabled_at IS NULL
  AND (u.is_break_glass OR EXISTS (SELECT 1 FROM role_bindings b WHERE b.user_id=u.id AND b.role=$1 AND b.company_id IS NULL))
ORDER BY u.id FOR UPDATE OF u`, RoleAdmin)
	if err != nil {
		return false, err
	}
	var glass, admins []int64
	for rows.Next() {
		var uid int64
		var isGlass, isAdmin bool
		if err := rows.Scan(&uid, &isGlass, &isAdmin); err != nil {
			rows.Close()
			return false, err
		}
		if isGlass {
			glass = append(glass, uid)
		}
		if isAdmin {
			admins = append(admins, uid)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return false, err
	}
	if len(glass) == 1 && glass[0] == id {
		return false, ErrLastBreakGlass
	}
	if len(admins) == 1 && admins[0] == id {
		return false, ErrLastAdmin
	}
	res, err := tx.Exec(`UPDATE users SET disabled_at=COALESCE(disabled_at, now()), updated_at=now() WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	if _, err := tx.Exec(`UPDATE user_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, id); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// CountEnabledUsers returns how many people can sign in: users that are not
// disabled, without the break-glass account. That account exists on every
// install as the way back in, so counting it would make one person plus ARTEX
// look like a team.
func (d *DB) CountEnabledUsers() (n int, err error) {
	err = d.QueryRow(`SELECT count(*) FROM users WHERE disabled_at IS NULL AND NOT is_break_glass`).Scan(&n)
	return n, err
}

// EnableUser clears disabled_at. ok is false when the user does not exist.
// The sessions DisableUser revoked stay revoked: the user signs in again.
func (d *DB) EnableUser(id int64) (ok bool, err error) {
	res, err := d.Exec(`UPDATE users SET disabled_at=NULL, updated_at=now() WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// AdminUser is one row of the users admin list: who the user is, the global
// roles it holds, and its live sessions.
type AdminUser struct {
	ID          int64      `json:"id"`
	Username    string     `json:"username"`
	DisplayName string     `json:"display_name"`
	Email       *string    `json:"email"`
	Source      string     `json:"source"` // "oidc" when linked to an identity at a provider, else "local"
	Roles       []string   `json:"roles"`  // global roles, the most privileged first; never null
	Disabled    bool       `json:"disabled"`
	BreakGlass  bool       `json:"is_break_glass"`
	LastLoginAt *time.Time `json:"last_login_at"`
	// ActiveSessions counts the sessions that are not revoked and have not expired.
	ActiveSessions int `json:"active_sessions"`
}

// ListUsersAdmin returns every user, disabled ones included, by username, in
// one query.
func (d *DB) ListUsersAdmin() ([]AdminUser, error) {
	rows, err := d.Query(`SELECT u.id, u.username, u.display_name, u.email,
  EXISTS (SELECT 1 FROM user_identities i WHERE i.user_id = u.id), ` + globalRolesSQL + `,
  u.disabled_at IS NOT NULL, u.is_break_glass, u.last_login_at,
  (SELECT count(*) FROM user_sessions s WHERE s.user_id = u.id AND s.revoked_at IS NULL AND s.expires_at > now())
FROM users u ORDER BY lower(u.username), u.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AdminUser{}
	for rows.Next() {
		var u AdminUser
		var linked bool
		var roles string
		if err := rows.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &linked, &roles, &u.Disabled, &u.BreakGlass,
			&u.LastLoginAt, &u.ActiveSessions); err != nil {
			return nil, err
		}
		u.Source = UserSourceLocal
		if linked {
			u.Source = UserSourceOIDC
		}
		if u.Roles = splitRoles(roles); u.Roles == nil {
			u.Roles = []string{}
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// LinkIdentity links the account subject at identity provider providerID to
// the user. An identity belongs to one user only: linking one that is already
// linked, to this user or another, returns ErrIdentityLinked. Callers must
// never pick userID by matching the provider's email or username (see the
// comment on user_identities in 0029_users.sql).
func (d *DB) LinkIdentity(userID int64, providerID, subject string) error {
	if providerID == "" || subject == "" {
		return fmt.Errorf("%w: provider and subject are required", ErrUserInvalid)
	}
	_, err := d.Exec(`INSERT INTO user_identities (user_id, provider_id, subject) VALUES ($1, $2, $3)`, userID, providerID, subject)
	if userUniqueViolation(err, "uq_user_identities_provider_subject") {
		return ErrIdentityLinked
	}
	return err
}

// GetUserByIdentity returns the user linked to subject at providerID, or nil
// when the identity is not linked. The match is exact: subjects are opaque.
func (d *DB) GetUserByIdentity(providerID, subject string) (*User, error) {
	return d.getUser(`SELECT `+userCols+` FROM users
WHERE id = (SELECT user_id FROM user_identities WHERE provider_id=$1 AND subject=$2)`, providerID, subject)
}

// UserSession is one row of user_sessions. ID is the session token's jti.
type UserSession struct {
	ID         string     `json:"id"`
	UserID     int64      `json:"user_id"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastSeenAt time.Time  `json:"last_seen_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	UserAgent  string     `json:"user_agent"`
	ClientIP   string     `json:"client_ip"`
	// Set by GetSession from the session's user.
	Username     string `json:"username,omitempty"`
	DisplayName  string `json:"display_name,omitempty"`
	UserDisabled bool   `json:"user_disabled,omitempty"`
	// Roles are the user's global roles (GlobalRoles), most privileged first.
	Roles []string `json:"-"`
}

// Active reports whether the session is neither revoked nor expired at now,
// and its user is not disabled.
func (s *UserSession) Active(now time.Time) bool {
	return s.RevokedAt == nil && !s.UserDisabled && now.Before(s.ExpiresAt)
}

// SessionSeed is the session row of a sign-in, made by the caller.
type SessionSeed struct {
	ID                  string
	ExpiresAt           time.Time
	UserAgent, ClientIP string
}

// CreateSession records a new session for an existing, enabled user
// (ErrUserDisabled otherwise). The caller generates id (the token's jti)
// from a cryptographic random source. userAgent is cut to
// SessionUserAgentMax and clientIP to SessionClientIPMax bytes.
func (d *DB) CreateSession(id string, userID int64, expiresAt time.Time, userAgent, clientIP string) (*UserSession, error) {
	return createSession(d.DB, id, userID, expiresAt, userAgent, clientIP)
}

func createSession(q rowQuerier, id string, userID int64, expiresAt time.Time, userAgent, clientIP string) (*UserSession, error) {
	if id == "" {
		return nil, ErrSessionIDNeeded
	}
	s := UserSession{ID: id, UserID: userID, ExpiresAt: expiresAt,
		UserAgent: cutUTF8(userAgent, SessionUserAgentMax), ClientIP: cutUTF8(clientIP, SessionClientIPMax)}
	err := q.QueryRow(`INSERT INTO user_sessions (id, user_id, expires_at, user_agent, client_ip)
SELECT $1, id, $3, $4, $5 FROM users WHERE id=$2 AND disabled_at IS NULL
RETURNING created_at, expires_at, last_seen_at`, s.ID, s.UserID, s.ExpiresAt, s.UserAgent, s.ClientIP).Scan(
		&s.CreatedAt, &s.ExpiresAt, &s.LastSeenAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserDisabled
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// GetSession returns the session with its user's name and disabled state,
// revoked or expired ones and those of a disabled user included (check
// Active), or nil when there is none. Callers
// must treat nil as an invalid session: a token whose row is gone is not
// valid.
func (d *DB) GetSession(id string) (*UserSession, error) {
	var s UserSession
	var roles string
	err := d.QueryRow(`SELECT s.id, s.user_id, s.created_at, s.expires_at, s.last_seen_at, s.revoked_at,
	s.user_agent, s.client_ip, u.username, u.display_name, u.disabled_at IS NOT NULL, `+globalRolesSQL+`
FROM user_sessions s JOIN users u ON u.id = s.user_id
WHERE s.id=$1`, id).Scan(
		&s.ID, &s.UserID, &s.CreatedAt, &s.ExpiresAt, &s.LastSeenAt, &s.RevokedAt, &s.UserAgent, &s.ClientIP,
		&s.Username, &s.DisplayName, &s.UserDisabled, &roles)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s.Roles = splitRoles(roles)
	return &s, nil
}

// globalRolesSQL is a select-list expression: the role names of the users row
// u, from bindings of any source that apply everywhere (company_id NULL), once
// each and the most privileged first, comma separated (empty for none). A role
// bound to one company only is not counted: nothing enforces company scope yet.
const globalRolesSQL = `COALESCE((SELECT string_agg(role, ',' ORDER BY CASE role WHEN 'admin' THEN 0 WHEN 'operator' THEN 1 ELSE 2 END)
	FROM (SELECT DISTINCT role FROM role_bindings WHERE user_id = u.id AND company_id IS NULL) b), '')`

func splitRoles(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// GlobalRoles returns the user's global roles (see globalRolesSQL), the most
// privileged first; none for a user without any or without a row. A session
// check gets them with GetSession, in the same query; this is for a check that
// has no session row (a token issued before session rows).
func (d *DB) GlobalRoles(userID int64) ([]string, error) {
	var roles string
	err := d.QueryRow(`SELECT `+globalRolesSQL+` FROM users u WHERE u.id=$1`, userID).Scan(&roles)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return splitRoles(roles), nil
}

// TouchSession sets last_seen_at to now on an active session. ok is false when
// the session does not exist, is revoked, has expired or belongs to a
// disabled user; nothing is written then.
func (d *DB) TouchSession(id string) (ok bool, err error) {
	res, err := d.Exec(`UPDATE user_sessions s SET last_seen_at=now()
FROM users u
WHERE s.id=$1 AND u.id=s.user_id AND u.disabled_at IS NULL
  AND s.revoked_at IS NULL AND s.expires_at > now()`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// RevokeSession revokes one session. ok is false when the session does not
// exist or was already revoked; the first revoked_at is kept.
func (d *DB) RevokeSession(id string) (ok bool, err error) {
	res, err := d.Exec(`UPDATE user_sessions SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// RevokeUserSessions revokes every session of the user that is not revoked yet
// and returns how many it revoked.
func (d *DB) RevokeUserSessions(userID int64) (int64, error) {
	res, err := d.Exec(`UPDATE user_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, userID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteExpiredSessions deletes the sessions that have expired by the
// database clock, revoked or not, and returns how many it deleted. It uses
// now(), as TouchSession does, so a server clock ahead of the database cannot
// delete a session the database still treats as live. A session that is
// revoked but not yet expired is kept, so it still reads as revoked.
func (d *DB) DeleteExpiredSessions() (int64, error) {
	res, err := d.Exec(`DELETE FROM user_sessions WHERE expires_at <= now()`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
