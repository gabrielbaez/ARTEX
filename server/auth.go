package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
)

const (
	jwtKeyFilename = "jwt.key"
	// authPassKey is where releases before the users table kept the ARTEX
	// password. migrateAuthPassword moves it; nothing reads it afterwards, but
	// it is still written for ARTEX so a rollback keeps working.
	authPassKey       = "auth.password_hash"
	authPwdVersionKey = "auth.password_version"
	// authMigratedKey marks that migrateAuthPassword has run.
	authMigratedKey = "auth.password_migrated"
	jwtTTL          = 7 * 24 * time.Hour
	keyChars        = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// The lower bound matches the setup page's frontend validation — validation that
	// lives only in the frontend is as good as none: hitting the API directly bypasses
	// it. The upper bound is bcrypt's hard limit: past 72 bytes GenerateFromPassword returns ErrPasswordTooLong; rejecting early beats a cryptic "password encryption failed".
	// Both apply to new passwords only (init, change-password); login never checks
	// length, so passwords set under the old 8-character minimum still log in.
	minPasswordRunes = 12
	maxPasswordBytes = 72

	pwdLimitTokenPrefix = "tok:"
)

// errDataSourceUnavailable is the uniform reply when a password-related read fails.
// These handlers must never mistake a failed read for "not set": authInit once let an
// unauthenticated request through on a database error, overwriting the admin password.
const errDataSourceUnavailable = "Data source temporarily unavailable, please retry later"

// pwdState values. The zero value is unread, which still accepts a token
// at version 0. unreadable means a startup read failed and every token is rejected.
const (
	pwdUnread int32 = iota
	pwdReady
	pwdUnreadable
)

// validatePassword returns an empty string when passing, otherwise a reason ready to show the user.
func validatePassword(pw string) string {
	if utf8.RuneCountInString(pw) < minPasswordRunes {
		return fmt.Sprintf("Password must be at least %d characters", minPasswordRunes)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("Password must not exceed %d bytes", maxPasswordBytes)
	}
	return ""
}

// jwtLegacyBaseDir is the second legacy key location (the executable's directory,
// where releases before ARTEX_JWT_KEY_DIR wrote the key). A var so tests can point it
// at a temp dir.
var jwtLegacyBaseDir = config.BaseDir

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// ARTEX_JWT_KEY_DIR (the /app/keys volume in Docker) or the project base dir, NOT
// the browsable workspace root (dataDir) — the signing key must never be
// listable/downloadable via the file manager. When keyDir/jwt.key is missing, a key
// at dataDir/jwt.key, then at BaseDir()/jwt.key, is migrated (key preserved, so
// sessions stay valid) and the old file removed. Otherwise a random key is
// generated. An existing key file is never overwritten.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("create jwt key dir: %w", err)
	}
	if err := os.Chmod(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("chmod jwt key dir: %w", err)
	}
	path := filepath.Join(keyDir, jwtKeyFilename)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if err := migrateJWTKey(path, dataDir); err != nil {
			return nil, err
		}
	}
	data, err := os.ReadFile(path)
	if err == nil {
		key := strings.TrimSpace(string(data))
		if len(key) < 32 {
			return nil, fmt.Errorf("jwt key %s is shorter than 32 bytes; fix or remove it (it is never overwritten)", path)
		}
		return []byte(key), nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read jwt key: %w", err)
	}
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	if err := writeNewJWTKey(path, buf); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] new JWT key written to %s", path)
	return buf, nil
}

// migrateJWTKey copies the first legacy key found (dataDir, then BaseDir) to dst
// and removes the old file. Candidates equal to dst are skipped.
func migrateJWTKey(dst, dataDir string) error {
	for _, src := range []string{
		filepath.Join(dataDir, jwtKeyFilename),
		filepath.Join(jwtLegacyBaseDir(), jwtKeyFilename),
	} {
		if samePath(src, dst) {
			continue
		}
		data, err := os.ReadFile(src)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			log.Printf("[auth] cannot read legacy JWT key %s: %v", src, err)
			continue
		}
		if err := writeNewJWTKey(dst, data); err != nil {
			return fmt.Errorf("migrate jwt key from %s: %w", src, err)
		}
		if err := os.Remove(src); err != nil {
			log.Printf("[auth] JWT key copied to %s but the old file %s could not be removed: %v", dst, src, err)
		}
		log.Printf("[auth] JWT key migrated from %s to %s", src, dst)
		return nil
	}
	return nil
}

// writeNewJWTKey creates path with mode 0600, failing if it already exists.
func writeNewJWTKey(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func samePath(a, b string) bool {
	if absA, err := filepath.Abs(a); err == nil {
		a = absA
	}
	if absB, err := filepath.Abs(b); err == nil {
		b = absB
	}
	return a == b
}

// jwtIssuer and jwtAudience go into every new session token. Tokens issued
// before they were added carry neither claim and are still accepted.
const (
	jwtIssuer   = "artex"
	jwtAudience = "artex-api"
)

// sessionClaims carries the password version the token was signed under.
// Two changes in the same second get different versions, so a cutoff based on
// the issued-at second cannot leave the older token valid.
type sessionClaims struct {
	Pwd int64 `json:"pwd"`
	// Idle is how many seconds the session may go unused before it ends; zero
	// (absent) means no limit. Only single sign-on sessions carry it.
	Idle int64 `json:"idle,omitempty"`
	jwt.RegisteredClaims
}

// signSessionJWT issues an HS256 token for the user with id userID (the
// subject, as a decimal string), bound to a password version and to the
// session row jti, expiring at exp, and ending after idle without use when
// idle is not zero. Only issueSession calls it, after creating that row. A
// token without a jti is refused here, so no new token can skip the session
// row.
func signSessionJWT(key []byte, version, userID int64, jti string, exp time.Time, idle time.Duration) (string, error) {
	if jti == "" || userID <= 0 {
		return "", errors.New("session token without a session id or user")
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{
		Pwd:  version,
		Idle: int64(idle / time.Second),
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    jwtIssuer,
			Audience:  jwt.ClaimStrings{jwtAudience},
			Subject:   strconv.FormatInt(userID, 10),
			ID:        jti,
			ExpiresAt: jwt.NewNumericDate(exp),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}).SignedString(key)
}

// parseSessionJWT returns the claims of tokenStr when it is a valid,
// non-expired session token. Only HS256 is accepted, and a token without exp
// is refused (every release has set it). The iss and aud claims
// are checked when present; tokens issued before they were added have neither.
func parseSessionJWT(tokenStr string, key []byte) (*sessionClaims, bool) {
	claims := &sessionClaims{}
	t, err := jwt.ParseWithClaims(tokenStr, claims, func(*jwt.Token) (any, error) {
		return key, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithExpirationRequired())
	if err != nil || !t.Valid {
		return nil, false
	}
	if claims.Issuer != "" && claims.Issuer != jwtIssuer {
		return nil, false
	}
	if len(claims.Audience) > 0 && !slices.Contains(claims.Audience, jwtAudience) {
		return nil, false
	}
	return claims, true
}

// verifyJWT returns true when tokenStr is a valid, non-expired session token
// for the password version (verifiedClaims). It does not read the session
// row; sessionOK does.
func verifyJWT(tokenStr string, key []byte, version int64) bool {
	_, ok := verifiedClaims(tokenStr, key, version)
	return ok
}

// verifiedClaims returns the claims of tokenStr when it is a valid,
// non-expired session token (parseSessionJWT) whose pwd claim equals the
// password version. Version 0 (no password change stored yet) accepts only
// tokens issued at version 0, so a lost version row does not bring back the
// tokens a later version ended.
func verifiedClaims(tokenStr string, key []byte, version int64) (*sessionClaims, bool) {
	claims, ok := parseSessionJWT(tokenStr, key)
	if !ok || claims.Pwd != version {
		return nil, false
	}
	return claims, true
}

// sessionOK reports whether token is a live session (checkSession) of a user
// with at least one role, what a perm.Authenticated route needs. A failed
// password version read or a failed session lookup rejects the token.
func (s *Server) sessionOK(token string) bool {
	return s.sessionAllows(token, perm.Authenticated)
}

// Principal is who a request acts as: the user of the session that
// requireAuth validated, with the global roles the user held when the session
// was last checked (at most sessionRecheck ago, see sessionActive).
type Principal struct {
	UserID      int64
	Username    string
	DisplayName string
	SessionID   string   // the token's jti; empty for a legacy token
	Roles       []string // global role names (db.RoleAdmin...), never modified
}

type principalKey struct{}

// principalFrom returns the principal requireAuth put in ctx.
func principalFrom(ctx context.Context) (*Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(*Principal)
	return p, ok && p != nil
}

// requestPrincipal returns the principal requireAuth put in r's context, or
// checks the request's token itself for a handler called without requireAuth.
// Like checkSession, nil with a nil error means no live session.
func (s *Server) requestPrincipal(r *http.Request) (*Principal, error) {
	if p, ok := principalFrom(r.Context()); ok {
		return p, nil
	}
	return s.checkSession(extractToken(r))
}

// checkSession returns the principal of token when it is a live session: a
// valid token for the password version this process has loaded, whose session
// row is active, whose user is not disabled and is the token's subject. It
// returns nil otherwise. err is set when the session store could not be read;
// the token is rejected then too, and a caller that can ask the client to
// retry answers 503 instead of 401.
func (s *Server) checkSession(token string) (*Principal, error) {
	if token == "" || s.pwdState.Load() == pwdUnreadable {
		return nil, nil
	}
	s.refreshPasswordVersion()
	claims, ok := verifiedClaims(token, s.jwtKey, s.pwdVersion.Load())
	if !ok {
		return nil, nil
	}
	if claims.ID == "" {
		return s.legacyPrincipal(claims)
	}
	u, active, err := s.sessionActive(claims.ID, time.Duration(claims.Idle)*time.Second)
	if err != nil || !active {
		return nil, err
	}
	// The row says whose session this is; the token must say the same.
	if claims.Subject != strconv.FormatInt(u.ID, 10) {
		return nil, nil
	}
	return &Principal{UserID: u.ID, Username: u.Username, DisplayName: u.DisplayName, SessionID: claims.ID, Roles: u.Roles}, nil
}

// legacyIssuedBefore is when this process started. Tokens without a jti were
// issued by releases before session rows; this one never issues them. One
// issued after an upgrade (by an older replica, or after a rollback) is
// accepted only if its iat is before this process started.
var legacyIssuedBefore = time.Now()

var legacyTokenLog sync.Once

// legacyTokenOK decides whether a valid token without a jti is accepted. Such
// tokens were issued before session rows existed. They stay accepted until
// they expire, so an upgrade signs no one out, but only in the shape those
// releases issued: issued before this process started, with an expiry at most
// jwtTTL after issue. So no token without a jti outlives the start of this
// process by more than jwtTTL. They have no row, so logout cannot revoke them;
// a password change or rotate-secrets still does, through the password
// version. Returning false here forces them to sign in again (#790,
// question 4); once jwtTTL has passed after the upgrade, this can go.
func legacyTokenOK(c *sessionClaims) bool {
	return c.IssuedAt != nil && c.ExpiresAt != nil &&
		c.IssuedAt.Before(legacyIssuedBefore) && c.ExpiresAt.Sub(c.IssuedAt.Time) <= jwtTTL
}

// legacyPrincipal accepts a token without a jti (legacyTokenOK) only when it
// names ARTEX, the only account those releases issued tokens for, and the
// ARTEX user is enabled. It has no row to say otherwise, so the user is read
// (and cached like a session row, under legacyCacheKey).
func (s *Server) legacyPrincipal(c *sessionClaims) (*Principal, error) {
	if c.Subject != artexUsername || !legacyTokenOK(c) {
		return nil, nil
	}
	u, active, err := s.legacyUser()
	if err != nil || !active {
		return nil, err
	}
	legacyTokenLog.Do(func() {
		log.Printf("[auth] accepting session tokens issued before session rows (no session id) until they expire")
	})
	return &Principal{UserID: u.ID, Username: u.Username, DisplayName: u.DisplayName, Roles: u.Roles}, nil
}

// artexUsername is the seeded break-glass account (migration 0029), the only
// one earlier releases had.
const artexUsername = "ARTEX"

// sessionStore is the part of *db.DB that backs session tokens. A field on
// Server so tests can run login without PostgreSQL.
type sessionStore interface {
	GetUserByUsername(username string) (*db.User, error)
	GetUserByID(id int64) (*db.User, error)
	CreateSession(id string, userID int64, expiresAt time.Time, userAgent, clientIP string) (*db.UserSession, error)
	GetSession(id string) (*db.UserSession, error)
	TouchSession(id string) (bool, error)
	RevokeSession(id string) (bool, error)
	DeleteExpiredSessions() (int64, error)
	TouchLastLogin(userID int64) error
	GlobalRoles(userID int64) ([]string, error)
}

var errNoSessionStore = errors.New("session store unavailable")

func (s *Server) sessionStore() sessionStore {
	if s.sessions != nil {
		return s.sessions
	}
	if s.m != nil && s.m.pg != nil {
		return s.m.pg
	}
	return nil
}

// sessionUser is the owner of a session row: what the cache keeps beside the
// check, so a request needs no second read for the principal. Roles are read
// with the row and live as long as the cache entry, so a role change reaches a
// session within sessionRecheck, or at once after revokedUser.
type sessionUser struct {
	ID          int64
	Username    string
	DisplayName string
	Roles       []string
}

// sessionActive reports whether the session row id exists, is not revoked,
// has not expired and its user is not disabled, and returns that user. Any
// store error rejects the session. A session with an idle limit (idle > 0,
// from the token) also ends when its last_seen_at is older than that; use is
// recorded only as below, so a limit must be well above sessionTouchInterval
// (oidcMinIdle). A row found active is trusted for
// sessionRecheck without another read (sessionCache), so a streaming handler
// that checks its token on every event does not read the table on every
// event. The use is recorded in last_seen_at at most once per
// sessionTouchInterval per session and process, roughly: an entry dropped
// from the bounded cache or by revokedAll is touched again early.
func (s *Server) sessionActive(id string, idle time.Duration) (sessionUser, bool, error) {
	store := s.sessionStore()
	if store == nil {
		return sessionUser{}, false, errNoSessionStore
	}
	now := time.Now()
	if u, ok := s.sessCache.fresh(id, now); ok {
		return u, true, nil
	}
	gen := s.sessCache.generation()
	sess, err := store.GetSession(id)
	if err != nil {
		logSessionStoreError("session lookup", err)
		return sessionUser{}, false, err
	}
	if sess == nil || !sess.Active(now) || (idle > 0 && now.Sub(sess.LastSeenAt) > idle) {
		return sessionUser{}, false, nil
	}
	if s.sessCache.touchDue(id, now) {
		ok, err := store.TouchSession(id)
		if err != nil {
			s.sessCache.forget(id)
			logSessionStoreError("session touch", err)
			return sessionUser{}, false, err
		}
		if !ok { // revoked or expired since the read
			s.sessCache.forget(id)
			return sessionUser{}, false, nil
		}
	}
	u := sessionUser{ID: sess.UserID, Username: sess.Username, DisplayName: sess.DisplayName, Roles: sess.Roles}
	s.sessCache.remember(id, gen, now, sess.ExpiresAt, u)
	return u, true, nil
}

// legacyCacheKey is where legacyUser keeps the ARTEX check in the session
// cache. A session id is base64url and has no colon, so it cannot collide.
const legacyCacheKey = "legacy:" + artexUsername

// legacyUser reports whether the ARTEX user exists and is enabled, cached for
// sessionRecheck like a session row.
func (s *Server) legacyUser() (sessionUser, bool, error) {
	store := s.sessionStore()
	if store == nil {
		return sessionUser{}, false, errNoSessionStore
	}
	now := time.Now()
	if u, ok := s.sessCache.fresh(legacyCacheKey, now); ok {
		return u, true, nil
	}
	gen := s.sessCache.generation()
	row, err := store.GetUserByUsername(artexUsername)
	if err != nil {
		logSessionStoreError("user lookup", err)
		return sessionUser{}, false, err
	}
	if row == nil || row.DisabledAt != nil {
		return sessionUser{}, false, nil
	}
	roles, err := store.GlobalRoles(row.ID)
	if err != nil {
		logSessionStoreError("role lookup", err)
		return sessionUser{}, false, err
	}
	u := sessionUser{ID: row.ID, Username: row.Username, DisplayName: row.DisplayName, Roles: roles}
	s.sessCache.remember(legacyCacheKey, gen, now, now.Add(sessionRecheck), u)
	return u, true, nil
}

// disableUser disables the user, which revokes its sessions (db.DisableUser),
// and stops trusting the cached checks of its sessions at once, as
// db.DisableUser requires of a server that caches them. Another process that
// disables a user is seen within sessionRecheck.
func (s *Server) disableUser(id int64) (bool, error) {
	ok, err := s.m.pg.DisableUser(id)
	if ok {
		s.sessCache.revokedUser(id)
	}
	return ok, err
}

var sessionErrLogAt atomic.Int64

// logSessionStoreError logs a session store failure (lookup, touch, create,
// revoke, expired-row delete) at most once per 10 seconds for all of them:
// during an outage every request fails the same way.
func logSessionStoreError(what string, err error) {
	now := time.Now().Unix()
	last := sessionErrLogAt.Load()
	if now-last < 10 || !sessionErrLogAt.CompareAndSwap(last, now) {
		return
	}
	log.Printf("[auth] %s failed: %v", what, err)
}

// sessionRecheck is how long a session row found active is trusted without
// reading it again. A revocation in this process (logout, password change)
// takes effect at once; one written by another process (rotate-secrets,
// reset-password.sh) within this time. The same holds for a disabled user (the
// row read joins users): code in this process disables a user through
// Server.disableUser, which drops the cached checks of that user's sessions.
// A variable only so a test can shorten it.
var sessionRecheck = 2 * time.Second

// streamPingInterval is how often a stream that has no event to send checks
// its session (and sends a keep-alive). A revoked session therefore ends every
// stream within streamPingInterval + sessionRecheck (22 s, target 25 s), or
// sooner when an event arrives. A variable only so a test can shorten it.
var streamPingInterval = 20 * time.Second

const (
	sessionTouchInterval = time.Minute
	sessionCacheMax      = 4096
	userAgentMaxBytes    = db.SessionUserAgentMax
)

// sessionCache remembers, per session id, until when the row is trusted as
// active and when last_seen_at was last written. It holds at most
// sessionCacheMax entries; when full it keeps only entries still in use, at
// most half of the limit, so at worst a session is read or touched early.
//
// A revocation in this process bumps gen. A check that read the row before
// the bump does not remember it (remember compares gen), so a concurrent
// check cannot put a revoked session back.
type sessionCache struct {
	mu      sync.Mutex
	gen     uint64
	entries map[string]sessionCacheEntry
}

type sessionCacheEntry struct {
	activeUntil time.Time // zero: not trusted, read the row
	touched     time.Time
	user        sessionUser // owner of the row, set when it is trusted
}

func (c *sessionCache) generation() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gen
}

// fresh reports whether id was found active recently enough to skip the read,
// and returns its user.
func (c *sessionCache) fresh(id string, now time.Time) (sessionUser, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[id]
	return e.user, ok && now.Before(e.activeUntil)
}

// touchDue reports whether last_seen_at should be written now, and if so
// records now.
func (c *sessionCache) touchDue(id string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[id]
	if ok && now.Sub(e.touched) < sessionTouchInterval {
		return false
	}
	e.touched = now
	c.put(id, e, now)
	return true
}

// remember trusts id, owned by u, as active until now+sessionRecheck (never
// past its expiry), unless a revocation happened since gen was read.
func (c *sessionCache) remember(id string, gen uint64, now, expires time.Time, u sessionUser) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen != c.gen {
		return
	}
	e := c.entries[id]
	e.user = u
	e.activeUntil = now.Add(sessionRecheck)
	if expires.Before(e.activeUntil) {
		e.activeUntil = expires
	}
	c.put(id, e, now)
}

// put stores e under id; c.mu is held.
func (c *sessionCache) put(id string, e sessionCacheEntry, now time.Time) {
	if _, ok := c.entries[id]; !ok && len(c.entries) >= sessionCacheMax {
		kept := make(map[string]sessionCacheEntry)
		for k, v := range c.entries {
			if len(kept) >= sessionCacheMax/2 {
				break
			}
			if now.Before(v.activeUntil) || now.Sub(v.touched) < sessionTouchInterval {
				kept[k] = v
			}
		}
		c.entries = kept
	}
	if c.entries == nil {
		c.entries = make(map[string]sessionCacheEntry)
	}
	c.entries[id] = e
}

// forget drops id after a failed or negative check.
func (c *sessionCache) forget(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, id)
}

// revoked stops trusting id and bumps gen, after a revocation in this
// process. The touch time is kept: a revoked row needs no touch.
func (c *sessionCache) revoked(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	if e, ok := c.entries[id]; ok {
		e.activeUntil = time.Time{}
		c.entries[id] = e
	}
}

// revokedUser stops trusting every entry of the user and bumps gen, after the
// user was disabled in this process.
func (c *sessionCache) revokedUser(userID int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	for id, e := range c.entries {
		if e.user.ID == userID {
			e.activeUntil = time.Time{}
			c.entries[id] = e
		}
	}
}

// revokedAll drops every entry and bumps gen, after a password change.
func (c *sessionCache) revokedAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	c.entries = nil
}

// newSessionID returns a random 128-bit session id (the token's jti).
func newSessionID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// issueSession creates a session row for user u, who has just proved who they
// are, and returns a token that carries its id and u's id. The row expires
// with the token. Expired rows are deleted here too: login is rare and rate
// limited, so this keeps the table small without a background job; a failed
// delete is logged and login goes on, and so does a failed last_login_at write.
// The session lives ttl and ends after idle without use when idle is not zero:
// password sessions pass jwtTTL and 0, single sign-on sessions take both from
// the identity provider.
func (s *Server) issueSession(r *http.Request, version int64, u *db.User, ttl, idle time.Duration) (string, error) {
	store := s.sessionStore()
	if store == nil {
		return "", errNoSessionStore
	}
	if u.DisabledAt != nil {
		return "", errAccountDisabled
	}
	seed, err := s.newSessionSeed(r, store, ttl)
	if err != nil {
		return "", err
	}
	if _, err := store.CreateSession(seed.ID, u.ID, seed.ExpiresAt, seed.UserAgent, seed.ClientIP); err != nil {
		// db.ErrUserDisabled covers a missing user too; the user was read
		// just above, so here it means disabled (or deleted) since then.
		if errors.Is(err, db.ErrUserDisabled) {
			return "", errAccountDisabled
		}
		return "", err
	}
	return s.signNewSession(store, version, u.ID, seed, idle)
}

// newSessionSeed deletes the expired rows and returns the id and expiry of a
// session that lives ttl, with the client's user agent and address.
func (s *Server) newSessionSeed(r *http.Request, store sessionStore, ttl time.Duration) (db.SessionSeed, error) {
	if _, err := store.DeleteExpiredSessions(); err != nil {
		logSessionStoreError("deleting expired sessions", err)
	}
	jti, err := newSessionID()
	if err != nil {
		return db.SessionSeed{}, err
	}
	// NumericDate keeps whole seconds; the row gets the same instant.
	return db.SessionSeed{ID: jti, ExpiresAt: time.Now().Add(ttl).Truncate(time.Second),
		UserAgent: sessionUserAgent(r), ClientIP: clientIP(r, s.trustedProxies)}, nil
}

// signNewSession returns the token of the session row seed, which exists
// already, for userID.
func (s *Server) signNewSession(store sessionStore, version, userID int64, seed db.SessionSeed, idle time.Duration) (string, error) {
	if err := store.TouchLastLogin(userID); err != nil {
		logSessionStoreError("recording the last login", err)
	}
	// The only call of signSessionJWT: the row exists before the token.
	return signSessionJWT(s.jwtKey, version, userID, seed.ID, seed.ExpiresAt, idle)
}

var errAccountDisabled = errors.New("account is disabled")

// setRetryAfter sets Retry-After to wait rounded up to whole seconds and
// returns those seconds.
func setRetryAfter(w http.ResponseWriter, wait time.Duration) int {
	secs := int((wait + time.Second - 1) / time.Second)
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	return secs
}

// issueSessionFailed answers a failed issueSession: 403 for a disabled
// account, 503 for anything else.
func issueSessionFailed(w http.ResponseWriter, err error) {
	if errors.Is(err, errAccountDisabled) {
		writeErr(w, 403, "Account is disabled")
		return
	}
	logSessionStoreError("creating a session", err)
	writeErr(w, 503, errDataSourceUnavailable)
}

// sessionUserAgent returns the User-Agent cut to userAgentMaxBytes on a
// character boundary, as valid UTF-8 without control, format (such as the
// right-to-left override U+202E) or line and paragraph separator characters,
// so it is stored and shown as one plain line.
func sessionUserAgent(r *http.Request) string {
	ua := r.UserAgent()
	if len(ua) > userAgentMaxBytes {
		ua = ua[:userAgentMaxBytes]
	}
	return strings.Map(func(c rune) rune {
		if unicode.In(c, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return c
	}, strings.ToValidUTF8(ua, ""))
}

func (s *Server) passwordHashKey() string {
	if s.authHashKey != "" {
		return s.authHashKey
	}
	return authPassKey
}

// passwordMigratedKey is the marker of migrateAuthPassword; a test server with
// its own hash key gets its own marker.
func (s *Server) passwordMigratedKey() string {
	if s.authHashKey != "" {
		return s.authHashKey + ".migrated"
	}
	return authMigratedKey
}

func (s *Server) passwordVersionKey() string {
	if s.authVersionKey != "" {
		return s.authVersionKey
	}
	return authPwdVersionKey
}

// refreshPasswordVersion reads auth.password_version again, at most once per
// sessionRecheck, and raises the version this process holds when another
// process (artex -identity-recover, reset-password.sh) bumped it: the tokens
// without a session row, which only the version can end, then stop working
// without a restart. A failed or missing read changes nothing, and the version
// never goes down, so a read that began before a password change cannot undo it.
func (s *Server) refreshPasswordVersion() { s.recheckPasswordVersion(false) }

// forceRefreshPasswordVersion is refreshPasswordVersion without the wait, for
// the moment before a token is signed: a token bound to a version another
// process has already raised would be refused on its first request.
func (s *Server) forceRefreshPasswordVersion() { s.recheckPasswordVersion(true) }

func (s *Server) recheckPasswordVersion(force bool) {
	if s.sessions != nil || s.m == nil || s.m.pg == nil { // s.sessions: a store that is not the database
		return
	}
	now, last := time.Now().UnixNano(), s.pwdChecked.Load()
	if force {
		s.pwdChecked.Store(now)
	} else if now-last < int64(sessionRecheck) || !s.pwdChecked.CompareAndSwap(last, now) {
		return
	}
	raw, ok, err := s.m.pg.GetSetting(s.passwordVersionKey())
	if err != nil || !ok {
		return
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	for err == nil {
		cur := s.pwdVersion.Load()
		if n <= cur || s.pwdVersion.CompareAndSwap(cur, n) {
			return
		}
	}
}

// applyPasswordVersion records a version that was just committed.
func (s *Server) applyPasswordVersion(n int64) {
	s.pwdVersion.Store(n)
	s.pwdState.Store(pwdReady)
}

// approver is who a human decision is recorded for: the username of the
// request's principal. It uses the principal requireAuth validated, so the
// decision is recorded for the session that was let in, without a second
// check that a concurrent logout could fail. Without one (a handler called
// directly) it checks the token itself.
func (s *Server) approver(r *http.Request) string {
	if p, _ := s.requestPrincipal(r); p != nil {
		return p.Username
	}
	return ""
}

// extractToken reads the JWT from Authorization: Bearer only. URLs must never
// carry reusable session credentials, including for SSE. A cookie is never a
// session either: the browser attaches cookies to requests a foreign page makes,
// while a bearer token is put there by the caller. The console sends the bearer
// header on every API call; its artex_token cookie only tells the Next.js
// route guard (web/src/proxy.ts) that a login happened.
func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	return ""
}

// originMatchesRequest checks strictly whether the Origin header matches the
// request's scheme and host:port, without trusting Sec-Fetch-Site. Used by
// cors() before echoing Access-Control-Allow-Origin so a non-browser caller or
// proxy cannot trigger reflection of an arbitrary Origin via Sec-Fetch-Site.
// The scheme comes from isHTTPS, so behind a TLS-terminating proxy an https
// Origin matches only when the peer is in ARTEX_TRUSTED_PROXIES.
func (s *Server) originMatchesRequest(r *http.Request) bool {
	o, err := url.Parse(r.Header.Get("Origin"))
	if err != nil || o.Host == "" {
		return false
	}
	scheme := "http"
	if s.isHTTPS(r) {
		scheme = "https"
	}
	return strings.EqualFold(o.Scheme, scheme) && hostWithPort(o.Host, scheme) == hostWithPort(r.Host, scheme)
}

// hostWithPort returns host in lower case with its port, the scheme's default
// when host names none.
func hostWithPort(host, scheme string) string {
	u := url.URL{Host: host}
	port := u.Port()
	if port == "" {
		port = "80"
		if scheme == "https" {
			port = "443"
		}
	}
	return strings.ToLower(u.Hostname()) + ":" + port
}

// loopbackOrigin reports whether the Origin and the request target are both
// loopback names, on any port. `next dev` serves the console on :3000 and opens
// the live streams directly against the Go backend on :8787, which is a
// cross-origin request that the strict same-origin policy refuses. Only cors()
// uses this.
func loopbackOrigin(r *http.Request) bool {
	o, err := url.Parse(r.Header.Get("Origin"))
	if err != nil || o.Host == "" {
		return false
	}
	target := url.URL{Host: r.Host}
	return isLoopbackHost(o.Hostname()) && isLoopbackHost(target.Hostname())
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// requireAuth wraps h with JWT validation. Only a request that mux serves with
// a route registered perm.Public is let through without a session, so a path
// under /api/auth/ that is not such a route (a new route nobody tagged, or a
// wildcard pattern matching it) needs a token like any other. A nil mux has no
// public routes. The session is only ever the bearer token (extractToken), so a
// foreign page cannot act with the operator's session through a cookie the
// browser attaches on its own.
func (s *Server) requireAuth(mux *apiMux, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mux != nil {
			if _, pattern := mux.Handler(r); pattern != "" && mux.perms[pattern] == perm.Public {
				h.ServeHTTP(w, r)
				return
			}
		}
		tok := extractToken(r)
		if tok == "" {
			writeErr(w, 401, "Unauthorized")
			return
		}
		principal, err := s.checkSession(tok)
		if err != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		if principal == nil {
			writeErr(w, 401, "token is invalid or expired")
			return
		}
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, principal)))
	})
}

// GET /api/auth/status — reports whether the admin password has been initialised
// and the sign-in mode: "oidc" while single sign-on is active, else "local".
// A read failure must answer 503, not initialized:false: on initialized:false the
// frontend ships the user to /setup to set a password (login/page.tsx); wrapping a
// database outage in a 200 pushes the user toward overwriting the existing password.
// The same goes for the mode: a failed read is never reported as "local".
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	u, err := pg.GetUserByUsername(artexUsername)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	sso, err := s.ssoActive()
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	mode := "local"
	if sso {
		mode = "oidc"
	}
	writeJSON(w, 200, map[string]any{"initialized": u != nil && u.PasswordHash != "", "mode": mode})
}

// ssoActive reports whether single sign-on is active (db.HasActiveProvider),
// which is false without PostgreSQL: there is no provider store then. It does
// not open the provider's client secret, so a secret that cannot be opened
// leaves it true. A failed read is logged and returned; callers never treat it
// as "not active".
func (s *Server) ssoActive() (bool, error) {
	if s.m == nil || s.m.pg == nil {
		return false, nil
	}
	on, err := s.m.pg.HasActiveProvider()
	if err != nil {
		logSessionStoreError("identity provider lookup", err)
	}
	return on, err
}

// errPasswordClosed answers every web password path while single sign-on is
// active. There is no break-glass web login: recovery is on the host.
const errPasswordClosed = "Password sign-in is disabled while single sign-on is active"

// passwordClosed answers 403 and reports true while single sign-on is active,
// 503 and true when that cannot be read (a failed read never opens a password
// path), and reports false in local mode (see ssoActive).
func (s *Server) passwordClosed(w http.ResponseWriter) bool {
	closed, _ := s.passwordClosedBy(w)
	return closed
}

// passwordClosedBy is passwordClosed that also says whether the reason is
// single sign-on (sso), not an unreadable provider state.
func (s *Server) passwordClosedBy(w http.ResponseWriter) (closed, sso bool) {
	sso, err := s.ssoActive()
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return true, false
	}
	if sso {
		writeErr(w, 403, errPasswordClosed)
	}
	return sso, sso
}

// migrateAuthPassword runs at every start, before initSetupToken, but moves
// the password only the first time (db.CopySettingPassword, guarded by the
// setting auth.password_migrated): when the setting auth.password_hash (where
// releases before the users table kept the ARTEX password) holds a hash and
// the ARTEX user has none, it copies it onto the user. Later starts change
// nothing, so a hash an operator cleared by hand, to run the first-time setup
// again, is not brought back from the setting, which always holds a mirror of
// the last ARTEX password.
//
// The setting is kept, and not read by this release. A password change or
// reset still writes it for ARTEX (db.RotatePassword's mirrorKey), so a
// rollback to a release that reads it signs in with the current password, not
// a stale one. Password changes made by that older release are not seen by
// this one (the user's hash wins), so after rolling forward again that
// password has to be set again.
//
// A failed copy stops the start: continuing would see no password and print
// a setup token that could replace the one that is set.
func (s *Server) migrateAuthPassword() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	copied, err := s.m.pg.CopySettingPassword(s.passwordHashKey(), s.passwordMigratedKey(), artexUsername)
	if err != nil {
		log.Fatalf("[auth] moving the ARTEX password to the users table: %v", err)
	}
	if copied {
		log.Printf("[auth] moved the ARTEX password from the setting %s to users.password_hash", s.passwordHashKey())
	}
}

// setupTokenOut is where the setup token is printed: the stderr of the process.
// It is a variable so that tests can capture it.
var setupTokenOut io.Writer = os.Stderr

// initSetupToken generates the one-time setup token when no admin password is set
// and prints it on the server console. Without it, anyone who can reach the port
// before the operator could claim the instance through POST /api/auth/init.
// The token goes to stderr directly, not through the standard logger: the log
// sink keeps every line for /api/logs and persists it.
func (s *Server) initSetupToken() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	// While single sign-on is active no password can be set from the web, so
	// there is no token to print even if the ARTEX hash is NULL. A state that
	// cannot be read issues none either.
	if sso, err := s.ssoActive(); err != nil || sso {
		log.Printf("[auth] single sign-on is active or cannot be read; not issuing a setup token")
		return
	}
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		var u *db.User
		u, err = s.m.pg.GetUserByUsername(artexUsername)
		if err == nil {
			if u == nil {
				log.Printf("[auth] user %s is missing (migration 0029 seeds it); not issuing a setup token", artexUsername)
				return
			}
			if u.PasswordHash != "" {
				return
			}
			break
		}
		log.Printf("[auth] password lookup attempt %d/3: %v", attempt, err)
		if attempt < 3 {
			time.Sleep(time.Duration(attempt) * 100 * time.Millisecond)
		}
	}
	if err != nil {
		log.Printf("[auth] password lookup failed; not issuing a setup token: %v", err)
		return
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		log.Fatalf("[auth] generate setup token: %v", err)
	}
	token := hex.EncodeToString(buf)
	s.setupMu.Lock()
	s.setupToken = token
	s.setupMu.Unlock()
	fmt.Fprintln(setupTokenOut, time.Now().Format("2006/01/02 15:04:05"), "[auth] no admin password is set. Setup token for the /setup page:", token)
	log.Printf("[auth] no admin password is set. The setup token for the /setup page was printed on the server console (stderr); it is not kept in this log")
}

// loadPasswordVersion reads auth.password_version. A missing key leaves the
// version at zero, which accepts every valid token. A read that still fails
// after three tries rejects every token. Login calls this again when the
// state is unreadable, and stays closed if that read fails too.
func (s *Server) loadPasswordVersion() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	var raw string
	var ok bool
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		raw, ok, err = s.m.pg.GetSetting(s.passwordVersionKey())
		if err == nil {
			break
		}
		log.Printf("[auth] password version attempt %d/3: %v", attempt, err)
		if attempt < 3 {
			time.Sleep(time.Duration(attempt) * 100 * time.Millisecond)
		}
	}
	if err != nil {
		log.Printf("[auth] password version unreadable; rejecting sessions until login can read it: %v", err)
		s.pwdState.Store(pwdUnreadable)
		return
	}
	if !ok || raw == "" {
		s.pwdVersion.Store(0)
		s.pwdState.Store(pwdReady)
		return
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		log.Printf("[auth] password version %q is not a counter; rejecting sessions until login can read it", raw)
		s.pwdState.Store(pwdUnreadable)
		return
	}
	s.applyPasswordVersion(n)
}

// checkSetupToken compares got with the active setup token in constant time.
// It fails when no token is active.
func (s *Server) checkSetupToken(got string) bool {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	return s.setupToken != "" && subtle.ConstantTimeCompare([]byte(got), []byte(s.setupToken)) == 1
}

// POST /api/auth/init — sets the password of the ARTEX user for the first time;
// rejected if already set. Requires the setup token from the server log.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil || s.passwordClosed(w) {
		return
	}
	u, err := pg.GetUserByUsername(artexUsername)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if u == nil {
		log.Printf("[auth] user %s is missing (migration 0029 seeds it)", artexUsername)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if u.PasswordHash != "" {
		writeErr(w, 403, "Password is already set")
		return
	}
	var req struct {
		Password   string `json:"password"`
		SetupToken string `json:"setup_token"`
	}
	if err := decode(w, r, &req); err != nil || req.Password == "" {
		writeErr(w, 400, "Password cannot be empty")
		return
	}
	// 403, not 401: the frontend treats any 401 as an expired session and redirects to /login.
	if !s.checkSetupToken(req.SetupToken) {
		writeErr(w, 403, "Invalid setup token. The server log prints it at startup while no password is set")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return
	}
	// The hash and version commit in one transaction. InsertPassword locks the
	// user row and writes only while it has no password, which keeps the first
	// password: the read above is only a fast-fail path. bcrypt runs tens of
	// milliseconds, another request may set the password meanwhile, and the
	// read check itself can fail under an outage.
	version, inserted, err := pg.InsertPassword(u.Username, string(hash), s.passwordVersionKey(), s.passwordHashKey())
	if err != nil {
		log.Printf("[auth] saving the password failed: %v", err)
		writeErr(w, 500, "Save failed")
		return
	}
	if !inserted {
		writeErr(w, 403, "Password is already set")
		return
	}
	s.setupMu.Lock()
	s.setupToken = ""
	s.setupMu.Unlock()
	s.applyPasswordVersion(version)
	s.sessCache.revokedAll()
	s.forceRefreshPasswordVersion()
	tok, err := s.issueSession(r, s.pwdVersion.Load(), u, jwtTTL, 0)
	if err != nil {
		issueSessionFailed(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok})
}

// POST /api/auth/change-password — changes the password of the request's own
// user. Requires a valid session (the route is perm.Authenticated, so
// requireAuth has checked it) AND the current password.
//
// The password version is global: it signs out every user, not only this one.
// Only the ARTEX account has a password in this release.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p, err := s.requestPrincipal(r)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	} else if p == nil {
		writeErr(w, 401, "Unauthorized")
		return
	}
	// After the session check: a request without a session is still a 401, and
	// a store that fails is still a 503, whatever the sign-in mode.
	if s.passwordClosed(w) {
		return
	}
	if wait := s.passwordChangeWait(r); wait > 0 {
		secs := setRetryAfter(w, wait)
		writeErr(w, 429, fmt.Sprintf("Too many password change attempts, try again in %d seconds", secs))
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if req.NewPassword == "" {
		writeErr(w, 400, "New password cannot be empty")
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	u, err := pg.GetUserByID(p.UserID)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if u == nil {
		writeErr(w, 401, "Unauthorized")
		return
	}
	if u.PasswordHash == "" {
		writeErr(w, 403, "Password not initialized; set a password first")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.OldPassword)); err != nil {
		// 403, not 401: the frontend treats any 401 as an expired session and
		// redirects to /login. A wrong current password is a failed re-check on
		// a valid session, like authInit's bad setup token.
		writeErr(w, 403, "Current password is wrong")
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return
	}
	// Hash and version commit together, and every session of the user is
	// revoked in the same transaction. A failed write returns 500 and leaves
	// the previous session valid. This response has no replacement token.
	// Only ARTEX is mirrored into the setting (see migrateAuthPassword).
	mirror := ""
	if strings.EqualFold(u.Username, artexUsername) {
		mirror = s.passwordHashKey()
	}
	version, err := pg.RotatePassword(u.Username, string(newHash), s.passwordVersionKey(), mirror)
	if err != nil {
		log.Printf("[auth] saving the password failed: %v", err)
		writeErr(w, 500, "Save failed")
		return
	}
	s.passwordChangeReset(r)
	s.applyPasswordVersion(version)
	s.sessCache.revokedAll()
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/auth/logout — revokes the session of the request's token and
// answers 204. The route is perm.Authenticated, so an invalid token gets 401
// from requireAuth (the handler checks again when called without it). A token
// issued before session rows has no jti and nothing to revoke; it gets 204 too
// and stays valid until it expires (legacyTokenOK).
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	p, err := s.requestPrincipal(r)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if p == nil {
		writeErr(w, 401, "Unauthorized")
		return
	}
	if p.SessionID != "" {
		// checkSession found a store, so sessionStore is not nil here.
		if _, err := s.sessionStore().RevokeSession(p.SessionID); err != nil {
			logSessionStoreError("revoking a session", err)
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		s.sessCache.revoked(p.SessionID)
	}
	s.audit(r, p.actor(db.AuditEvent{Event: auditEventLogout, Outcome: db.AuditSuccess, SubjectUserID: &p.UserID}))
	w.WriteHeader(http.StatusNoContent)
}

// GET /api/auth/me — who the request's session belongs to, read from the
// users table (not from the token), so a renamed or disabled user is seen
// within sessionRecheck, with the user's role bindings. The password hash is
// never part of it.
func (s *Server) authMe(w http.ResponseWriter, r *http.Request) {
	p, err := s.requestPrincipal(r)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if p == nil {
		writeErr(w, 401, "Unauthorized")
		return
	}
	store := s.sessionStore()
	if store == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	u, err := store.GetUserByID(p.UserID)
	if err != nil {
		logSessionStoreError("user lookup", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if u == nil || u.DisabledAt != nil {
		writeErr(w, 401, "Unauthorized")
		return
	}
	roles := []roleJSON{}
	if rs, ok := store.(roleLister); ok {
		bindings, err := rs.ListRoles(u.ID)
		if err != nil {
			logSessionStoreError("role lookup", err)
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		for _, b := range bindings {
			roles = append(roles, roleJSON{Role: b.Role, CompanyID: b.CompanyID, Source: b.Source})
		}
	}
	writeJSON(w, 200, map[string]any{
		"id": u.ID, "username": u.Username, "display_name": u.DisplayName,
		"email": u.Email, "source": u.Source, "is_break_glass": u.IsBreakGlass, "roles": roles,
	})
}

// roleLister is the part of *db.DB that lists a user's role bindings. The
// session store of a test that runs without PostgreSQL has none.
type roleLister interface {
	ListRoles(userID int64) ([]db.RoleBinding, error)
}

// roleJSON is one role binding as /api/auth/me shows it; a null company_id is
// a global role.
type roleJSON struct {
	Role      string `json:"role"`
	CompanyID *int64 `json:"company_id"`
	Source    string `json:"source"`
}

// passwordChangeWait records one authenticated change-password attempt against
// the client IP and the session token. Either bucket can block; rotating the
// source address with a stolen token still hits the token bucket.
func (s *Server) passwordChangeWait(r *http.Request) time.Duration {
	if s.pwdLimit == nil {
		return 0
	}
	ip := clientIP(r, s.trustedProxies)
	tok := pwdLimitTokenPrefix + extractToken(r)
	return max(s.pwdLimit.allow(ip), s.pwdLimit.allow(tok))
}

func (s *Server) passwordChangeReset(r *http.Request) {
	if s.pwdLimit == nil {
		return
	}
	s.pwdLimit.reset(clientIP(r, s.trustedProxies))
	s.pwdLimit.reset(pwdLimitTokenPrefix + extractToken(r))
}

// sessionVersion returns the password version a new session is bound to. A
// version that could not be read is read again here, and ok is false when that
// fails too: no session is issued then. The version is also read from the
// database without the recheck wait, so a recovery that just ran in another
// process does not leave the new session bound to the version it ended.
func (s *Server) sessionVersion() (version int64, ok bool) {
	if s.pwdState.Load() == pwdUnreadable {
		s.loadPasswordVersion()
	}
	if s.pwdState.Load() == pwdUnreadable {
		return 0, false
	}
	s.forceRefreshPasswordVersion()
	return s.pwdVersion.Load(), true
}

// loginUserKey is the key of the per-username limiter: the name as the lookup
// reads it (case-insensitive, trimmed), cut so a long name cannot cost memory.
func loginUserKey(username string) string {
	name := strings.ToLower(strings.TrimSpace(username))
	return "user:" + name[:min(len(name), 128)]
}

// dummyBcryptHash (cost 10, as the hashes ARTEX writes) is what login compares
// the password with when the user does not exist, is disabled or has no
// password, so those attempts take as long as a wrong password and the reply
// does not tell them apart. It is the hash of a random string nobody knows.
const dummyBcryptHash = "$2a$10$05/BfXCrdVj1uVazgZ0ufup48YWgCzzjVU/LkjctH/kOd4VIvY2Iu"

// POST /api/auth/login — validates username/password against the users table
// (through sessionStore, a field on Server so tests can run it without
// PostgreSQL) and returns a JWT. Every attempt counts against the caller's IP
// (s.loginLimit, keyed by clientIP) and a successful one clears it. A failed
// password check also counts against the username (s.userLimit, whatever the
// name, existing or not): past its ceiling the username is refused with 429,
// for a block that ends at a fixed time however often it is tried meanwhile.
// There is no password length check here. An unknown user, a
// user without a password (single sign-on only) and a wrong password get the
// same reply after one bcrypt comparison each. A disabled user who gives the
// right password gets 403; one who does not, the same reply as any wrong
// password.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	if closed, sso := s.passwordClosedBy(w); closed {
		if sso {
			s.auditLimited(r, db.AuditEvent{Event: auditEventLogin, Outcome: db.AuditFailure, Reason: auditReasonSSOActive})
		}
		return
	}
	ip := clientIP(r, s.trustedProxies)
	if wait := s.loginLimit.allow(ip); wait > 0 {
		secs := setRetryAfter(w, wait)
		s.auditLimited(r, db.AuditEvent{Event: auditEventLogin, Outcome: db.AuditFailure, Reason: auditReasonRateLimited})
		writeErr(w, 429, fmt.Sprintf("Too many login attempts, try again in %d seconds", secs))
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	// The username is limited too (userLimit), whatever it names: the reply is
	// the same for an account that does not exist. Asking only reads the limit;
	// a failed password check below is what counts.
	userKey := loginUserKey(req.Username)
	if wait := s.userLimit.wait(userKey); wait > 0 {
		secs := setRetryAfter(w, wait)
		s.auditLimited(r, db.AuditEvent{Event: auditEventLogin, Outcome: db.AuditFailure, Reason: auditReasonRateLimited})
		writeErr(w, 429, fmt.Sprintf("Too many login attempts, try again in %d seconds", secs))
		return
	}
	store := s.sessionStore()
	if store == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	// The version is read before the hash. A password change that commits
	// after the hash read also applies a new version, so a login that
	// matched the old password gets a token at the old version, which is
	// rejected, and never one at the new version.
	version, ok := s.sessionVersion()
	if !ok {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	var u *db.User
	if !strings.ContainsRune(req.Username, 0) { // PostgreSQL text cannot hold a NUL
		var err error
		if u, err = store.GetUserByUsername(req.Username); err != nil {
			logSessionStoreError("user lookup", err)
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
	}
	hasPassword := u != nil && u.PasswordHash != ""
	hash := dummyBcryptHash
	if hasPassword {
		hash = u.PasswordHash
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); err != nil || !hasPassword {
		s.userLimit.fail(userKey)
		s.auditLogin(r, u, req.Username, db.AuditFailure, auditReasonBadCredentials)
		writeErr(w, 401, "Incorrect username or password")
		return
	}
	tok, err := s.issueSession(r, version, u, jwtTTL, 0)
	if err != nil {
		if errors.Is(err, errAccountDisabled) {
			s.auditLogin(r, u, req.Username, db.AuditFailure, auditReasonDisabled)
		}
		issueSessionFailed(w, err)
		return
	}
	s.auditLogin(r, u, req.Username, db.AuditSuccess, "")
	// Cleared only now: a correct password that still ends in 403 (disabled
	// user) or 503 must not give the caller's IP a fresh budget for guessing
	// another account's password.
	s.loginLimit.reset(ip)
	s.userLimit.reset(userKey)
	writeJSON(w, 200, map[string]any{"token": tok})
}
