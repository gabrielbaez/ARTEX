package server

import (
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// The identity audit log (db.AppendAudit). Events are written by the paths
// that already exist: password and single sign-on sign-in, sign-out, and the
// admin API under /api/admin/. A reason is always a fixed code, a detail only
// non-secret fields: never a password, token, code, state, nonce, client
// secret or raw callback query.
const (
	auditEventLogin       = "auth.login"
	auditEventOIDCLogin   = "auth.oidc_login"
	auditEventLogout      = "auth.logout"
	auditEventRevoked     = "session.revoked"
	auditEventUserDisable = "user.disabled"
	auditEventUserEnable  = "user.enabled"
)

// Reasons of a failed password sign-in (single sign-on failures use the ssoErr
// codes).
const (
	auditReasonBadCredentials = "bad_credentials"
	auditReasonDisabled       = "disabled"
	auditReasonSSOActive      = "sso_active"
	auditReasonRateLimited    = "rate_limited"
)

// audit appends e with the client address of r (when r is not nil). A failed
// write is logged without the event's detail and never reaches the caller: the
// action it records goes on, and its response does not change. Without
// PostgreSQL nothing is written.
func (s *Server) audit(r *http.Request, e db.AuditEvent) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if r != nil && e.ClientIP == "" {
		e.ClientIP = clientIP(r, s.trustedProxies)
	}
	if err := s.m.pg.AppendAudit(e); err != nil {
		logSessionStoreError("writing the "+e.Event+" audit event", err)
	}
}

// auditLimited is audit for an event an unauthenticated client can repeat
// without limit (a request that is turned away before any attempt is counted):
// at most one per event, reason and client per auditThrottleEvery (an IPv6
// client is its /64), and auditGlobalPerMinute across all of them, so a flood
// cannot fill the table.
func (s *Server) auditLimited(r *http.Request, e db.AuditEvent) {
	key := e.Event + "\x00" + e.Reason + "\x00" + auditClientKey(clientIP(r, s.trustedProxies))
	if s.auditLimit.due(key, time.Now()) {
		s.audit(r, e)
	}
}

const (
	auditThrottleEvery = time.Minute
	auditThrottleMax   = 10000 // tracked keys; past it the table starts over
	// auditGlobalPerMinute bounds the throttled events of every key together,
	// which per-address keys cannot: addresses are free to an IPv6 client and
	// to a spoofed forwarding header behind a trusted proxy.
	auditGlobalPerMinute = 60
)

// auditClientKey is the part of a throttle key that names the client: the
// address, or for IPv6 its /64, which is what one subscriber gets.
func auditClientKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return ip
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}

// auditThrottle remembers when a key last got an event, and a bucket of
// auditGlobalPerMinute tokens refilled evenly over a minute. Zero value is ready.
type auditThrottle struct {
	mu     sync.Mutex
	last   map[string]time.Time
	tokens float64
	refill time.Time
}

// due reports whether key may get an event at now, and if so records it.
func (t *auditThrottle) due(key string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if at, ok := t.last[key]; ok && now.Sub(at) < auditThrottleEvery {
		return false
	}
	if t.refill.IsZero() {
		t.tokens = auditGlobalPerMinute
	} else {
		t.tokens = min(auditGlobalPerMinute, t.tokens+now.Sub(t.refill).Seconds()*auditGlobalPerMinute/60)
	}
	t.refill = now
	if t.tokens < 1 {
		return false
	}
	t.tokens--
	if t.last == nil || len(t.last) >= auditThrottleMax {
		// ponytail: forgetting every key at the cap lets one more event per
		// key through; a flood from the 10000 addresses it takes is still
		// bounded by that, per minute.
		t.last = map[string]time.Time{}
	}
	t.last[key] = now
	return true
}

// actor fills the actor of e from the principal, who did it.
func (p *Principal) actor(e db.AuditEvent) db.AuditEvent {
	e.ActorUserID, e.ActorUsername = &p.UserID, p.Username
	return e
}

// auditLogin records a password sign-in. u is the account the attempt named
// when it exists; typed is the username the client sent, kept (cleaned and cut
// by db.AppendAudit) only when no account matched. A successful sign-in is
// the user's own act: actor and subject are the user.
func (s *Server) auditLogin(r *http.Request, u *db.User, typed, outcome, reason string) {
	e := db.AuditEvent{Event: auditEventLogin, Outcome: outcome, Reason: reason}
	switch {
	case u == nil:
		e.SubjectUsername = typed
	case outcome == db.AuditSuccess:
		e.ActorUserID, e.SubjectUserID = &u.ID, &u.ID
	default:
		e.SubjectUserID = &u.ID
	}
	s.audit(r, e)
}

// auditOIDCCallback records the end of a single sign-on callback from the
// redirect it answered with: /login/#handoff=... is a success and
// /login/#sso_error=<code> a failure with that code as its reason. The handoff
// code itself is never read. Any other redirect is not a sign-in outcome and
// writes nothing. subject is the user the callback was about, 0 when it never
// got that far. counted is whether the login limiter counted the attempt: a
// failure that did not get that far, which a client can repeat without limit,
// is written at most once a minute (auditLimited).
func (s *Server) auditOIDCCallback(r *http.Request, location string, subject int64, counted bool) {
	e := db.AuditEvent{Event: auditEventOIDCLogin}
	if subject != 0 {
		e.SubjectUserID = &subject
	}
	if strings.HasPrefix(location, oidcLoginPage+"#handoff=") {
		e.Outcome, e.ActorUserID = db.AuditSuccess, e.SubjectUserID
		s.audit(r, e)
		return
	}
	code, ok := strings.CutPrefix(location, oidcLoginPage+"#sso_error=")
	if !ok {
		return
	}
	e.Outcome, e.Reason = db.AuditFailure, code
	if !counted {
		s.auditLimited(r, e)
		return
	}
	s.audit(r, e)
}
