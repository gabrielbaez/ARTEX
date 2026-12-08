package server

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// The users admin API and the identity audit view (all perm.Admin, under
// /api/admin/). Roles are not edited here: the identity provider is the source
// of roles, and local bindings stay SQL/CLI only.

const (
	errDisableSelf      = "You cannot disable your own account"
	errDisableLastGlass = "The last enabled break-glass account cannot be disabled"
	errDisableLastAdmin = "The last enabled admin cannot be disabled"
	errUserNotFound     = "User not found"

	// The reasons of a refused status change: written to the audit log and sent in the 409 beside the sentence, so a
	// client matches on the code and not on the English text.
	reasonDisableSelf      = "self"
	reasonDisableLastGlass = "last_break_glass"
	reasonDisableLastAdmin = "last_admin"

	auditPageDefault = 50
)

// writeRefused answers 409: the sentence in `error` and the code in `reason`.
func writeRefused(w http.ResponseWriter, msg, reason string) {
	writeJSON(w, 409, map[string]any{"error": msg, "reason": reason})
}

// signedInCaller returns the principal of r, or answers 401 (no live session) or
// 503 (the session store cannot be read) and returns false. It checks no role:
// the route's perm.Admin already did.
func (s *Server) signedInCaller(w http.ResponseWriter, r *http.Request) (*Principal, bool) {
	p, err := s.requestPrincipal(r)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return nil, false
	}
	if p == nil {
		writeErr(w, 401, "Unauthorized")
		return nil, false
	}
	return p, true
}

// GET /api/admin/users — every user with its global roles, status and live
// session count, in one query.
func (s *Server) adminUsersList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	users, err := pg.ListUsersAdmin()
	if err != nil {
		logSessionStoreError("user list", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, users)
}

// PATCH /api/admin/users/{id} {"disabled": bool} — disables the user (which
// revokes its sessions, and the cached checks of them at once) or enables it.
// 409 for one's own account, for the last enabled break-glass one and for the
// last enabled admin, 404 for an unknown id. Every outcome is audited.
func (s *Server) adminUserPatch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p, ok := s.signedInCaller(w, r)
	if !ok {
		return
	}
	id, found := pathInt(r, "id")
	if !found {
		writeErr(w, 404, errUserNotFound)
		return
	}
	var req struct {
		Disabled *bool `json:"disabled"`
	}
	if err := decode(w, r, &req); err != nil || req.Disabled == nil {
		writeErr(w, 400, "disabled (true or false) is required")
		return
	}
	event := auditEventUserEnable
	if *req.Disabled {
		event = auditEventUserDisable
	}
	done := func(outcome, reason string) {
		s.audit(r, p.actor(db.AuditEvent{Event: event, Outcome: outcome, Reason: reason, SubjectUserID: &id}))
	}
	if *req.Disabled && id == p.UserID {
		done(db.AuditFailure, reasonDisableSelf)
		writeRefused(w, errDisableSelf, reasonDisableSelf)
		return
	}
	var changed bool
	var err error
	if *req.Disabled {
		changed, err = s.disableUser(id)
	} else {
		changed, err = pg.EnableUser(id)
	}
	switch {
	case errors.Is(err, db.ErrLastBreakGlass):
		done(db.AuditFailure, reasonDisableLastGlass)
		writeRefused(w, errDisableLastGlass, reasonDisableLastGlass)
	case errors.Is(err, db.ErrLastAdmin):
		done(db.AuditFailure, reasonDisableLastAdmin)
		writeRefused(w, errDisableLastAdmin, reasonDisableLastAdmin)
	case err != nil:
		logSessionStoreError("user status change", err)
		writeErr(w, 503, errDataSourceUnavailable)
	case !changed:
		writeErr(w, 404, errUserNotFound)
	default:
		done(db.AuditSuccess, "")
		writeJSON(w, 200, map[string]any{"id": id, "disabled": *req.Disabled})
	}
}

// POST /api/admin/users/{id}/revoke-sessions — revokes every session of the
// user, the caller's own included (which signs the caller out), and stops
// trusting the cached checks of them at once. 404 for an unknown id.
func (s *Server) adminUserRevokeSessions(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p, ok := s.signedInCaller(w, r)
	if !ok {
		return
	}
	id, found := pathInt(r, "id")
	if !found {
		writeErr(w, 404, errUserNotFound)
		return
	}
	u, err := pg.GetUserByID(id)
	if err != nil {
		logSessionStoreError("user lookup", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if u == nil {
		writeErr(w, 404, errUserNotFound)
		return
	}
	n, err := pg.RevokeUserSessions(id)
	if err != nil {
		logSessionStoreError("session revocation", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	s.sessCache.revokedUser(id)
	s.audit(r, p.actor(db.AuditEvent{Event: auditEventRevoked, Outcome: db.AuditSuccess, SubjectUserID: &id,
		Detail: map[string]any{"count": n}}))
	writeJSON(w, 200, map[string]any{"revoked": n})
}

// GET /api/admin/identity/audit?before=<id>&limit=<n>&event=<name> — audit
// events newest first. next_before is the cursor of the next page, null on the
// last one.
func (s *Server) adminAuditList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	before, limit := int64(0), auditPageDefault
	if v := q.Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			writeErr(w, 400, "before must be an event id")
			return
		}
		before = n
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeErr(w, 400, "limit must be a positive number")
			return
		}
		limit = min(n, db.AuditListMax)
	}
	event := q.Get("event")
	events, err := pg.ListAudit(before, limit, event)
	if err != nil {
		logSessionStoreError("audit list", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	var next *int64
	if len(events) == limit {
		// A full page: look for one more event, so the last page says null.
		more, err := pg.ListAudit(events[len(events)-1].ID, 1, event)
		if err != nil {
			logSessionStoreError("audit list", err)
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		if len(more) > 0 {
			next = &events[len(events)-1].ID
		}
	}
	writeJSON(w, 200, map[string]any{"events": events, "next_before": next})
}
