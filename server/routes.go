package server

import (
	"net/http"
	"slices"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
)

// apiMux is the /api/ mux plus the permission recorded for each pattern.
// Routes are added with Server.handle. requirePerm applies the recorded
// permission and denies a pattern that has none, so a route added with a
// plain HandleFunc call answers 403 instead of being served.
type apiMux struct {
	*http.ServeMux
	perms map[string]perm.Perm
}

func newAPIMux() *apiMux {
	return &apiMux{ServeMux: http.NewServeMux(), perms: map[string]perm.Perm{}}
}

// handle registers h for pattern and records the permission it needs.
func (s *Server) handle(mux *apiMux, pattern string, p perm.Perm, h http.HandlerFunc) {
	if p == 0 {
		panic("server: route " + pattern + " registered without a permission")
	}
	mux.perms[pattern] = p
	mux.HandleFunc(pattern, h)
}

// requirePerm runs after requireAuth and applies the permission recorded for
// the pattern that would serve the request:
//   - no recorded permission: 403, so a route added with a plain HandleFunc
//     call is denied instead of served;
//   - any other than perm.Public: 401 without a valid session, 503 when the
//     session store cannot be read, and 403 (fixed body, no role names) for a
//     valid session whose roles do not allow the route (Principal.allows).
//     requireAuth has already checked the session and left the principal in
//     the context, with the roles that came with the check; the check is
//     repeated only when the principal is missing, as when this handler runs
//     without requireAuth.
//
// Requests that match no pattern (404, 405) go to the mux unchanged.
func (s *Server) requirePerm(mux *apiMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := mux.Handler(r); pattern != "" {
			switch p := mux.perms[pattern]; p {
			case perm.Public:
			case perm.Session, perm.Authenticated, perm.Admin, perm.Approver:
				principal, err := s.requestPrincipal(r)
				if err != nil {
					writeErr(w, 503, errDataSourceUnavailable)
					return
				}
				if principal == nil {
					writeErr(w, 401, "Unauthorized")
					return
				}
				if !principal.allows(p) {
					writeErr(w, 403, "Forbidden")
					return
				}
			default:
				writeErr(w, 403, "Forbidden")
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

// allows reports whether the principal may use a route that needs p. Only
// roles decide: admin does not imply approver, and a user with no role is
// allowed nothing but a perm.Session route. Any other permission, including
// perm.Public (which never gets here) and an unknown one, is refused.
func (p *Principal) allows(need perm.Perm) bool {
	switch need {
	case perm.Session:
		return true
	case perm.Authenticated:
		return len(p.Roles) > 0
	case perm.Admin:
		return slices.Contains(p.Roles, db.RoleAdmin)
	case perm.Approver:
		return slices.Contains(p.Roles, db.RoleApprover)
	}
	return false
}

// sessionAllows reports whether token is a live session whose user may use a
// route that needs need (checkSession, Principal.allows). A long-lived stream
// calls it again at every event, so a user who lost the role, or the session,
// stops receiving.
func (s *Server) sessionAllows(token string, need perm.Perm) bool {
	p, _ := s.checkSession(token)
	return p != nil && p.allows(need)
}
