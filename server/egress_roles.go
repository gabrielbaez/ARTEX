package server

import (
	"net/http"
	"slices"

	"github.com/Autumn-27/artex/db"
)

// Role checks a route permission cannot express, because the same route is
// open to an operator for most requests and only some of them need a role: a
// request that adds an allow rule or switches the target gate off grants
// egress, which is an approver's decision, and a request that runs an agent
// holding the platform tools needs admin. Every refusal is the fixed 403 of
// requirePerm.

// requireRole lets the request through when its principal holds role, and
// otherwise answers like requirePerm does (503, 401, 403) and returns false.
func (s *Server) requireRole(w http.ResponseWriter, r *http.Request, role string) bool {
	p, err := s.requestPrincipal(r)
	switch {
	case err != nil:
		writeErr(w, 503, errDataSourceUnavailable)
	case p == nil:
		writeErr(w, 401, "Unauthorized")
	case !slices.Contains(p.Roles, role):
		writeErr(w, 403, "Forbidden")
	default:
		return true
	}
	return false
}

// hasAllowRule reports whether any task-level rule is an allow rule, which
// lets a task reach a target a block rule or the target gate would stop.
// Block rules only narrow what a task may do and stay open to operators.
func hasAllowRule(rules []taskInterceptRuleReq) bool {
	return slices.ContainsFunc(rules, func(r taskInterceptRuleReq) bool { return r.Action == "allow" })
}

// requireAgentRun refuses, unless the user is an admin, to run an agent that
// is bound to any of the platform tools (platformToolKeys): saving an MCP
// server that runs a host command, creating a custom tool or a skill, deleting
// assets by host. Over HTTP each of those is an admin route, so an agent that
// can do them for whoever talks to it would hand an operator admin powers.
// It is checked when a conversation is created and again at every message,
// because the bindings or the conversation may have come from an admin. The
// binding is read the way the tool resolver reads it: an enabled tool whose
// agents list holds the key.
func (s *Server) requireAgentRun(w http.ResponseWriter, r *http.Request, pg *db.DB, agentKey string) bool {
	if p, ok := principalFrom(r.Context()); ok && slices.Contains(p.Roles, db.RoleAdmin) {
		return true
	}
	tools, err := pg.ListTools()
	if err != nil {
		writeErr(w, 500, err.Error())
		return false
	}
	for _, t := range tools {
		if t.Enabled && slices.Contains(platformToolKeys, t.Key) && slices.Contains(t.Agents, agentKey) {
			return s.requireRole(w, r, db.RoleAdmin)
		}
	}
	return true
}
