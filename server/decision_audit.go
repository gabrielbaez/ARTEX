package server

import (
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// Decision events in the identity audit log (epic gabrielbaez/ARTEX#1, phase P6.3).
//
// A decision that widens or narrows what a task may reach is written down with the
// person who took it, in the same append-only log as sign-ins, so the Audit log tab
// shows who allowed what and a deleted task or conversation does not take that with
// it. The actor is the principal of the session (never a literal such as "operator").
//
// Detail rules, as everywhere in this log: ids and short names only. Never a request
// body, a tool input, a rule pattern (an always-allow rule is a command prefix, which
// can hold a secret), a prompt, or a credential.
//
// An event is written right after the decision committed: the decisions live in many
// places, each with its own transaction, and a lost event must not undo a decision
// somebody already acted on. A failed write is logged and the request goes on
// (Server.audit). An event is written only when the decision took effect: a request
// that was already decided, a rule that was not there, a pin already revoked write
// nothing.
const (
	auditEventDecisionIntercept     = "decision.intercept"
	auditEventDecisionScopeApproved = "decision.scope_approved"
	auditEventDecisionScopeRevoked  = "decision.scope_revoked"
	auditEventDecisionPinRevoked    = "decision.pin_revoked"
	auditEventDecisionRuleAdded     = "decision.rule_added"
	auditEventDecisionRuleRemoved   = "decision.rule_removed"
	auditEventDecisionRuleChanged   = "decision.rule_changed"
	auditEventDecisionTargetGate    = "decision.target_gate"
	auditEventTaskDeleted           = "task.deleted"
)

// Reasons of the decision events: fixed codes, what kind of decision it was.
const (
	// decision.intercept
	auditReasonAllow       = "allow"
	auditReasonDeny        = "deny"
	auditReasonAlwaysAllow = "always_allow"
	// decision.rule_added, decision.rule_removed, decision.rule_changed: which list the rule is in.
	auditReasonToolRule  = "tool_rule"
	auditReasonAssetRule = "asset_rule"
	auditReasonTaskRule  = "task_rule"
	// decision.scope_approved, decision.scope_revoked, decision.pin_revoked: what it applies to.
	auditReasonTaskScope    = "task"
	auditReasonCompany      = "company"
	auditReasonConversation = "conversation"
	// decision.target_gate
	auditReasonGateOn     = "on"
	auditReasonGateOff    = "off"
	auditReasonExemptions = "exemptions"
	// task.deleted
	auditReasonTaskDeleted         = "deleted"
	auditReasonArchiveDeleteQueued = "archive_delete_queued"
)

// auditDecision writes a decision event for the person behind r. The actor is the
// request's principal; a request with none (a handler called directly) writes the event
// with no actor.
func (s *Server) auditDecision(r *http.Request, event, reason string, detail map[string]any) {
	e := db.AuditEvent{Event: event, Outcome: db.AuditSuccess, Reason: reason, Detail: detail}
	if p := s.decisionPrincipal(r); p != nil && p.UserID > 0 {
		e = p.actor(e)
	}
	s.audit(r, e)
}

// decisionPrincipal is the person behind r. Every decision route is behind requireAuth and
// requirePerm, which answer 503 when the session store cannot be read and leave the
// principal in the request context, so a decision never runs with the store down; the error
// branch is only for a handler called without them, and then nobody is named (the decision
// is not guessed to be someone's).
func (s *Server) decisionPrincipal(r *http.Request) *Principal {
	p, err := s.requestPrincipal(r)
	if err != nil {
		logSessionStoreError("reading the caller of a decision", err)
		return nil
	}
	return p
}

// decisionUserID is the user id of the person behind r, for the user column next to a
// decision; nil without one.
func (s *Server) decisionUserID(r *http.Request) *int64 {
	return s.decisionPrincipal(r).userIDPtr()
}

// interceptDecisionDetail is what a decision event says about approval request id: its
// id, the task and conversation it belongs to, the tool, and the host:port of a target
// request. Never the tool input.
func (s *Server) interceptDecisionDetail(id int64) map[string]any {
	detail := map[string]any{"pending_id": id}
	if s.m == nil || s.m.pg == nil {
		return detail
	}
	if p, err := s.m.pg.GetInterceptPending(id); err == nil && p != nil {
		detail["tool"] = p.ToolName
		if p.TaskID != nil && *p.TaskID != "" {
			detail["task_id"] = *p.TaskID
		}
		if p.ConversationID != nil {
			detail["conversation_id"] = *p.ConversationID
		}
	}
	if key, err := s.m.pg.TargetRequestKey(id); err == nil && key != "" {
		detail["target"] = key
	}
	return detail
}

// auditInterceptDecision records a person's decision on approval request id.
func (s *Server) auditInterceptDecision(r *http.Request, id int64, reason string) {
	s.auditDecision(r, auditEventDecisionIntercept, reason, s.interceptDecisionDetail(id))
}

// auditInterceptDecisionFromChat records a decision made with a button in a chat app: the
// person is the chat user (kind:id), not an ARTEX account, so there is no user id.
func (s *Server) auditInterceptDecisionFromChat(id int64, allowed bool, chatUser, via string) {
	reason := auditReasonDeny
	if allowed {
		reason = auditReasonAllow
	}
	detail := s.interceptDecisionDetail(id)
	detail["via"] = via
	s.audit(nil, db.AuditEvent{Event: auditEventDecisionIntercept, Outcome: db.AuditSuccess, Reason: reason,
		ActorUsername: chatUser, Detail: detail})
}

// ruleChange is what an edit or an enable/disable did to a rule, as the event says it. The
// pattern is deliberately not here: a rule's pattern can hold a command prefix or a host
// the log must not keep.
type ruleChange struct {
	id, taskID    int64  // taskID 0: a global rule
	kind          string // what the rule matches on
	hasAction     bool   // tool rules and task rules have an action; global asset rules do not
	actionBefore  string
	actionAfter   string
	enabledBefore bool
	enabledAfter  bool
}

func toolRuleChange(e db.RuleEdit[db.InterceptRule]) ruleChange {
	return ruleChange{id: e.After.ID, kind: e.After.MatchTarget + "/" + e.After.MatchType, hasAction: true,
		actionBefore: e.Before.Action, actionAfter: e.After.Action, enabledBefore: e.Before.Enabled, enabledAfter: e.After.Enabled}
}

// assetRuleChange is for a global asset rule (taskID 0, no action) or a task's rule.
func assetRuleChange(e db.RuleEdit[db.AssetInterceptRule], taskID int64) ruleChange {
	return ruleChange{id: e.After.ID, taskID: taskID, kind: e.After.Kind, hasAction: taskID > 0,
		actionBefore: e.Before.Action, actionAfter: e.After.Action, enabledBefore: e.Before.Enabled, enabledAfter: e.After.Enabled}
}

// auditRuleChanged records who edited or switched a rule. It is only called for a write
// that changed a row: the rule's author stays the one who added it, so this event is the
// only record that somebody else widened or enabled it.
func (s *Server) auditRuleChanged(r *http.Request, reason string, c ruleChange) {
	detail := map[string]any{"rule_id": c.id, "kind": c.kind,
		"enabled_before": c.enabledBefore, "enabled_after": c.enabledAfter}
	if c.taskID > 0 {
		detail["task_id"] = c.taskID
	}
	if c.hasAction {
		detail["action_before"], detail["action_after"] = c.actionBefore, c.actionAfter
	}
	s.auditDecision(r, auditEventDecisionRuleChanged, reason, detail)
}

// idDetail is a detail with one id in it.
func idDetail(key string, id int64) map[string]any {
	return map[string]any{key: id}
}

func itoa(id int64) string { return strconv.FormatInt(id, 10) }
