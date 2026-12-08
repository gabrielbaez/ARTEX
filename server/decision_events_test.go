package server

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// decisionEnv is the production handler with an approver and an admin signed in, and the
// audit log read from the point the test started, so each test sees only its own events.
type decisionEnv struct {
	*egressEnv
	approver, admin       *db.User
	approverTok, adminTok string
	since                 int64
}

func newDecisionEnv(t *testing.T) *decisionEnv {
	t.Helper()
	e := &decisionEnv{egressEnv: newEgressEnv(t)}
	e.approver, e.approverTok = gateUser(t, e.s, "decision-approver", db.RoleOperator, db.RoleApprover)
	e.admin, e.adminTok = gateUser(t, e.s, "decision-admin", db.RoleOperator, db.RoleAdmin)
	rows, err := e.s.m.pg.ListAudit(0, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) > 0 {
		e.since = rows[0].ID
	}
	return e
}

// events are the events of this test with that name, oldest first.
func (e *decisionEnv) events(event string) []db.AuditEvent {
	e.t.Helper()
	rows, err := e.s.m.pg.ListAudit(0, db.AuditListMax, event)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []db.AuditEvent
	for i := len(rows) - 1; i >= 0; i-- {
		if rows[i].ID > e.since {
			out = append(out, rows[i])
		}
	}
	return out
}

// one is the single event with that name, written by user, with that reason.
func (e *decisionEnv) one(event, reason string, user *db.User) db.AuditEvent {
	e.t.Helper()
	got := e.events(event)
	if len(got) != 1 {
		e.t.Fatalf("%d %s events, want 1: %+v", len(got), event, got)
	}
	ev := got[0]
	if ev.Reason != reason || ev.Outcome != db.AuditSuccess {
		e.t.Fatalf("%s = %s/%q, want success/%q", event, ev.Outcome, ev.Reason, reason)
	}
	if ev.ActorUserID == nil || *ev.ActorUserID != user.ID || ev.ActorUsername != user.Username {
		e.t.Fatalf("%s actor = %v/%q, want user %d (%s)", event, ev.ActorUserID, ev.ActorUsername, user.ID, user.Username)
	}
	return ev
}

// noSecrets fails if any event of the test carries text that must never be logged.
func (e *decisionEnv) noSecrets(secrets ...string) {
	e.t.Helper()
	rows, err := e.s.m.pg.ListAudit(0, db.AuditListMax, "")
	if err != nil {
		e.t.Fatal(err)
	}
	for _, row := range rows {
		if row.ID <= e.since {
			continue
		}
		raw, _ := json.Marshal(row)
		for _, secret := range secrets {
			if strings.Contains(string(raw), secret) {
				e.t.Errorf("event %s carries %q: %s", row.Event, secret, raw)
			}
		}
	}
}

func detailInt(t *testing.T, ev db.AuditEvent, key string) int64 {
	t.Helper()
	v, ok := ev.Detail[key].(float64)
	if !ok {
		t.Fatalf("%s detail has no number %q: %+v", ev.Event, key, ev.Detail)
	}
	return int64(v)
}

func detailStr(t *testing.T, ev db.AuditEvent, key string) string {
	t.Helper()
	v, ok := ev.Detail[key].(string)
	if !ok {
		t.Fatalf("%s detail has no text %q: %+v", ev.Event, key, ev.Detail)
	}
	return v
}

func (e *decisionEnv) task(name string) *Task {
	e.t.Helper()
	on := true
	task, err := e.s.m.CreateTaskWithOptions(name, "goal for "+name, db.TaskCreateOptions{TargetGate: &on})
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _, _ = e.s.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	return task
}

func (e *decisionEnv) pending(taskID, tool, input string) int64 {
	e.t.Helper()
	id, err := e.s.m.pg.CreateInterceptPending(0, 0, taskID, "worker", tool, []byte(input), "rule says ask")
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _, _ = e.s.m.pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
	return id
}

func (e *decisionEnv) pendingUser(id int64) *int64 {
	e.t.Helper()
	var by *int64
	if err := e.s.m.pg.QueryRow(`SELECT decided_by_user_id FROM intercept_pending WHERE id=$1`, id).Scan(&by); err != nil {
		e.t.Fatal(err)
	}
	return by
}

// A person's decision on an approval request is recorded for the person who took it, as
// the column next to the text and as an event, once; a decision that did not take effect
// writes nothing, and nothing in the event holds the request.
func TestInterceptDecisionEvents(t *testing.T) {
	e := newDecisionEnv(t)
	task := e.task("decision events")
	const secretCommand = "decision-secret-token-7f3a"
	input := `{"command":"echo ` + secretCommand + `"}`

	allowed := e.pending(task.ID, "Bash", input)
	e.reached("allow", "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", allowed), `{"decision":"allowed"}`, e.approverTok, 200)
	ev := e.one("decision.intercept", "allow", e.approver)
	if detailInt(t, ev, "pending_id") != allowed || strconv.FormatInt(detailInt(t, ev, "task_id"), 10) != task.ID || detailStr(t, ev, "tool") != "Bash" {
		t.Fatalf("detail = %+v, want pending %d, task %s, tool Bash", ev.Detail, allowed, task.ID)
	}
	if by := e.pendingUser(allowed); by == nil || *by != e.approver.ID {
		t.Fatalf("decided_by_user_id = %v, want the approver %d", by, e.approver.ID)
	}

	// Deciding again is refused and writes nothing.
	if code, _ := e.do("POST", fmt.Sprintf("/api/intercept/pending/%d/decide", allowed), `{"decision":"denied"}`, e.approverTok); code != 409 {
		t.Fatalf("second decision: status %d, want 409", code)
	}
	if n := len(e.events("decision.intercept")); n != 1 {
		t.Fatalf("%d decision.intercept events after a refused decision, want 1", n)
	}

	denied := e.pending(task.ID, "Bash", input)
	e.reached("deny", "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", denied), `{"decision":"denied"}`, e.approverTok, 200)
	got := e.events("decision.intercept")
	if len(got) != 2 || got[1].Reason != "deny" || got[1].ActorUserID == nil || *got[1].ActorUserID != e.approver.ID {
		t.Fatalf("events after a denial = %+v", got)
	}

	// A batch writes one event per request that was decided, and none for one that failed.
	b1, b2 := e.pending(task.ID, "Bash", input), e.pending(task.ID, "Bash", input)
	body := fmt.Sprintf(`{"ids":[%d,%d,%d],"decision":"allowed"}`, b1, b2, allowed)
	resp := e.reached("batch", "POST", "/api/intercept/pending/batch-decide", body, e.approverTok, 200)
	if !strings.Contains(resp, `"decided":2`) || !strings.Contains(resp, `"failed":1`) {
		t.Fatalf("batch response = %s, want 2 decided and 1 failed", resp)
	}
	if n := len(e.events("decision.intercept")); n != 4 {
		t.Fatalf("%d decision.intercept events after the batch, want 4", n)
	}
	for _, id := range []int64{b1, b2} {
		if by := e.pendingUser(id); by == nil || *by != e.approver.ID {
			t.Fatalf("batch decided_by_user_id of %d = %v, want %d", id, by, e.approver.ID)
		}
	}
	e.noSecrets(secretCommand, "tool_input")
}

// "Always allow" is the admin's decision on the request and adds a rule: both are
// recorded, the rule names its creator, and the command prefix is in neither event.
func TestAlwaysAllowEvents(t *testing.T) {
	e := newDecisionEnv(t)
	task := e.task("always allow events")
	const word = "alwaysprobe"
	id := e.pending(task.ID, "Bash", `{"command":"echo `+word+`"}`)
	// The rule is made for the prefix "echo", not for the probe word. Clear a rule left by
	// an earlier run first, since an existing rule would make this click add nothing.
	const ruleName = "always-allow: echo"
	clearRule := func() { _, _ = e.s.m.pg.Exec(`DELETE FROM intercept_rules WHERE name=$1`, ruleName) }
	clearRule()
	t.Cleanup(clearRule)

	path := fmt.Sprintf("/api/intercept/pending/%d/always-allow", id)
	e.reached("always allow", "POST", path, ``, e.adminTok, 200)
	ev := e.one("decision.intercept", "always_allow", e.admin)
	if detailInt(t, ev, "pending_id") != id {
		t.Fatalf("detail = %+v", ev.Detail)
	}
	rule := e.one("decision.rule_added", "always_allow", e.admin)
	ruleID := detailInt(t, rule, "rule_id")
	var creator *int64
	if err := e.s.m.pg.QueryRow(`SELECT created_by_user_id FROM intercept_rules WHERE id=$1`, ruleID).Scan(&creator); err != nil || creator == nil || *creator != e.admin.ID {
		t.Fatalf("rule creator = %v, %v; want the admin %d", creator, err, e.admin.ID)
	}

	// Asking again finds the rule: the click is a decision, but no rule is added.
	e.reached("always allow again", "POST", path, ``, e.adminTok, 200)
	if n := len(e.events("decision.intercept")); n != 2 {
		t.Fatalf("%d decision.intercept events after the second click, want 2", n)
	}
	if n := len(e.events("decision.rule_added")); n != 1 {
		t.Fatalf("%d decision.rule_added events after the second click, want 1", n)
	}
	e.noSecrets(word)
}

// Every list of rules records who added one and who removed one; removing a rule that is
// not there records nothing.
func TestRuleEvents(t *testing.T) {
	e := newDecisionEnv(t)
	pg := e.s.m.pg
	stamp := time.Now().UnixNano()

	// Tool rules (admin).
	body := `{"name":"decision rule","match_target":"tool_name","match_type":"string","pattern":"DecisionProbe","action":"deny","message":"m","priority":1,"enabled":false,"timeout_enabled":false,"timeout_seconds":0,"timeout_action":"deny"}`
	ruleID := jsonID(t, e.reached("tool rule", "POST", "/api/intercept/rules", body, e.adminTok, 200))
	t.Cleanup(func() { _ = pg.DeleteInterceptRule(ruleID) })
	added := e.one("decision.rule_added", "tool_rule", e.admin)
	if detailInt(t, added, "rule_id") != ruleID || detailStr(t, added, "action") != "deny" {
		t.Fatalf("rule_added detail = %+v", added.Detail)
	}
	var creator *int64
	if err := pg.QueryRow(`SELECT created_by_user_id FROM intercept_rules WHERE id=$1`, ruleID).Scan(&creator); err != nil || creator == nil || *creator != e.admin.ID {
		t.Fatalf("tool rule creator = %v, %v", creator, err)
	}
	e.reached("remove tool rule", "DELETE", fmt.Sprintf("/api/intercept/rules/%d", ruleID), ``, e.adminTok, 200)
	removed := e.events("decision.rule_removed")
	if len(removed) != 1 || removed[0].Reason != "tool_rule" || detailInt(t, removed[0], "rule_id") != ruleID {
		t.Fatalf("rule_removed after removing a tool rule = %+v", removed)
	}
	e.reached("remove it again", "DELETE", fmt.Sprintf("/api/intercept/rules/%d", ruleID), ``, e.adminTok, 200)
	if n := len(e.events("decision.rule_removed")); n != 1 {
		t.Fatalf("%d rule_removed events after removing a rule that was gone, want 1", n)
	}

	// Asset rules (admin).
	assetBody := fmt.Sprintf(`{"enabled":true,"kind":"exact_domain","pattern":"rule-%d.example.test","note":"n"}`, stamp)
	assetID := jsonID(t, e.reached("asset rule", "POST", "/api/asset-intercept/rules", assetBody, e.adminTok, 200))
	t.Cleanup(func() { _ = pg.DeleteAssetInterceptRule(assetID) })
	var assetCreator *int64
	if err := pg.QueryRow(`SELECT created_by_user_id FROM asset_intercept_rules WHERE id=$1`, assetID).Scan(&assetCreator); err != nil || assetCreator == nil || *assetCreator != e.admin.ID {
		t.Fatalf("asset rule creator = %v, %v", assetCreator, err)
	}
	e.reached("remove asset rule", "DELETE", fmt.Sprintf("/api/asset-intercept/rules/%d", assetID), ``, e.adminTok, 200)

	// A task's own rules: an allow rule is an approver's decision.
	task := e.task("rule events")
	base := "/api/tasks/" + task.ID + "/intercept-rules"
	taskRule := jsonID(t, e.reached("task allow rule", "POST", base, allowRule, e.approverTok, 200))
	var taskCreator *int64
	if err := pg.QueryRow(`SELECT created_by_user_id FROM task_intercept_rules WHERE id=$1`, taskRule).Scan(&taskCreator); err != nil || taskCreator == nil || *taskCreator != e.approver.ID {
		t.Fatalf("task rule creator = %v, %v; want the approver %d", taskCreator, err, e.approver.ID)
	}
	e.reached("remove task rule", "DELETE", fmt.Sprintf("%s/%d", base, taskRule), ``, e.approverTok, 200)

	if got := e.events("decision.rule_added"); len(got) != 3 || got[0].Reason != "tool_rule" || got[1].Reason != "asset_rule" || got[2].Reason != "task_rule" {
		t.Fatalf("rule_added events = %+v, want tool, asset, task", got)
	}
	taskAdded := e.events("decision.rule_added")[2]
	if taskAdded.ActorUserID == nil || *taskAdded.ActorUserID != e.approver.ID || detailStr(t, taskAdded, "action") != "allow" {
		t.Fatalf("task rule event = %+v, want the approver and an allow rule", taskAdded)
	}
	if got := e.events("decision.rule_removed"); len(got) != 3 || got[1].Reason != "asset_rule" || got[2].Reason != "task_rule" {
		t.Fatalf("rule_removed events = %+v, want tool, asset, task", got)
	}
	e.noSecrets(`"pattern"`, "DecisionProbe", "allowed.example.test", fmt.Sprintf("rule-%d.example.test", stamp))
}

// A revoked pin is recorded for the person who revoked it, in the pin's column and as an
// event; revoking a pin that is not active writes nothing, and a pin that a task deletion
// revokes names nobody.
func TestPinRevokeEvents(t *testing.T) {
	e := newDecisionEnv(t)
	pg := e.s.m.pg
	task := e.task("pin events")
	scope := db.TargetScopeRef{TaskID: mustAtoi64(t, task.ID)}

	open := func(host string) db.TargetPin {
		t.Helper()
		id, _, err := pg.FindOrCreateTargetRequest(db.TargetRequest{
			Scope: scope, Host: host, Port: 443, AgentName: "worker", ToolName: "WebFetch",
			ToolInput: []byte(`{"url":"https://` + host + `/"}`), Reason: "not approved",
			Audit: &db.InterceptAudit{Targets: []db.InterceptTarget{{Host: host, Port: 443, Kind: "domain", ResolvedIPs: []string{"203.0.113.7"}, Resolver: "system", ResolvedAt: time.Now().UTC(), Reason: "no_pin", Outcome: "requested"}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		pin, ok, err := pg.ResolveTargetRequest(id, true, "approver", "198.51.100.9")
		if err != nil || !ok || pin == nil {
			t.Fatalf("approve %s: pin=%+v ok=%v err=%v", host, pin, ok, err)
		}
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM target_pins WHERE id=$1`, pin.ID) })
		return *pin
	}
	pin := open("pinned.example.com")
	path := fmt.Sprintf("/api/tasks/%s/target-pins/%d/revoke", task.ID, pin.ID)
	e.reached("revoke", "POST", path, ``, e.approverTok, 200)
	ev := e.one("decision.pin_revoked", "task", e.approver)
	if detailInt(t, ev, "pin_id") != pin.ID || detailStr(t, ev, "target") != "pinned.example.com:443" || detailInt(t, ev, "task_id") != scope.TaskID {
		t.Fatalf("detail = %+v", ev.Detail)
	}
	var revoker *int64
	if err := pg.QueryRow(`SELECT revoked_by_user_id FROM target_pins WHERE id=$1`, pin.ID).Scan(&revoker); err != nil || revoker == nil || *revoker != e.approver.ID {
		t.Fatalf("revoked_by_user_id = %v, %v; want %d", revoker, err, e.approver.ID)
	}
	e.reached("revoke again", "POST", path, ``, e.approverTok, 200)
	e.reached("revoke a pin that does not exist", "POST", fmt.Sprintf("/api/tasks/%s/target-pins/999999999/revoke", task.ID), ``, e.approverTok, 404)
	if n := len(e.events("decision.pin_revoked")); n != 1 {
		t.Fatalf("%d pin_revoked events after revoking one pin, want 1", n)
	}

	// A conversation's pin.
	conv, err := pg.CreateConversationGated("auto", "pin events", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteConversation(conv.ID) })
	convScope := db.TargetScopeRef{ConversationID: conv.ID}
	scope = convScope
	convPin := open("conv.example.com")
	e.reached("revoke a conversation pin", "POST", fmt.Sprintf("/api/conversations/%d/target-pins/%d/revoke", conv.ID, convPin.ID), ``, e.approverTok, 200)
	got := e.events("decision.pin_revoked")
	if len(got) != 2 || got[1].Reason != "conversation" || detailInt(t, got[1], "conversation_id") != conv.ID {
		t.Fatalf("pin_revoked events = %+v, want a second one for the conversation", got)
	}
}

func mustAtoi64(t *testing.T, s string) int64 {
	t.Helper()
	var n int64
	if _, err := fmt.Sscan(s, &n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The exemption list is a target-gate decision: the event names the admin, and so does the
// log row.
func TestExemptionListEvents(t *testing.T) {
	e := newDecisionEnv(t)
	pg := e.s.m.pg
	before, _, err := pg.TargetExemptions()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.ReplaceTargetExemptions(before, "test cleanup", "") })
	e.reached("exemptions", "PUT", "/api/target-gate/exemptions", `{"exemptions":[{"host":"exempt.example.com","port":443}]}`, e.adminTok, 200)
	ev := e.one("decision.target_gate", "exemptions", e.admin)
	if detailInt(t, ev, "count") != 1 {
		t.Fatalf("detail = %+v", ev.Detail)
	}
	var by *int64
	if err := pg.QueryRow(`SELECT changed_by_user_id FROM target_gate_exemption_log ORDER BY id DESC LIMIT 1`).Scan(&by); err != nil || by == nil || *by != e.admin.ID {
		t.Fatalf("exemption log changed_by_user_id = %v, %v; want %d", by, err, e.admin.ID)
	}
}

// A press on a button in a chat app is not an ARTEX user: the event names the chat user and
// carries no user id.
func TestChatPressEventHasNoUser(t *testing.T) {
	e := newDecisionEnv(t)
	task := e.task("chat press")
	id := e.pending(task.ID, "Bash", `{"command":"id"}`)
	e.s.auditInterceptDecisionFromChat(id, false, "telegram:42", "chat_telegram")
	got := e.events("decision.intercept")
	if len(got) != 1 || got[0].Reason != "deny" || got[0].ActorUserID != nil || got[0].ActorUsername != "telegram:42" || detailStr(t, got[0], "via") != "chat_telegram" {
		t.Fatalf("chat press event = %+v", got)
	}
}

// Every writer of a decision names the person: the variants that record nobody are for
// rules, the model and the system, so no handler in this package calls them. This is the
// list of replaced sites made checkable: a handler written later with the old call fails
// here instead of silently recording no one.
func TestDecisionWritersNameTheUser(t *testing.T) {
	assertNoCalls(t, []string{
		".Decide(",
		".CreateInterceptRule(",
		".CreateAssetInterceptRule(",
		".CreateTaskInterceptRule(",
		".DeleteInterceptRule(",
		".DeleteAssetInterceptRule(",
		".DeleteTaskInterceptRule(",
		".RevokeTargetPin(",
		".SetExemptions(",
		".ReplaceTargetExemptions(",
	})
}

// assertNoCalls fails for each non-test server file that calls one of the given
// actor-less writers. A store made with WithActor carries the user, so a call on
// the same line as WithActor names one.
func assertNoCalls(t *testing.T, banned []string) {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for n, line := range strings.Split(string(src), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "//") || strings.Contains(line, "WithActor(") {
				continue
			}
			for _, call := range banned {
				if strings.Contains(line, call) {
					t.Errorf("%s:%d calls %s, which records no user; use the variant that names one", f, n+1, strings.TrimSuffix(call, "("))
				}
			}
		}
	}
}
