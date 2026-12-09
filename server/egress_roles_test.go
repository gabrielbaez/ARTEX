package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// egressEnv is a server with a database and one user of each role, served by
// the production chain, so every request below is held to its route permission
// first and to the handler's own role checks after.
type egressEnv struct {
	t                                     *testing.T
	s                                     *Server
	operator, approver, admin             string
	operatorUser, approverUser, adminUser *db.User
	do                                    func(method, path, body, token string) (int, string)
}

func newEgressEnv(t *testing.T) *egressEnv {
	t.Helper()
	s, _ := sessionTestServer(t)
	h := s.Handler()
	s.engine = NewEngine(s.m)
	s.chatBusy = map[string]bool{}
	s.chatCancel = map[string]context.CancelCauseFunc{}
	e := &egressEnv{t: t, s: s}
	e.operatorUser, e.operator = gateUser(t, s, "egress-operator", db.RoleOperator)
	e.approverUser, e.approver = gateUser(t, s, "egress-approver", db.RoleOperator, db.RoleApprover)
	e.adminUser, e.admin = gateUser(t, s, "egress-admin", db.RoleOperator, db.RoleAdmin)
	e.do = func(method, path, body, token string) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.RemoteAddr = "203.0.113.13:4000"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	return e
}

// refused fails unless the request is answered with the fixed 403.
func (e *egressEnv) refused(what, method, path, body, token string) {
	e.t.Helper()
	code, resp := e.do(method, path, body, token)
	if code != 403 || !strings.Contains(resp, `"Forbidden"`) {
		e.t.Errorf("%s: status %d %s, want the fixed 403", what, code, resp)
	}
}

// reached fails if the request was stopped by a role check (401 or 403) or
// answered with a status other than want, and returns the body.
func (e *egressEnv) reached(what, method, path, body, token string, want int) string {
	e.t.Helper()
	code, resp := e.do(method, path, body, token)
	if code == 401 || code == 403 || code != want {
		e.t.Errorf("%s: status %d %s, want %d", what, code, resp, want)
	}
	return resp
}

func jsonID(t *testing.T, body string) int64 {
	t.Helper()
	var v struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(body), &v); err != nil || v.ID <= 0 {
		t.Fatalf("no id in %s (%v)", body, err)
	}
	return v.ID
}

const (
	allowRule = `{"enabled":true,"action":"allow","kind":"exact_domain","pattern":"allowed.example.test"}`
	blockRule = `{"enabled":true,"action":"block","kind":"exact_domain","pattern":"blocked.example.test"}`
)

// Task creation: an allow rule, or opting a scoped task out of the gate it
// gets by default, needs the approver role; a block rule, a gate left on, an
// unscoped task without the gate (its default) and linked companies do not.
// The body carries a bad source task id, so a request that passes the check is
// answered 400 and no task is created.
func TestTaskCreateEgressNeedsApprover(t *testing.T) {
	e := newEgressEnv(t)
	body := func(extra string) string { return `{"description":"x","source_task_ids":["bad"],` + extra + `}` }
	for _, c := range []struct {
		name, extra string
		operatorOK  bool
	}{
		{"an allow rule", `"intercept_rules":[` + allowRule + `]`, false},
		{"an allow rule among block rules", `"intercept_rules":[` + blockRule + `,` + allowRule + `]`, false},
		{"gate off on a task with block rules", `"target_gate":false,"intercept_rules":[` + blockRule + `]`, false},
		{"gate off on a task with companies", `"target_gate":false,"company_ids":[1]`, false},
		{"a block rule", `"intercept_rules":[` + blockRule + `]`, true},
		{"gate on with block rules", `"target_gate":true,"intercept_rules":[` + blockRule + `]`, true},
		{"gate off on an unscoped task", `"target_gate":false`, true},
		{"linked companies", `"company_ids":[1]`, true},
		{"no scope", `"name":"plain"`, true},
	} {
		if c.operatorOK {
			e.reached(c.name+" as an operator", "POST", "/api/tasks", body(c.extra), e.operator, 400)
		} else {
			e.refused(c.name+" as an operator", "POST", "/api/tasks", body(c.extra), e.operator)
		}
		e.reached(c.name+" as an approver", "POST", "/api/tasks", body(c.extra), e.approver, 400)
	}
}

// PATCH /tasks/{id}: any switch of the gate to false needs the approver role
// and leaves it on when refused; switching it on does not.
func TestTaskPatchGateOffNeedsApprover(t *testing.T) {
	e := newEgressEnv(t)
	on := true
	task, err := e.s.m.CreateTaskWithOptions("gate", "goal", db.TaskCreateOptions{TargetGate: &on})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.s.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	path := "/api/tasks/" + task.ID
	e.refused("gate off as an operator", "PATCH", path, `{"target_gate":false}`, e.operator)
	if !task.targetGate.Load() {
		t.Fatal("an operator switched the task gate off")
	}
	e.reached("rename as an operator", "PATCH", path, `{"name":"renamed"}`, e.operator, 200)
	e.reached("gate on as an operator", "PATCH", path, `{"target_gate":true}`, e.operator, 200)
	e.reached("gate off as an approver", "PATCH", path, `{"target_gate":false}`, e.approver, 200)
	if task.targetGate.Load() {
		t.Error("an approver could not switch the task gate off")
	}
	e.reached("gate on again as an operator", "PATCH", path, `{"target_gate":true}`, e.operator, 200)
}

// The same for a conversation's gate.
func TestConversationGateOffNeedsApprover(t *testing.T) {
	e := newEgressEnv(t)
	c, err := e.s.m.pg.CreateConversationOwned(&e.operatorUser.ID, "auto", "gate", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.s.m.pg.DeleteConversation(c.ID) })
	path := fmt.Sprintf("/api/conversations/%d", c.ID)
	gate := func() bool {
		got, err := e.s.m.pg.GetConversation(c.ID)
		if err != nil || got == nil {
			t.Fatalf("conversation: %v %v", got, err)
		}
		return got.TargetGate
	}
	e.refused("gate off as an operator", "PATCH", path, `{"target_gate":false}`, e.operator)
	if !gate() {
		t.Fatal("an operator switched the conversation gate off")
	}
	e.reached("rename as an operator", "PATCH", path, `{"title":"renamed"}`, e.operator, 200)
	e.reached("gate on as an operator", "PATCH", path, `{"target_gate":true}`, e.operator, 200)
	// The approver is the chat's owner too, or the chat is not theirs to change.
	if _, _, err := e.s.m.pg.AssignConversationOwner(c.ID, e.approverUser.ID); err != nil {
		t.Fatal(err)
	}
	e.reached("gate off as an approver", "PATCH", path, `{"target_gate":false}`, e.approver, 200)
	if gate() {
		t.Error("an approver could not switch the conversation gate off")
	}
}

// Task templates: their allow rules are copied into tasks, so adding one, when
// the template is created or changed, needs the approver role.
func TestTaskTemplateAllowRulesNeedApprover(t *testing.T) {
	e := newEgressEnv(t)
	create := func(name, rule, token string) (int, string) {
		return e.do("POST", "/api/task-templates", fmt.Sprintf(`{"name":%q,"description":"d","goal":"g","intercept_rules":[%s]}`, name, rule), token)
	}
	var ids []int64
	t.Cleanup(func() {
		for _, id := range ids {
			_, _ = e.s.m.pg.DeleteTaskTemplate(id)
		}
	})
	if code, body := create("egress block", blockRule, e.operator); code != 201 {
		t.Fatalf("block-rule template as an operator: status %d %s", code, body)
	} else {
		ids = append(ids, jsonID(t, body))
	}
	if code, _ := create("egress allow op", allowRule, e.operator); code != 403 {
		t.Errorf("allow-rule template as an operator: status %d, want 403", code)
	}
	code, body := create("egress allow appr", allowRule, e.approver)
	if code != 201 {
		t.Fatalf("allow-rule template as an approver: status %d %s", code, body)
	}
	allowID := jsonID(t, body)
	ids = append(ids, allowID)

	blockID := ids[0]
	patch := func(id int64, rule, token string) int {
		code, _ := e.do("PATCH", fmt.Sprintf("/api/task-templates/%d", id), `{"intercept_rules":[`+rule+`]}`, token)
		return code
	}
	if got := patch(blockID, allowRule, e.operator); got != 403 {
		t.Errorf("adding an allow rule to a template as an operator: status %d, want 403", got)
	}
	if got := patch(blockID, blockRule, e.operator); got != 200 {
		t.Errorf("block rule patch as an operator: status %d, want 200", got)
	}
	if got := patch(blockID, allowRule, e.approver); got != 200 {
		t.Errorf("adding an allow rule to a template as an approver: status %d, want 200", got)
	}
	// Taking the allow rules away is no grant.
	if got := patch(allowID, blockRule, e.operator); got != 200 {
		t.Errorf("replacing allow rules by block rules as an operator: status %d, want 200", got)
	}
}

// A task's own rules: allow rules, created, edited into or switched on, need
// the approver role; block rules, and switching an allow rule off, do not.
func TestTaskInterceptRulesAllowNeedApprover(t *testing.T) {
	e := newEgressEnv(t)
	task, err := e.s.m.CreateTaskWithOptions("rules", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.s.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	base := "/api/tasks/" + task.ID + "/intercept-rules"

	e.refused("allow rule as an operator", "POST", base, allowRule, e.operator)
	blockID := jsonID(t, e.reached("block rule as an operator", "POST", base, blockRule, e.operator, 200))
	allowID := jsonID(t, e.reached("allow rule as an approver", "POST", base, allowRule, e.approver, 200))

	rule := func(id int64) string { return fmt.Sprintf("%s/%d", base, id) }
	e.refused("editing a rule into an allow rule as an operator", "PUT", rule(blockID), allowRule, e.operator)
	e.reached("editing a block rule as an operator", "PUT", rule(blockID), blockRule, e.operator, 200)
	e.reached("switching an allow rule off as an operator", "POST", rule(allowID)+"/toggle", `{"enabled":false}`, e.operator, 200)
	e.refused("switching an allow rule on as an operator", "POST", rule(allowID)+"/toggle", `{"enabled":true}`, e.operator)
	e.reached("switching an allow rule on as an approver", "POST", rule(allowID)+"/toggle", `{"enabled":true}`, e.approver, 200)
	e.reached("switching a block rule on as an operator", "POST", rule(blockID)+"/toggle", `{"enabled":true}`, e.operator, 200)
}

// An agent bound to a platform tool (create_mcp, create_custom_tool, ...) can do
// what only an admin may over HTTP, so only an admin creates a conversation
// with it or sends it a message, including one an admin created earlier; an
// agent without such a binding stays open to operators.
func TestAgentWithPlatformToolsNeedsAdmin(t *testing.T) {
	e := newEgressEnv(t)
	pg := e.s.m.pg
	for _, key := range []string{"egress_plain", "egress_platform"} {
		if _, err := pg.CreateAgent(key, key, "test"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteAgent(key) })
	}
	tool, err := pg.GetTool("create_mcp")
	if err != nil {
		t.Fatal(err)
	}
	if tool == nil {
		if err := pg.SeedTool("create_mcp", "test", nil, nil); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM tools WHERE key='create_mcp'`) })
	}
	t.Cleanup(func() { _ = pg.RemoveAgentFromToolBindings("egress_platform") })
	bind := func() {
		if err := pg.AddAgentToToolBinding("egress_platform", []string{"create_mcp"}); err != nil {
			t.Fatal(err)
		}
	}
	create := func(agent, token string) (int, string) {
		return e.do("POST", "/api/conversations", fmt.Sprintf(`{"agent_key":%q}`, agent), token)
	}
	send := func(id int64, token string) int {
		code, _ := e.do("POST", fmt.Sprintf("/api/conversations/%d/messages", id), `{"message":"hello"}`, token)
		return code
	}

	if code, _ := create("egress_platform", e.operator); code != 200 {
		t.Errorf("an agent without platform tools as an operator: status %d, want 200", code)
	}
	bind()
	if code, body := create("egress_platform", e.operator); code != 403 {
		t.Errorf("an agent with platform tools as an operator: status %d %s, want 403", code, body)
	}
	if code, body := create("egress_platform", e.approver); code != 403 {
		t.Errorf("an agent with platform tools as an approver: status %d %s, want 403", code, body)
	}
	code, body := create("egress_platform", e.admin)
	if code != 200 {
		t.Fatalf("an agent with platform tools as an admin: status %d %s, want 200", code, body)
	}
	adminConv := jsonID(t, body)
	t.Cleanup(func() { _ = pg.DeleteConversation(adminConv) })
	if code, body := create("egress_plain", e.operator); code != 200 {
		t.Errorf("a plain agent as an operator: status %d %s, want 200", code, body)
	} else {
		id := jsonID(t, body)
		t.Cleanup(func() { _ = pg.DeleteConversation(id) })
	}

	// The conversation an admin made is private: an operator is told it does not exist. Once an
	// admin gives it to the operator it is theirs, and the agent's platform tools still keep
	// them out. With no LLM configured an admin's message is answered 503, which is past the gate.
	if got := send(adminConv, e.operator); got != 404 {
		t.Errorf("message to an admin's private conversation as an operator: status %d, want 404", got)
	}
	if got := send(adminConv, e.admin); got == 401 || got == 403 || got == 404 {
		t.Errorf("message to it as its owner, an admin: status %d, want it to get through", got)
	}
	if code, body := e.do("PUT", fmt.Sprintf("/api/conversations/%d/owner", adminConv), fmt.Sprintf(`{"user_id":%d}`, e.operatorUser.ID), e.admin); code != 200 {
		t.Fatalf("assign the conversation to the operator: status %d %s", code, body)
	}
	if got := send(adminConv, e.operator); got != 403 {
		t.Errorf("message to an admin's platform-tool conversation as an operator: status %d, want 403", got)
	}
	if got := send(adminConv, e.admin); got != 403 {
		t.Errorf("message to it as an admin who no longer owns it: status %d, want 403", got)
	}
	// An agent unbound afterwards is open to the operator again; bound once
	// more, an existing conversation is refused again.
	if err := pg.RemoveAgentFromToolBindings("egress_platform"); err != nil {
		t.Fatal(err)
	}
	if got := send(adminConv, e.operator); got == 401 || got == 403 {
		t.Errorf("message after the platform tool was unbound: status %d, want it to get through", got)
	}
	bind()
	if got := send(adminConv, e.operator); got != 403 {
		t.Errorf("message after the platform tool was bound again: status %d, want 403", got)
	}
	// A disabled tool is not bound as far as the agent is concerned.
	if _, err := pg.Exec(`UPDATE tools SET enabled=false WHERE key='create_mcp'`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`UPDATE tools SET enabled=true WHERE key='create_mcp'`) })
	if got := send(adminConv, e.operator); got == 401 || got == 403 {
		t.Errorf("message with the platform tool disabled: status %d, want it to get through", got)
	}
}

// bindPlatformTool binds create_mcp, a platform tool, to agentKey for the
// test and puts the tool's bindings back as they were afterwards.
func bindPlatformTool(t *testing.T, pg *db.DB, agentKey string) {
	t.Helper()
	tool, err := pg.GetTool("create_mcp")
	if err != nil {
		t.Fatal(err)
	}
	if tool == nil {
		if err := pg.SeedTool("create_mcp", "test", nil, nil); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM tools WHERE key='create_mcp'`) })
		if tool, err = pg.GetTool("create_mcp"); err != nil || tool == nil {
			t.Fatalf("seeded tool: %v %v", tool, err)
		}
	}
	before, _ := json.Marshal(tool.Agents)
	t.Cleanup(func() { _, _ = pg.Exec(`UPDATE tools SET agents=$1::jsonb WHERE key='create_mcp'`, string(before)) })
	if err := pg.AddAgentToToolBinding(agentKey, []string{"create_mcp"}); err != nil {
		t.Fatal(err)
	}
}

// The other two ways a request runs an agent for a user: a task's chat (the
// main agent) and a finding retest. Both are refused for an operator once the
// agent is bound to a platform tool, and reach their own checks for an admin.
func TestTaskChatAndRetestWithPlatformToolsNeedAdmin(t *testing.T) {
	e := newEgressEnv(t)
	pg := e.s.m.pg
	if err := e.s.seedFindingRetester(); err != nil {
		t.Fatal(err)
	}
	fid, err := pg.AddFinding(0, 0, "egress-retest", "retest gate", "high", "summary", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.DeleteFinding(fid) })
	retest := fmt.Sprintf("/api/exploration/findings/%d/retests", fid)
	const chat = "/api/chat?task=no-such-task"

	// Not bound: an operator gets past the gate and is stopped by what the
	// request itself needs (no such task; retest tools not enabled).
	e.reached("task chat as an operator, no platform tool", "POST", chat, `{"message":"hi"}`, e.operator, 404)
	if code, body := e.do("POST", retest, `{}`, e.operator); code == 401 || code == 403 {
		t.Errorf("retest as an operator, no platform tool: status %d %s, want it to get through", code, body)
	}

	bindPlatformTool(t, pg, "mainagent")
	bindPlatformTool(t, pg, db.FindingRetestAgentKey)
	e.refused("task chat as an operator", "POST", chat, `{"message":"hi"}`, e.operator)
	e.refused("task chat as an approver", "POST", chat, `{"message":"hi"}`, e.approver)
	e.reached("task chat as an admin", "POST", chat, `{"message":"hi"}`, e.admin, 404)
	e.refused("retest as an operator", "POST", retest, `{}`, e.operator)
	if code, body := e.do("POST", retest, `{}`, e.admin); code == 401 || code == 403 {
		t.Errorf("retest as an admin: status %d %s, want it to get through", code, body)
	}
}
