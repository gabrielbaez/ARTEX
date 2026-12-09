package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Scope an approver adds to a task names the approver, in the row and as an event; the
// agent's coverage names nobody; removing a row is recorded once and a row that is not
// there is not.
func TestTaskScopeEvents(t *testing.T) {
	e := newDecisionEnv(t)
	task := e.task("scope events")
	host := fmt.Sprintf("scope-%d.example.test", time.Now().UnixNano())
	base := "/api/tasks/" + task.ID + "/scope"

	e.reached("add scope", "POST", base, fmt.Sprintf(`{"kind":"subdomain","value":%q,"reason":"r"}`, host), e.approverTok, 200)
	ev := e.one("decision.scope_approved", "task", e.approver)
	if strconv.FormatInt(detailInt(t, ev, "task_id"), 10) != task.ID || detailStr(t, ev, "kind") != "subdomain" || detailStr(t, ev, "value") != host {
		t.Fatalf("detail = %+v", ev.Detail)
	}
	var rowID int64
	var approver *int64
	if err := e.s.m.pg.QueryRow(`SELECT id, approved_by_user_id FROM task_scope WHERE task_id=$1 AND domain=$2`, task.ID, host).Scan(&rowID, &approver); err != nil {
		t.Fatal(err)
	}
	if approver == nil || *approver != e.approver.ID {
		t.Fatalf("approved_by_user_id = %v, want the approver %d", approver, e.approver.ID)
	}

	e.reached("remove scope", "DELETE", fmt.Sprintf("%s/%d", base, rowID), ``, e.approverTok, 200)
	got := e.events("decision.scope_revoked")
	if len(got) != 1 || got[0].Reason != "task" || detailInt(t, got[0], "scope_id") != rowID || got[0].ActorUserID == nil || *got[0].ActorUserID != e.approver.ID {
		t.Fatalf("scope_revoked events = %+v", got)
	}
	e.reached("remove it again", "DELETE", fmt.Sprintf("%s/%d", base, rowID), ``, e.approverTok, 404)
	if n := len(e.events("decision.scope_revoked")); n != 1 {
		t.Fatalf("%d scope_revoked events after removing a row that was gone, want 1", n)
	}
}

// A company's scope is approved by whoever enters it; a reset revokes what was there.
func TestCompanyScopeEvents(t *testing.T) {
	e := newDecisionEnv(t)
	pg := e.s.m.pg
	stamp := time.Now().UnixNano()

	resp := e.reached("create company", "POST", "/api/companies", fmt.Sprintf(`{"name":"Decision Co %d","scope":[{"kind":"domain","value":"co-%d.example.test"}]}`, stamp, stamp), e.approverTok, 201)
	id := jsonID(t, resp)
	t.Cleanup(func() { _ = pg.Companies().DeleteCompany(id) })
	ev := e.one("decision.scope_approved", "company", e.approver)
	if detailInt(t, ev, "company_id") != id || detailInt(t, ev, "added") != 1 {
		t.Fatalf("detail = %+v", ev.Detail)
	}
	var by *int64
	if err := pg.QueryRow(`SELECT approved_by_user_id FROM company_scope WHERE company_id=$1`, id).Scan(&by); err != nil || by == nil || *by != e.approver.ID {
		t.Fatalf("company_scope.approved_by_user_id = %v, %v; want %d", by, err, e.approver.ID)
	}

	path := fmt.Sprintf("/api/companies/%d/scope", id)
	e.reached("reset scope", "POST", path, fmt.Sprintf(`{"reset":true,"scope":[{"kind":"domain","value":"new-%d.example.test"}]}`, stamp), e.approverTok, 200)
	if got := e.events("decision.scope_revoked"); len(got) != 1 || got[0].Reason != "company" || detailStr(t, got[0], "op") != "reset" {
		t.Fatalf("scope_revoked after a reset = %+v", got)
	}
	if n := len(e.events("decision.scope_approved")); n != 2 {
		t.Fatalf("%d scope_approved events after the reset, want 2", n)
	}

	// A request that adds nothing approves nothing.
	e.reached("add nothing", "POST", path, fmt.Sprintf(`{"scope":[{"kind":"domain","value":"new-%d.example.test"}]}`, stamp), e.approverTok, 200)
	if n := len(e.events("decision.scope_approved")); n != 2 {
		t.Fatalf("%d scope_approved events after a duplicate rule, want 2", n)
	}

	e.reached("delete company", "DELETE", fmt.Sprintf("/api/companies/%d", id), `{"delete_assets":false}`, e.approverTok, 200)
	if got := e.events("decision.scope_revoked"); len(got) != 2 || detailStr(t, got[1], "op") != "delete_company" {
		t.Fatalf("scope_revoked after deleting the company = %+v", got)
	}
}

// The target gate of a task and of a conversation: an event when it changes, none when the
// request leaves it as it was.
func TestTargetGateEvents(t *testing.T) {
	e := newDecisionEnv(t)
	task := e.task("gate events")
	path := "/api/tasks/" + task.ID

	e.reached("gate off", "PATCH", path, `{"target_gate":false}`, e.approverTok, 200)
	ev := e.one("decision.target_gate", "off", e.approver)
	if strconv.FormatInt(detailInt(t, ev, "task_id"), 10) != task.ID {
		t.Fatalf("detail = %+v", ev.Detail)
	}
	e.reached("gate off again", "PATCH", path, `{"target_gate":false}`, e.approverTok, 200)
	e.reached("rename", "PATCH", path, `{"name":"renamed by approver"}`, e.approverTok, 200)
	e.reached("gate on", "PATCH", path, `{"target_gate":true}`, e.operator, 200)
	got := e.events("decision.target_gate")
	if len(got) != 2 || got[1].Reason != "on" {
		t.Fatalf("task gate events = %+v, want off then on", got)
	}

	conv, err := e.s.m.pg.CreateConversationOwned(&e.approver.ID, "auto", "gate events", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.s.m.pg.DeleteConversation(conv.ID) })
	e.reached("conversation gate off", "PATCH", fmt.Sprintf("/api/conversations/%d", conv.ID), `{"target_gate":false}`, e.approverTok, 200)
	got = e.events("decision.target_gate")
	if len(got) != 3 || got[2].Reason != "off" || detailInt(t, got[2], "conversation_id") != conv.ID {
		t.Fatalf("gate events after the conversation = %+v", got)
	}
}

// The event follows what the update changed in the database, not what the task held in
// memory: with the memory behind the row, a request that leaves the gate as the row has it
// writes nothing, and one that flips the row writes its event.
func TestTargetGateEventFollowsTheRow(t *testing.T) {
	e := newDecisionEnv(t)
	task := e.task("gate row")
	path := "/api/tasks/" + task.ID
	// The row goes off while the task still holds the gate on, as after a racing request.
	if _, err := e.s.m.pg.Exec(`UPDATE tasks SET target_gate=false WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	e.reached("gate off, already off", "PATCH", path, `{"target_gate":false}`, e.approverTok, 200)
	if n := len(e.events("decision.target_gate")); n != 0 {
		t.Fatalf("%d decision.target_gate events for a request that changed nothing, want 0", n)
	}
	// Memory now agrees with the row (off); the row goes on behind it, and an on request
	// that finds it on writes nothing either.
	if _, err := e.s.m.pg.Exec(`UPDATE tasks SET target_gate=true WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	e.reached("gate on, already on", "PATCH", path, `{"target_gate":true}`, e.operator, 200)
	if n := len(e.events("decision.target_gate")); n != 0 {
		t.Fatalf("%d decision.target_gate events for a request that changed nothing, want 0", n)
	}
	e.reached("gate off", "PATCH", path, `{"target_gate":false}`, e.approverTok, 200)
	e.one("decision.target_gate", "off", e.approver)
}

// The update itself says whether it changed the gate, from the row it locked: a patch that
// leaves the gate alone reports nothing, one that flips it reports it, and of several that
// race to the same value exactly one reports the change (so one event is written).
func TestTargetGateChangeIsReportedByTheUpdate(t *testing.T) {
	e := newDecisionEnv(t)
	pg := e.s.m.pg
	task := e.task("gate report")
	taskID := mustAtoi64(t, task.ID)
	conv, err := pg.CreateConversationGated("auto", fmt.Sprintf("gate report %d", time.Now().UnixNano()), nil, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteConversation(conv.ID) })
	on, off := true, false
	name := "renamed"

	// report runs n updates at once and counts the ones that said they changed the gate.
	race := func(n int, update func() (bool, error)) int {
		t.Helper()
		var wg sync.WaitGroup
		var mu sync.Mutex
		changes := 0
		for range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				changed, err := update()
				if err != nil {
					t.Error(err)
				}
				mu.Lock()
				defer mu.Unlock()
				if changed {
					changes++
				}
			}()
		}
		wg.Wait()
		return changes
	}
	taskUpdate := func(patch db.TaskPatch) (bool, error) {
		_, changed, err := pg.UpdateTaskReport(taskID, patch)
		return changed, err
	}
	convUpdate := func(patch db.ConversationPatch) (bool, error) {
		_, changed, err := pg.UpdateConversationReport(conv.ID, patch)
		return changed, err
	}

	if changed, err := taskUpdate(db.TaskPatch{TargetGate: &on}); err != nil || changed {
		t.Fatalf("task: switching on a gate that is on: changed=%v err=%v", changed, err)
	}
	if changed, err := taskUpdate(db.TaskPatch{Name: &name}); err != nil || changed {
		t.Fatalf("task: a rename: changed=%v err=%v", changed, err)
	}
	if n := race(8, func() (bool, error) { return taskUpdate(db.TaskPatch{TargetGate: &off}) }); n != 1 {
		t.Fatalf("task: %d of 8 racing patches reported the change, want exactly 1", n)
	}
	if changed, err := taskUpdate(db.TaskPatch{TargetGate: &on}); err != nil || !changed {
		t.Fatalf("task: switching on: changed=%v err=%v, want changed", changed, err)
	}
	if _, changed, err := pg.UpdateTaskReport(999999999, db.TaskPatch{TargetGate: &off}); err != nil || changed {
		t.Fatalf("task that is not there: changed=%v err=%v", changed, err)
	}

	if changed, err := convUpdate(db.ConversationPatch{TargetGate: &on}); err != nil || changed {
		t.Fatalf("conversation: switching on a gate that is on: changed=%v err=%v", changed, err)
	}
	title := "renamed"
	if changed, err := convUpdate(db.ConversationPatch{Title: &title}); err != nil || changed {
		t.Fatalf("conversation: a rename: changed=%v err=%v", changed, err)
	}
	if n := race(8, func() (bool, error) { return convUpdate(db.ConversationPatch{TargetGate: &off}) }); n != 1 {
		t.Fatalf("conversation: %d of 8 racing patches reported the change, want exactly 1", n)
	}
	if got, changed, err := pg.UpdateConversationReport(999999999, db.ConversationPatch{TargetGate: &off}); err != nil || changed || got != nil {
		t.Fatalf("conversation that is not there: %+v changed=%v err=%v", got, changed, err)
	}
}

// A person who creates a task with companies, rules or an explicit gate decides those at
// that moment, so each is an event of its own.
func TestTaskCreateDecisionEvents(t *testing.T) {
	e := newDecisionEnv(t)
	pg := e.s.m.pg
	// Creating a task launches it. A server that is already shutting down does not start
	// the engine, as in the attribution tests.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e.s.ctx = ctx
	stamp := time.Now().UnixNano()
	companyID, _, _, _, _, err := pg.Companies().CreateCompanyWithScope(fmt.Sprintf("Create Co %d", stamp), "",
		[]db.ScopeInput{{Kind: "domain", Value: fmt.Sprintf("create-%d.example.test", stamp)}}, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Companies().DeleteCompany(companyID) })

	body := fmt.Sprintf(`{"description":"decisions at creation","goal":"%s","company_ids":[%d],"target_gate":false,"intercept_rules":[%s]}`,
		"[targetless] Check the decision events written when a task is created with a company, rules and an explicit gate setting, please.", companyID, allowRule)
	code, resp := e.do("POST", "/api/tasks", body, e.approverTok)
	if code != 201 {
		t.Fatalf("create: status %d %s", code, resp)
	}
	taskID := jsonString(t, resp, "id")
	t.Cleanup(func() { _, _ = e.s.m.DeleteTask(taskID, DeleteTaskOptions{}) })

	scope := e.one("decision.scope_approved", "company", e.approver)
	if detailInt(t, scope, "count") != 1 {
		t.Fatalf("scope detail = %+v", scope.Detail)
	}
	rule := e.one("decision.rule_added", "task_rule", e.approver)
	if detailStr(t, rule, "action") != "allow" {
		t.Fatalf("rule detail = %+v", rule.Detail)
	}
	e.one("decision.target_gate", "off", e.approver)
	var approver, ruleCreator *int64
	if err := pg.QueryRow(`SELECT approved_by_user_id FROM task_scope WHERE task_id=$1 AND company_id=$2`, taskID, companyID).Scan(&approver); err != nil || approver == nil || *approver != e.approver.ID {
		t.Fatalf("task_scope.approved_by_user_id = %v, %v; want %d", approver, err, e.approver.ID)
	}
	if err := pg.QueryRow(`SELECT created_by_user_id FROM task_intercept_rules WHERE task_id=$1`, taskID).Scan(&ruleCreator); err != nil || ruleCreator == nil || *ruleCreator != e.approver.ID {
		t.Fatalf("task_intercept_rules.created_by_user_id = %v, %v; want %d", ruleCreator, err, e.approver.ID)
	}
}

// Deleting a task leaves an event with its id and name, written for the person who deleted
// it; the decisions recorded about it stay after it is gone.
func TestTaskDeletedEvent(t *testing.T) {
	e := newDecisionEnv(t)
	task := e.task("to be deleted")
	taskNum, _ := strconv.ParseInt(task.ID, 10, 64)
	const name = "Quarterly perimeter review"
	e.reached("rename", "PATCH", "/api/tasks/"+task.ID, fmt.Sprintf(`{"name":%q}`, name), e.operator, 200)
	host := fmt.Sprintf("gone-%d.example.test", time.Now().UnixNano())
	e.reached("add scope", "POST", "/api/tasks/"+task.ID+"/scope", fmt.Sprintf(`{"kind":"subdomain","value":%q}`, host), e.approverTok, 200)

	// The test's admin may delete any task.
	e.reached("delete", "DELETE", "/api/tasks/"+task.ID, `{}`, e.adminTok, 200)
	ev := e.one("task.deleted", "deleted", e.admin)
	if detailInt(t, ev, "task_id") != taskNum || detailStr(t, ev, "name") != name {
		t.Fatalf("detail = %+v, want task %d named %q", ev.Detail, taskNum, name)
	}
	if got := e.events("decision.scope_approved"); len(got) != 1 {
		t.Fatalf("scope_approved events after the task was deleted = %+v, want the one still there", got)
	}
	var rows int
	if err := e.s.m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE id=$1`, taskNum).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("task rows after the delete = %d, %v", rows, err)
	}

	// Deleting a task that is not there records nothing.
	e.reached("delete again", "DELETE", "/api/tasks/"+task.ID, `{}`, e.adminTok, 404)
	if n := len(e.events("task.deleted")); n != 1 {
		t.Fatalf("%d task.deleted events after a second delete, want 1", n)
	}
}

// The scope writers name the person too: no handler uses the variants that record nobody.
func TestScopeWritersNameTheUser(t *testing.T) {
	assertNoCalls(t, []string{".AddOperatorScope(", ".CreateCompanyWithScope(", ".AddScopeInputsChecked(", ".UpdateScopeInputsChecked(", ".pg.RetargetTask("})
}

// jsonString is the string at key in a JSON object body.
func jsonString(t *testing.T, body, key string) string {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("not JSON: %s (%v)", body, err)
	}
	out, ok := v[key].(string)
	if !ok || out == "" {
		t.Fatalf("no string %q in %s", key, body)
	}
	return out
}
