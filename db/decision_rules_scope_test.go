package db

import (
	"fmt"
	"testing"
	"time"
)

// Every rule table names who added the rule; a default or a rule nobody added has none.
func TestRulesRecordTheirCreator(t *testing.T) {
	d := openTargetDB(t)
	alice := attributionUser(t, d, "rule-author")

	rule, err := d.CreateInterceptRuleAs(&alice, "always-allow: ls", "tool_input", "argv", `["ls"]`, "allow", "", -1000, true, true, 60, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteInterceptRule(rule.ID) })
	wantUser(t, "intercept_rules.created_by_user_id", userColumn(t, d, "intercept_rules", "created_by_user_id", rule.ID), &alice)
	plain, err := d.CreateInterceptRule("no author", "tool_input", "argv", `["pwd"]`, "allow", "", -1000, true, true, 60, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteInterceptRule(plain.ID) })
	wantUser(t, "created_by_user_id of a rule with no author", userColumn(t, d, "intercept_rules", "created_by_user_id", plain.ID), nil)

	stamp := time.Now().UnixNano()
	asset, err := d.CreateAssetInterceptRuleAs(&alice, "domain_suffix", fmt.Sprintf("%d.example", stamp), "test", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteAssetInterceptRule(asset.ID) })
	wantUser(t, "asset_intercept_rules.created_by_user_id", userColumn(t, d, "asset_intercept_rules", "created_by_user_id", asset.ID), &alice)

	task := targetTask(t, d, TaskCreateOptions{})
	taskRule, err := d.Assets().WithActor(&alice).CreateTaskInterceptRule(task.ID, "block", "domain_suffix", fmt.Sprintf("t%d.example", stamp), "test", true)
	if err != nil {
		t.Fatal(err)
	}
	wantUser(t, "task_intercept_rules.created_by_user_id", userColumn(t, d, "task_intercept_rules", "created_by_user_id", taskRule.ID), &alice)
	if taskRule, err = d.Assets().CreateTaskInterceptRule(task.ID, "block", "domain_suffix", fmt.Sprintf("u%d.example", stamp), "test", true); err != nil {
		t.Fatal(err)
	}
	wantUser(t, "created_by_user_id of a task rule through a store with no actor", userColumn(t, d, "task_intercept_rules", "created_by_user_id", taskRule.ID), nil)

	// A rule given at task creation is the creator's.
	created, err := d.CreateTaskWithOptions("rule at creation", "goal", TaskCreateOptions{
		CreatedByUserID: &alice, CreatedVia: TaskCreatedViaUser,
		InterceptRules: []TaskInterceptRuleInput{{Enabled: true, Action: "allow", Kind: "domain_suffix", Pattern: fmt.Sprintf("c%d.example", stamp)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(created.ID) })
	var author *int64
	if err := d.QueryRow(`SELECT created_by_user_id FROM task_intercept_rules WHERE task_id=$1`, created.ID).Scan(&author); err != nil {
		t.Fatal(err)
	}
	wantUser(t, "created_by_user_id of a rule given at task creation", author, &alice)

	// The same rule copied into a task an agent or a trigger spawned (it keeps the calling
	// task's creator as its own) was added by nobody.
	for _, via := range []string{TaskCreatedViaAgent, TaskCreatedViaTrigger} {
		spawned, err := d.CreateTaskWithOptions("rule copied by "+via, "goal", TaskCreateOptions{
			CreatedByUserID: &alice, CreatedVia: via,
			InterceptRules: []TaskInterceptRuleInput{{Enabled: true, Action: "block", Kind: "domain_suffix", Pattern: fmt.Sprintf("s%d.example", stamp)}},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(spawned.ID) })
		var owner, copied *int64
		if err := d.QueryRow(`SELECT created_by_user_id FROM tasks WHERE id=$1`, spawned.ID).Scan(&owner); err != nil {
			t.Fatal(err)
		}
		if err := d.QueryRow(`SELECT created_by_user_id FROM task_intercept_rules WHERE task_id=$1`, spawned.ID).Scan(&copied); err != nil {
			t.Fatal(err)
		}
		wantUser(t, "created_by_user_id of the task spawned via "+via, owner, &alice)
		wantUser(t, "created_by_user_id of a rule copied into a task spawned via "+via, copied, nil)
	}
}

// Scope approved by an operator names the operator; coverage an agent adds names nobody, and
// the first approval stays the one on record.
func TestScopeApprovalRecordsTheApprover(t *testing.T) {
	d := openTargetDB(t)
	alice, bob := attributionUser(t, d, "scope-a"), attributionUser(t, d, "scope-b")
	task := targetTask(t, d, TaskCreateOptions{})
	host := fmt.Sprintf("scope-%d.example", time.Now().UnixNano())

	agent, err := d.Assets().AddAgentScope(task.ID, "subdomain", host, "planner widened scope", "agent")
	if err != nil || agent.ApprovedByOperator {
		t.Fatalf("agent scope = %+v, %v", agent, err)
	}
	rowID := func() int64 {
		var id int64
		if err := d.QueryRow(`SELECT id FROM task_scope WHERE task_id=$1 AND domain=$2`, task.ID, host).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	wantUser(t, "approved_by_user_id of coverage an agent added", userColumn(t, d, "task_scope", "approved_by_user_id", rowID()), nil)

	// Promoting that row records who promoted it; a later approval by someone else keeps the first.
	if ts, err := d.Assets().WithActor(&alice).AddOperatorScope(task.ID, "subdomain", host, "operator approved"); err != nil || !ts.ApprovedByOperator {
		t.Fatalf("operator scope = %+v, %v", ts, err)
	}
	wantUser(t, "approved_by_user_id after the operator approved", userColumn(t, d, "task_scope", "approved_by_user_id", rowID()), &alice)
	if _, err := d.Assets().WithActor(&bob).AddOperatorScope(task.ID, "subdomain", host, "approved again"); err != nil {
		t.Fatal(err)
	}
	wantUser(t, "approved_by_user_id after a second approval", userColumn(t, d, "task_scope", "approved_by_user_id", rowID()), &alice)

	// An operator scope on a new row records the operator, and with no actor, nobody.
	host2 := "two-" + host
	if _, err := d.Assets().WithActor(&bob).AddOperatorScope(task.ID, "subdomain", host2, "operator approved"); err != nil {
		t.Fatal(err)
	}
	var second *int64
	if err := d.QueryRow(`SELECT approved_by_user_id FROM task_scope WHERE task_id=$1 AND domain=$2`, task.ID, host2).Scan(&second); err != nil {
		t.Fatal(err)
	}
	wantUser(t, "approved_by_user_id of a new operator row", second, &bob)
	host3 := "three-" + host
	if _, err := d.Assets().AddOperatorScope(task.ID, "subdomain", host3, "no actor"); err != nil {
		t.Fatal(err)
	}
	var third *int64
	if err := d.QueryRow(`SELECT approved_by_user_id FROM task_scope WHERE task_id=$1 AND domain=$2`, task.ID, host3).Scan(&third); err != nil {
		t.Fatal(err)
	}
	wantUser(t, "approved_by_user_id of an operator row with no actor", third, nil)

	// A company chosen by the creator at task creation is the creator's approval.
	cs := d.Companies()
	companyID, _, _, _, _, err := cs.CreateCompanyWithScope(fmt.Sprintf("Scope Co %d", time.Now().UnixNano()), "",
		[]ScopeInput{{Kind: "domain", Value: fmt.Sprintf("co-%d.example", time.Now().UnixNano())}}, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupCompany(d, companyID) })
	withCompany, err := d.CreateTaskWithOptions("company approval", "goal", TaskCreateOptions{
		CreatedByUserID: &bob, CreatedVia: TaskCreatedViaUser, CompanyIDs: []int64{companyID},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(withCompany.ID) })
	var approver *int64
	if err := d.QueryRow(`SELECT approved_by_user_id FROM task_scope WHERE task_id=$1 AND company_id=$2`, withCompany.ID, companyID).Scan(&approver); err != nil {
		t.Fatal(err)
	}
	wantUser(t, "approved_by_user_id of a company chosen at task creation", approver, &bob)
}

func TestCompanyScopeApprovalRecordsTheApprover(t *testing.T) {
	d := openTargetDB(t)
	alice := attributionUser(t, d, "company-approver")
	stamp := time.Now().UnixNano()
	cs := d.Companies().WithActor(&alice)

	id, _, _, _, _, err := cs.CreateCompanyWithScope(fmt.Sprintf("Approved Co %d", stamp), "",
		[]ScopeInput{{Kind: "domain", Value: fmt.Sprintf("approved-%d.example", stamp)}}, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupCompany(d, id) })
	var approver *int64
	var approved bool
	if err := d.QueryRow(`SELECT approved_by_user_id, approved_by_operator FROM company_scope WHERE company_id=$1`, id).Scan(&approver, &approved); err != nil || !approved {
		t.Fatalf("approved scope = %v, %v", approved, err)
	}
	wantUser(t, "company_scope.approved_by_user_id", approver, &alice)

	// A rule an agent writes is coverage only and names nobody, even through a store with an actor.
	if _, _, _, _, err := cs.AddScopeInputsChecked(id, []ScopeInput{{Kind: "domain", Value: fmt.Sprintf("agent-%d.example", stamp)}}, "agent", false); err != nil {
		t.Fatal(err)
	}
	var agentApprover *int64
	if err := d.QueryRow(`SELECT approved_by_user_id FROM company_scope WHERE company_id=$1 AND domain=$2`, id, fmt.Sprintf("agent-%d.example", stamp)).Scan(&agentApprover); err != nil {
		t.Fatal(err)
	}
	wantUser(t, "approved_by_user_id of an unapproved rule", agentApprover, nil)
}

// A restore of an archive whose approver was deleted since does not fail on the user
// reference: the scope row comes back with none.
func TestArchiveRestoreSurvivesADeletedApprover(t *testing.T) {
	d := openTargetDB(t)
	gone := attributionUser(t, d, "gone-approver")
	task := targetTask(t, d, TaskCreateOptions{})
	host := fmt.Sprintf("archived-%d.example", time.Now().UnixNano())
	if _, err := d.Assets().WithActor(&gone).AddOperatorScope(task.ID, "subdomain", host, "operator approved"); err != nil {
		t.Fatal(err)
	}
	restoreAttribution(t, d, task.ID, "task_scope", func(map[string]any) {
		if _, err := d.Exec(`DELETE FROM users WHERE id=$1`, gone); err != nil {
			t.Fatal(err)
		}
	})
	var by *int64
	if err := d.QueryRow(`SELECT approved_by_user_id FROM task_scope WHERE task_id=$1 AND domain=$2`, task.ID, host).Scan(&by); err != nil {
		t.Fatalf("restored scope row: %v", err)
	}
	wantUser(t, "restored task_scope.approved_by_user_id", by, nil)
}

// Removing a rule says whether there was one and what it was, so a caller that records the
// removal never records one that did not happen.
func TestRemoveRuleReportsWhatItRemoved(t *testing.T) {
	d := openTargetDB(t)
	stamp := time.Now().UnixNano()

	rule, err := d.CreateInterceptRule("remove me", "tool_input", "argv", `["ls"]`, "allow", "", -1000, true, true, 60, "deny")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := d.RemoveInterceptRule(rule.ID); err != nil || got == nil || got.ID != rule.ID || got.Action != "allow" {
		t.Fatalf("RemoveInterceptRule = %+v, %v; want the allow rule", got, err)
	}
	if got, err := d.RemoveInterceptRule(rule.ID); err != nil || got != nil {
		t.Fatalf("second RemoveInterceptRule = %+v, %v; want nil", got, err)
	}

	asset, err := d.CreateAssetInterceptRule("domain_suffix", fmt.Sprintf("rm%d.example", stamp), "test", true)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := d.RemoveAssetInterceptRule(asset.ID); err != nil || got == nil || got.ID != asset.ID {
		t.Fatalf("RemoveAssetInterceptRule = %+v, %v", got, err)
	}
	if got, err := d.RemoveAssetInterceptRule(asset.ID); err != nil || got != nil {
		t.Fatalf("second RemoveAssetInterceptRule = %+v, %v; want nil", got, err)
	}

	task := targetTask(t, d, TaskCreateOptions{})
	taskRule, err := d.Assets().CreateTaskInterceptRule(task.ID, "allow", "domain_suffix", fmt.Sprintf("tr%d.example", stamp), "test", true)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := d.Assets().RemoveTaskInterceptRule(task.ID+1, taskRule.ID); err != nil || got != nil {
		t.Fatalf("RemoveTaskInterceptRule through another task = %+v, %v; want nil", got, err)
	}
	if got, err := d.Assets().RemoveTaskInterceptRule(task.ID, taskRule.ID); err != nil || got == nil || got.Action != "allow" {
		t.Fatalf("RemoveTaskInterceptRule = %+v, %v; want the allow rule", got, err)
	}
	if ok, err := d.Assets().DeleteTaskInterceptRule(task.ID, taskRule.ID); err != nil || ok {
		t.Fatalf("DeleteTaskInterceptRule of a removed rule = %v, %v; want false", ok, err)
	}
}
