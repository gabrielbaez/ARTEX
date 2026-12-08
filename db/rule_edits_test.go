package db

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"
)

// An edit or an enable/disable reports the rule as it was and whether anything changed: a
// write that leaves every field as it was is not a change, and the first reading is what
// the write replaced.
func TestRuleEditsReportWhatChanged(t *testing.T) {
	d := openTargetDB(t)
	stamp := time.Now().UnixNano()

	// Tool rules.
	rule, err := d.CreateInterceptRule("edit probe", "tool_name", "string", fmt.Sprintf("EditProbe%d", stamp), "deny", "m", 5, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteInterceptRule(rule.ID) })
	same, err := d.EditInterceptRule(rule.ID, rule.Name, rule.MatchTarget, rule.MatchType, rule.Pattern, "deny", "m", 5, true, false, 0, "deny")
	if err != nil || same.Changed {
		t.Fatalf("an edit that changes nothing = %+v, %v; want unchanged", same, err)
	}
	wider, err := d.EditInterceptRule(rule.ID, rule.Name, rule.MatchTarget, rule.MatchType, "Edit.*", "allow", "m", 5, true, false, 0, "deny")
	if err != nil || !wider.Changed || wider.Before.Action != "deny" || wider.After.Action != "allow" || wider.Before.Pattern != rule.Pattern {
		t.Fatalf("an edit to allow = %+v, %v; want a change from deny, with the old pattern in Before", wider, err)
	}
	off, err := d.SetInterceptRuleEnabled(rule.ID, false)
	if err != nil || !off.Changed || !off.Before.Enabled || off.After.Enabled {
		t.Fatalf("disabling = %+v, %v", off, err)
	}
	again, err := d.SetInterceptRuleEnabled(rule.ID, false)
	if err != nil || again.Changed {
		t.Fatalf("disabling a disabled rule = %+v, %v; want unchanged", again, err)
	}
	if _, err := d.SetInterceptRuleEnabled(1<<40, true); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("enabling a rule that is not there: %v, want sql.ErrNoRows", err)
	}
	if err := d.ToggleInterceptRule(1<<40, true); err != nil {
		t.Fatalf("the old toggle of a missing rule = %v, want nil as before", err)
	}

	// Asset rules.
	asset, err := d.CreateAssetInterceptRule("exact_domain", fmt.Sprintf("edit-%d.example.test", stamp), "n", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteAssetInterceptRule(asset.ID) })
	if e, err := d.EditAssetInterceptRule(asset.ID, asset.Kind, asset.Pattern, asset.Note, true); err != nil || e.Changed {
		t.Fatalf("an asset rule edit that changes nothing = %+v, %v", e, err)
	}
	if e, err := d.EditAssetInterceptRule(asset.ID, "domain_suffix", ".example.test", asset.Note, true); err != nil || !e.Changed || e.Before.Kind != "exact_domain" {
		t.Fatalf("an asset rule edit = %+v, %v", e, err)
	}
	if e, err := d.SetAssetInterceptRuleEnabled(asset.ID, false); err != nil || !e.Changed || e.After.Enabled {
		t.Fatalf("an asset rule disabled = %+v, %v", e, err)
	}

	// Task rules are reached through their task only.
	task := targetTask(t, d, TaskCreateOptions{})
	other := targetTask(t, d, TaskCreateOptions{})
	tr, err := d.Assets().CreateTaskInterceptRule(task.ID, "block", "exact_domain", fmt.Sprintf("task-%d.example.test", stamp), "n", true)
	if err != nil {
		t.Fatal(err)
	}
	if e, err := d.Assets().EditTaskInterceptRule(task.ID, tr.ID, "block", tr.Kind, tr.Pattern, tr.Note, true); err != nil || e.Changed {
		t.Fatalf("a task rule edit that changes nothing = %+v, %v", e, err)
	}
	if e, err := d.Assets().EditTaskInterceptRule(task.ID, tr.ID, "allow", tr.Kind, tr.Pattern, tr.Note, true); err != nil || !e.Changed || e.Before.Action != "block" || e.After.Action != "allow" {
		t.Fatalf("a task rule edit to allow = %+v, %v", e, err)
	}
	if _, err := d.Assets().SetTaskInterceptRuleEnabled(other.ID, tr.ID, false); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("toggling a task's rule through another task: %v, want sql.ErrNoRows", err)
	}
	if e, err := d.Assets().SetTaskInterceptRuleEnabled(task.ID, tr.ID, false); err != nil || !e.Changed || !e.Before.Enabled || e.After.Enabled {
		t.Fatalf("a task rule disabled = %+v, %v", e, err)
	}
}
