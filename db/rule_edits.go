package db

import (
	"database/sql"
	"errors"
)

// RuleEdit is what an edit or an enable/disable did to one rule: the rule before and
// after, and whether any field differs. A caller that records who changed a rule needs
// to know a row really changed, and what it was before (the action and whether it was
// on), which the updated row alone does not say. A write that changes nothing is not a
// change.
type RuleEdit[T any] struct {
	Before, After T
	Changed       bool
}

// editRule reads a rule under a row lock, writes the edit and returns both versions. The
// read and the write share one transaction, so Before is exactly what the write replaced.
// sql.ErrNoRows when the rule is not there. The timestamps move with every write and
// are not part of the comparison (same zeroes them).
func editRule[T any](d *DB, selectSQL string, selectArgs []any, updateSQL string, updateArgs []any,
	scan func(row interface{ Scan(...any) error }) (T, error), same func(before, after T) bool,
) (RuleEdit[T], error) {
	tx, err := d.Begin()
	if err != nil {
		return RuleEdit[T]{}, err
	}
	defer func() { _ = tx.Rollback() }()
	before, err := scan(tx.QueryRow(selectSQL+` FOR UPDATE`, selectArgs...))
	if err != nil {
		return RuleEdit[T]{}, err
	}
	after, err := scan(tx.QueryRow(updateSQL, updateArgs...))
	if err != nil {
		return RuleEdit[T]{}, err
	}
	if err := tx.Commit(); err != nil {
		return RuleEdit[T]{}, err
	}
	return RuleEdit[T]{Before: before, After: after, Changed: !same(before, after)}, nil
}

func sameInterceptRule(a, b InterceptRule) bool {
	a.UpdatedAt = b.UpdatedAt
	return a == b
}

func sameAssetRule(a, b AssetInterceptRule) bool {
	a.UpdatedAt = b.UpdatedAt
	return a == b
}

// EditInterceptRule is UpdateInterceptRule that also reports the rule as it was and whether
// the edit changed anything.
func (d *DB) EditInterceptRule(id int64, name, matchTarget, matchType, pattern, action, message string, priority int, enabled bool, timeoutEnabled bool, timeoutSeconds int, timeoutAction string) (RuleEdit[InterceptRule], error) {
	return editRule(d,
		`SELECT `+interceptRuleCols+` FROM intercept_rules WHERE id=$1`, []any{id},
		`UPDATE intercept_rules
   SET name=$2, enabled=$3, priority=$4, match_target=$5,
       match_type=$6, pattern=$7, action=$8, message=$9,
       timeout_enabled=$10, timeout_seconds=$11, timeout_action=$12
WHERE id=$1
RETURNING `+interceptRuleCols,
		[]any{id, name, enabled, priority, matchTarget, matchType, pattern, action, message, timeoutEnabled, timeoutSeconds, timeoutAction},
		scanInterceptRule, sameInterceptRule)
}

// SetInterceptRuleEnabled is ToggleInterceptRule that reports what it changed. sql.ErrNoRows
// when there is no such rule.
func (d *DB) SetInterceptRuleEnabled(id int64, enabled bool) (RuleEdit[InterceptRule], error) {
	return editRule(d,
		`SELECT `+interceptRuleCols+` FROM intercept_rules WHERE id=$1`, []any{id},
		`UPDATE intercept_rules SET enabled=$2 WHERE id=$1 RETURNING `+interceptRuleCols, []any{id, enabled},
		scanInterceptRule, sameInterceptRule)
}

// EditAssetInterceptRule is UpdateAssetInterceptRule that also reports the rule as it was and
// whether the edit changed anything.
func (d *DB) EditAssetInterceptRule(id int64, kind, pattern, note string, enabled bool) (RuleEdit[AssetInterceptRule], error) {
	return editRule(d,
		`SELECT `+assetInterceptRuleCols+` FROM asset_intercept_rules WHERE id=$1`, []any{id},
		`UPDATE asset_intercept_rules SET enabled=$2, kind=$3, pattern=$4, note=$5 WHERE id=$1 RETURNING `+assetInterceptRuleCols,
		[]any{id, enabled, kind, pattern, note},
		scanAssetInterceptRule, sameAssetRule)
}

// SetAssetInterceptRuleEnabled is ToggleAssetInterceptRule that reports what it changed.
func (d *DB) SetAssetInterceptRuleEnabled(id int64, enabled bool) (RuleEdit[AssetInterceptRule], error) {
	return editRule(d,
		`SELECT `+assetInterceptRuleCols+` FROM asset_intercept_rules WHERE id=$1`, []any{id},
		`UPDATE asset_intercept_rules SET enabled=$2 WHERE id=$1 RETURNING `+assetInterceptRuleCols, []any{id, enabled},
		scanAssetInterceptRule, sameAssetRule)
}

// EditTaskInterceptRule is UpdateTaskInterceptRule that also reports the rule as it was and
// whether the edit changed anything.
func (s *AssetStore) EditTaskInterceptRule(taskID, ruleID int64, action, kind, pattern, note string, enabled bool) (RuleEdit[AssetInterceptRule], error) {
	return editRule(s.db,
		`SELECT `+taskInterceptRuleCols+` FROM task_intercept_rules WHERE id=$1 AND task_id=$2`, []any{ruleID, taskID},
		`UPDATE task_intercept_rules SET enabled=$3, action=$4, kind=$5, pattern=$6, note=$7
WHERE id=$1 AND task_id=$2 RETURNING `+taskInterceptRuleCols,
		[]any{ruleID, taskID, enabled, normalizeRuleAction(action), kind, pattern, note},
		scanTaskInterceptRule, sameAssetRule)
}

// SetTaskInterceptRuleEnabled is ToggleTaskInterceptRule that reports what it changed.
func (s *AssetStore) SetTaskInterceptRuleEnabled(taskID, ruleID int64, enabled bool) (RuleEdit[AssetInterceptRule], error) {
	return editRule(s.db,
		`SELECT `+taskInterceptRuleCols+` FROM task_intercept_rules WHERE id=$1 AND task_id=$2`, []any{ruleID, taskID},
		`UPDATE task_intercept_rules SET enabled=$3 WHERE id=$1 AND task_id=$2 RETURNING `+taskInterceptRuleCols,
		[]any{ruleID, taskID, enabled},
		scanTaskInterceptRule, sameAssetRule)
}

// ignoreNoRule is for the old toggle helpers, which never reported a missing rule.
func ignoreNoRule(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	return err
}
