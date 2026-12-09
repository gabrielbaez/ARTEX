package db

import (
	"fmt"
	"io/fs"
	"strconv"
	"testing"
	"time"
)

// userColumn reads one nullable user reference of the row of table with the given id.
func userColumn(t *testing.T, d *DB, table, column string, id int64) *int64 {
	t.Helper()
	var got *int64
	if err := d.QueryRow(fmt.Sprintf(`SELECT %s FROM %s WHERE id=$1`, column, table), id).Scan(&got); err != nil {
		t.Fatalf("%s.%s of %d: %v", table, column, id, err)
	}
	return got
}

func wantUser(t *testing.T, what string, got *int64, want *int64) {
	t.Helper()
	switch {
	case want == nil && got != nil:
		t.Fatalf("%s = user %d, want none", what, *got)
	case want != nil && (got == nil || *got != *want):
		t.Fatalf("%s = %v, want user %d", what, got, *want)
	}
}

// A person's decision on a request records the user next to the text; a decision nobody
// signed in took (a chat press, a timeout) records none.
func TestInterceptDecisionRecordsTheUser(t *testing.T) {
	d := openTargetDB(t)
	alice := attributionUser(t, d, "decider")
	task := targetTask(t, d, TaskCreateOptions{})
	taskID := strconv.FormatInt(task.ID, 10)
	open := func() int64 {
		id, err := d.CreateInterceptPending(0, 0, taskID, "worker", "bash", []byte(`{"command":"id"}`), "rule says ask")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	byUser, byChat, byTimeout := open(), open(), open()
	if ok, err := d.ResolveInterceptAs(byUser, "allowed", "allow", "user approved execution", "human", "alice", "192.0.2.1", &alice); err != nil || !ok {
		t.Fatalf("decide as user: ok=%v err=%v", ok, err)
	}
	if ok, err := d.ResolveInterceptAs(byChat, "denied", "deny", "user rejected execution", "human", "telegram:42", "chat telegram:7", nil); err != nil || !ok {
		t.Fatalf("decide from chat: ok=%v err=%v", ok, err)
	}
	if ok, err := d.ResolveIntercept(byTimeout, "timeout", "deny", "timed out", "system"); err != nil || !ok {
		t.Fatalf("timeout: ok=%v err=%v", ok, err)
	}
	wantUser(t, "decided_by_user_id of the user's decision", userColumn(t, d, "intercept_pending", "decided_by_user_id", byUser), &alice)
	wantUser(t, "decided_by_user_id of the chat press", userColumn(t, d, "intercept_pending", "decided_by_user_id", byChat), nil)
	wantUser(t, "decided_by_user_id of the timeout", userColumn(t, d, "intercept_pending", "decided_by_user_id", byTimeout), nil)
	var decidedBy string
	if err := d.QueryRow(`SELECT decided_by FROM intercept_pending WHERE id=$1`, byUser).Scan(&decidedBy); err != nil || decidedBy != "human" {
		t.Fatalf("decided_by text = %q, %v; it keeps the actor class", decidedBy, err)
	}

	// The reference is cleared, not the row, when the user is deleted.
	if _, err := d.Exec(`DELETE FROM users WHERE id=$1`, alice); err != nil {
		t.Fatal(err)
	}
	wantUser(t, "decided_by_user_id after the user is deleted", userColumn(t, d, "intercept_pending", "decided_by_user_id", byUser), nil)
}

// Approving a target pins it for the approver; revoking it names the revoker, and a pin the
// system revokes (a deleted task) names nobody.
func TestTargetPinRecordsApproverAndRevoker(t *testing.T) {
	d := openTargetDB(t)
	approver, revoker := attributionUser(t, d, "approver"), attributionUser(t, d, "revoker")
	task := targetTask(t, d, TaskCreateOptions{})
	scope := TargetScopeRef{TaskID: task.ID}

	id, _ := openTargetRequest(t, d, scope, "app.example.com", 443, "203.0.113.7")
	pin, ok, err := d.ResolveTargetRequestAs(id, true, "approver", "198.51.100.9", nil, &approver)
	if err != nil || !ok || pin == nil {
		t.Fatalf("approve: pin=%+v ok=%v err=%v", pin, ok, err)
	}
	wantUser(t, "target_pins.decided_by_user_id", userColumn(t, d, "target_pins", "decided_by_user_id", pin.ID), &approver)
	wantUser(t, "intercept_pending.decided_by_user_id of the request", userColumn(t, d, "intercept_pending", "decided_by_user_id", id), &approver)
	wantUser(t, "target_pins.revoked_by_user_id before a revoke", userColumn(t, d, "target_pins", "revoked_by_user_id", pin.ID), nil)

	revoked, err := d.RevokeTargetPinBy(scope, pin.ID, &revoker)
	if err != nil || revoked == nil || revoked.Status != TargetPinRevoked {
		t.Fatalf("revoke: %+v, %v", revoked, err)
	}
	wantUser(t, "target_pins.revoked_by_user_id", userColumn(t, d, "target_pins", "revoked_by_user_id", pin.ID), &revoker)

	// A pin revoked because its task was deleted has no revoker.
	other := targetTask(t, d, TaskCreateOptions{})
	autoPin := approveTarget(t, d, TargetScopeRef{TaskID: other.ID}, "svc.example.com", 443, "203.0.113.8")
	if err := d.DeleteTask(other.ID); err != nil {
		t.Fatal(err)
	}
	wantUser(t, "revoked_by_user_id of a pin revoked by a task deletion", userColumn(t, d, "target_pins", "revoked_by_user_id", autoPin.ID), nil)
	if st, reason := "", ""; d.QueryRow(`SELECT status, revoked_reason FROM target_pins WHERE id=$1`, autoPin.ID).Scan(&st, &reason) != nil || st != TargetPinRevoked || reason != TargetPinRevokedTaskDeleted {
		t.Fatalf("pin of the deleted task = %q/%q, want revoked/%s", st, reason, TargetPinRevokedTaskDeleted)
	}
}

func TestExemptionLogNamesTheUser(t *testing.T) {
	d := openTargetDB(t)
	alice := attributionUser(t, d, "exempt")
	before, _, err := d.TargetExemptions()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.ReplaceTargetExemptions(before, "test cleanup", "") })
	if err := d.ReplaceTargetExemptionsAs([]TargetExemption{{Host: "exempt.example.com", Port: 443}}, "alice", "digest-1", &alice); err != nil {
		t.Fatal(err)
	}
	if err := d.ReplaceTargetExemptions(nil, "someone", "digest-2"); err != nil {
		t.Fatal(err)
	}
	rows, err := d.Query(`SELECT digest, changed_by_user_id FROM target_gate_exemption_log WHERE digest IN ('digest-1','digest-2') ORDER BY id DESC LIMIT 2`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string]*int64{}
	for rows.Next() {
		var digest string
		var by *int64
		if err := rows.Scan(&digest, &by); err != nil {
			t.Fatal(err)
		}
		got[digest] = by
	}
	wantUser(t, "changed_by_user_id of a change by a user", got["digest-1"], &alice)
	wantUser(t, "changed_by_user_id of a change with no user", got["digest-2"], nil)
}

// Deleting a conversation keeps what was decided in it, with no conversation; a request
// still open is closed by the system instead of waiting for nobody.
func TestDeletingAConversationKeepsItsApprovals(t *testing.T) {
	for _, bulk := range []bool{false, true} {
		t.Run(fmt.Sprintf("bulk=%v", bulk), func(t *testing.T) {
			d := openTargetDB(t)
			alice := attributionUser(t, d, "conv-decider")
			conv := targetConversation(t, d)
			decided, err := d.CreateInterceptPending(0, conv.ID, "", "assistant", "bash", []byte(`{"command":"id"}`), "ask")
			if err != nil {
				t.Fatal(err)
			}
			open, err := d.CreateInterceptPending(0, conv.ID, "", "assistant", "bash", []byte(`{"command":"ls"}`), "ask")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id IN ($1,$2)`, decided, open) })
			if ok, err := d.ResolveInterceptAs(decided, "allowed", "allow", "user approved execution", "human", "alice", "192.0.2.1", &alice); err != nil || !ok {
				t.Fatalf("decide: ok=%v err=%v", ok, err)
			}

			if bulk {
				if gone, err := d.DeleteConversations([]int64{conv.ID}); err != nil || len(gone) != 1 {
					t.Fatalf("DeleteConversations = %v, %v", gone, err)
				}
			} else if err := d.DeleteConversation(conv.ID); err != nil {
				t.Fatal(err)
			}

			type row struct {
				conv    *int64
				status  string
				by      string
				user    *int64
				decided *time.Time
			}
			read := func(id int64) row {
				var r row
				if err := d.QueryRow(`SELECT conversation_id, status, decided_by, decided_by_user_id, decided_at FROM intercept_pending WHERE id=$1`, id).
					Scan(&r.conv, &r.status, &r.by, &r.user, &r.decided); err != nil {
					t.Fatalf("approval %d did not survive its conversation: %v", id, err)
				}
				return r
			}
			if r := read(decided); r.conv != nil || r.status != "allowed" || r.by != "human" || r.user == nil || *r.user != alice {
				t.Fatalf("decided approval = %+v, want kept as allowed by alice with no conversation", r)
			}
			if r := read(open); r.conv != nil || r.status != "denied" || r.by != "system" || r.decided == nil {
				t.Fatalf("open approval = %+v, want closed by the system with no conversation", r)
			}
		})
	}
}

// Migration 9007 can run again over its own result.
func TestDecisionActorMigrationIsIdempotent(t *testing.T) {
	d := openTargetDB(t)
	sqlText, err := fs.ReadFile(migrationsFS(), "9007_decision_actors.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(string(sqlText)); err != nil {
		t.Fatalf("9007 rerun: %v", err)
	}
	var rule string
	if err := d.QueryRow(`SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname='intercept_pending_conversation_id_fkey'`).Scan(&rule); err != nil {
		t.Fatal(err)
	}
	if want := "FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE SET NULL"; rule != want {
		t.Fatalf("intercept_pending_conversation_id_fkey = %q, want %q", rule, want)
	}
}

// A restore of an archive whose decider was deleted since does not fail on the user
// reference: the row comes back with none.
func TestArchiveRestoreSurvivesADeletedDecider(t *testing.T) {
	d := openTargetDB(t)
	gone := attributionUser(t, d, "gone-decider")
	task := targetTask(t, d, TaskCreateOptions{})
	pending, err := d.CreateInterceptPending(0, 0, strconv.FormatInt(task.ID, 10), "worker", "bash", []byte(`{"command":"id"}`), "ask")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := d.ResolveInterceptAs(pending, "allowed", "allow", "user approved execution", "human", "gone", "192.0.2.1", &gone); err != nil || !ok {
		t.Fatalf("decide: ok=%v err=%v", ok, err)
	}
	// The user is deleted after the snapshot is taken, so the snapshot still names them and
	// the restore must not fail on the reference.
	restoreAttribution(t, d, task.ID, "intercept_pending", func(map[string]any) {
		if _, err := d.Exec(`DELETE FROM users WHERE id=$1`, gone); err != nil {
			t.Fatal(err)
		}
	})
	var by *int64
	if err := d.QueryRow(`SELECT decided_by_user_id FROM intercept_pending WHERE id=$1`, pending).Scan(&by); err != nil {
		t.Fatalf("restored approval: %v", err)
	}
	wantUser(t, "restored intercept_pending.decided_by_user_id", by, nil)
}
