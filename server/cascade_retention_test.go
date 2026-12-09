package server

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Cascade retention (epic H3): deleting a task, deleting a chat that has
// approvals, and deleting a user row all leave the evidence of a decision
// behind. The identity audit log keeps every event with the actor's name as it
// was written; an approval request outlives its chat and its decider, with the
// reference to either set to NULL, never deleted. What goes with a task (its
// scope rows) is kept as the event that recorded it.
func TestDecisionEvidenceSurvivesDeletes(t *testing.T) {
	e := newDecisionEnv(t)
	pg := e.s.m.pg
	input := `{"command":"id"}`

	// A task with an approver's scope row, one approval the approver decided
	// and one that is still open.
	task := e.task("retention task")
	taskNum, _ := strconv.ParseInt(task.ID, 10, 64)
	host := fmt.Sprintf("retention-%d.example.test", time.Now().UnixNano())
	e.reached("add scope", "POST", "/api/tasks/"+task.ID+"/scope", fmt.Sprintf(`{"kind":"subdomain","value":%q}`, host), e.approverTok, 200)
	taskDecided, taskOpen := e.pending(task.ID, "Bash", input), e.pending(task.ID, "Bash", input)
	e.reached("decide on the task", "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", taskDecided), `{"decision":"allowed"}`, e.approverTok, 200)

	// A chat of a third person with the same: one approval decided by the
	// approver, one open. The admin deletes it (an admin may delete any chat).
	chatOwner := roleUser(t, pg, "retention-chat-owner", db.RoleOperator)
	conv, err := pg.CreateConversationOwned(&chatOwner.ID, "mainagent", "retention chat", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteConversation(conv.ID) })
	chatPending := func() int64 {
		id, err := pg.CreateInterceptPending(0, conv.ID, "", "worker", "Bash", []byte(input), "rule says ask")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		return id
	}
	chatDecided, chatOpen := chatPending(), chatPending()
	e.reached("decide in the chat", "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", chatDecided), `{"decision":"denied"}`, e.approverTok, 200)

	audit := func() map[int64]auditSnap {
		t.Helper()
		rows, err := pg.Query(`SELECT id, event, actor_username, actor_user_id FROM identity_audit_log WHERE id > $1`, e.since)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[int64]auditSnap{}
		for rows.Next() {
			var id int64
			var s auditSnap
			if err := rows.Scan(&id, &s.event, &s.actor, &s.actorID); err != nil {
				t.Fatal(err)
			}
			out[id] = s
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	type pend struct {
		status, decidedBy string
		conv, byUser      *int64
	}
	pending := func(id int64) pend {
		t.Helper()
		var p pend
		if err := pg.QueryRow(`SELECT status, decided_by, conversation_id, decided_by_user_id FROM intercept_pending WHERE id=$1`, id).
			Scan(&p.status, &p.decidedBy, &p.conv, &p.byUser); err != nil {
			t.Fatalf("approval request %d is gone: %v", id, err)
		}
		return p
	}
	// sameEvents fails unless every event of before is still there with the
	// same name and actor name, and no actor reference changed except to NULL
	// for a user in gone.
	sameEvents := func(when string, before map[int64]auditSnap, gone ...int64) {
		t.Helper()
		after := audit()
		for id, b := range before {
			a, ok := after[id]
			if !ok {
				t.Errorf("%s: audit event %d (%s) was deleted", when, id, b.event)
				continue
			}
			if a.event != b.event || a.actor != b.actor {
				t.Errorf("%s: audit event %d is now %s/%q, was %s/%q", when, id, a.event, a.actor, b.event, b.actor)
			}
			wasGone := b.actorID != nil && containsID(gone, *b.actorID)
			switch {
			case wasGone && a.actorID != nil:
				t.Errorf("%s: audit event %d (%s) still points at deleted user %d", when, id, b.event, *a.actorID)
			case !wasGone && (a.actorID == nil) != (b.actorID == nil):
				t.Errorf("%s: audit event %d (%s) actor reference %v -> %v", when, id, b.event, b.actorID, a.actorID)
			}
		}
	}

	before := audit()
	for _, ev := range []string{"decision.scope_approved", "decision.intercept"} {
		if n := countEvents(before, ev); n == 0 {
			t.Fatalf("setup: no %s event", ev)
		}
	}

	// Delete the task, then the chat.
	e.reached("delete the task", "DELETE", "/api/tasks/"+task.ID, `{}`, e.adminTok, 200)
	var scopeRows int
	if err := pg.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, taskNum).Scan(&scopeRows); err != nil || scopeRows != 0 {
		t.Fatalf("scope rows of the deleted task = %d, %v: the evidence is the audit event", scopeRows, err)
	}
	e.reached("delete the chat", "DELETE", fmt.Sprintf("/api/conversations/%d", conv.ID), ``, e.adminTok, 200)
	afterDeletes := audit()
	if got := countEvents(afterDeletes, "task.deleted"); got != 1 {
		t.Fatalf("%d task.deleted events, want 1", got)
	}
	if got := countEvents(afterDeletes, "chat.deleted"); got != 1 {
		t.Fatalf("%d chat.deleted events, want 1", got)
	}
	// A request made in a chat still says so after the chat is gone: its
	// transcript fields stay the admins', not the approvers'.
	for name, want := range map[string]map[int64]bool{"chat": {chatDecided: true, chatOpen: true}, "task": {taskDecided: false, taskOpen: false}} {
		for id, from := range want {
			if got, err := pg.InterceptFromChat(id); err != nil || got != from {
				t.Errorf("%s approval %d: from_chat = %v (%v), want %v", name, id, got, err, from)
			}
		}
	}
	sameEvents("after deleting the task and the chat", before)
	var scopeEvent bool
	for _, ev := range e.events("decision.scope_approved") {
		scopeEvent = scopeEvent || ev.Detail["value"] == host
	}
	if !scopeEvent {
		t.Fatalf("no decision.scope_approved event names %s: the deleted scope row left no record", host)
	}
	for name, id := range map[string]int64{"task approval": taskDecided, "open task approval": taskOpen} {
		if p := pending(id); p.conv != nil {
			t.Errorf("%s has a chat reference %d", name, *p.conv)
		}
	}
	if p := pending(taskDecided); p.byUser == nil || *p.byUser != e.approver.ID || p.decidedBy != "human" {
		t.Errorf("the task approval's decider = %v/%q, want %d/human", p.byUser, p.decidedBy, e.approver.ID)
	}
	if p := pending(chatDecided); p.conv != nil || p.byUser == nil || *p.byUser != e.approver.ID || p.status != "denied" {
		t.Errorf("the chat's decided approval = %+v, want its row with no chat and the approver", p)
	}
	if p := pending(chatOpen); p.conv != nil || p.status != "denied" || p.decidedBy != "system" {
		t.Errorf("the chat's open approval = %+v, want it closed by the system with no chat", p)
	}

	// Delete the users' rows directly: the decider and the deleting admin.
	if _, err := pg.Exec(`DELETE FROM users WHERE id = ANY($1)`, []int64{e.approver.ID, e.admin.ID}); err != nil {
		t.Fatalf("deleting the users: %v", err)
	}
	sameEvents("after deleting the users", afterDeletes, e.approver.ID, e.admin.ID)
	for _, ev := range []string{"decision.scope_approved", "decision.intercept", "task.deleted", "chat.deleted"} {
		for id, s := range audit() {
			if s.event == ev && (s.actorID != nil || s.actor == "") {
				t.Errorf("event %d (%s): actor reference %v, name %q; want NULL and the written name", id, ev, s.actorID, s.actor)
			}
		}
	}
	for name, id := range map[string]int64{"task approval": taskDecided, "chat approval": chatDecided} {
		if p := pending(id); p.byUser != nil || p.decidedBy != "human" {
			t.Errorf("the %s after its decider was deleted = %v/%q, want NULL and human", name, p.byUser, p.decidedBy)
		}
	}
}

func containsID(ids []int64, id int64) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

// auditSnap is what the retention test compares of an audit row.
type auditSnap struct {
	event, actor string
	actorID      *int64
}

func countEvents(m map[int64]auditSnap, event string) int {
	n := 0
	for _, s := range m {
		if s.event == event {
			n++
		}
	}
	return n
}
