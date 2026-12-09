package server

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

type deleteGuardEnv struct {
	*egressEnv
	creator, other, admin  string // tokens
	creatorUser, otherUser *db.User
	owned                  func(desc string) *Task // created by creatorUser
	ownedBy                func(u *db.User, desc string) *Task
	legacy                 func(desc string) *Task // no creator
	archive                func(*Task) int64       // a ready archive of the task
}

func newDeleteGuardEnv(t *testing.T) *deleteGuardEnv {
	t.Helper()
	e := &deleteGuardEnv{egressEnv: newEgressEnv(t)}
	e.creatorUser, e.creator = gateUser(t, e.s, "guard-creator", db.RoleOperator)
	e.otherUser, e.other = gateUser(t, e.s, "guard-other", db.RoleOperator)
	_, e.admin = gateUser(t, e.s, "guard-admin", db.RoleOperator, db.RoleAdmin)
	mk := func(creator *int64, via, desc string) *Task {
		task, err := e.s.m.CreateTaskWithOptions(desc, "goal for "+desc, db.TaskCreateOptions{CreatedByUserID: creator, CreatedVia: via})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = e.s.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
		return task
	}
	e.ownedBy = func(u *db.User, desc string) *Task { return mk(&u.ID, db.TaskCreatedViaUser, desc) }
	e.owned = func(desc string) *Task { return e.ownedBy(e.creatorUser, desc) }
	e.legacy = func(desc string) *Task { return mk(nil, db.TaskCreatedViaLegacy, desc) }
	e.archive = func(task *Task) int64 {
		id, _ := strconv.ParseInt(task.ID, 10, 64)
		var aid int64
		if err := e.s.m.pg.QueryRow(`INSERT INTO task_archives(task_id, state) VALUES ($1,'ready') RETURNING id`, id).Scan(&aid); err != nil {
			t.Fatal(err)
		}
		return aid
	}
	return e
}

func (e *deleteGuardEnv) exists(task *Task) bool {
	_, ok := e.s.m.Task(task.ID)
	return ok
}

// The task delete matrix: the creator and an admin may delete, another operator
// may not, a task with no creator is the admin's, and having started a task does
// not make it yours. A refusal changes nothing and carries the fixed 403 body.
func TestDeleteTaskGuardMatrix(t *testing.T) {
	e := newDeleteGuardEnv(t)
	cases := []struct {
		name  string
		who   string
		task  func() *Task
		allow bool
	}{
		{"creator deletes their task", e.creator, func() *Task { return e.owned("own") }, true},
		{"admin deletes someone's task", e.admin, func() *Task { return e.owned("admin deletes") }, true},
		{"another operator", e.other, func() *Task { return e.owned("other deletes") }, false},
		{"legacy task, operator", e.other, func() *Task { return e.legacy("legacy op") }, false},
		{"legacy task, even its would-be creator", e.creator, func() *Task { return e.legacy("legacy creator") }, false},
		{"legacy task, admin", e.admin, func() *Task { return e.legacy("legacy admin") }, true},
	}
	for _, c := range cases {
		task := c.task()
		code, body := e.do("DELETE", "/api/tasks/"+task.ID, "", c.who)
		switch {
		case c.allow && code != 200:
			t.Errorf("%s: status %d %s, want 200", c.name, code, body)
		case c.allow && e.exists(task):
			t.Errorf("%s: answered 200 but the task is still there", c.name)
		case !c.allow && (code != 403 || strings.TrimSpace(body) != `{"error":"Forbidden"}`):
			t.Errorf("%s: status %d %s, want the fixed 403", c.name, code, body)
		case !c.allow && !e.exists(task):
			t.Errorf("%s: refused, but the task was deleted", c.name)
		}
	}

	// The person who last started a task does not own it.
	task := e.owned("started by other")
	status := task.lifecycleSnapshot().Status
	if err := e.s.m.ApplyTaskAdmissionBy(task.ID, status, status, false, "resume", false, &e.otherUser.ID); err != nil {
		t.Fatal(err)
	}
	if got := task.lifecycleSnapshot().LastStartedByUserID; got != e.otherUser.ID {
		t.Fatalf("setup: starter = %d, want %d", got, e.otherUser.ID)
	}
	if code, body := e.do("DELETE", "/api/tasks/"+task.ID, "", e.other); code != 403 || !e.exists(task) {
		t.Errorf("starter who is not the creator: status %d %s, task exists=%v; want 403 and kept", code, body, e.exists(task))
	}

	// A task that is not loaded in memory (archived, not loaded yet, a restart
	// race) is judged by its stored row, not waved through.
	unloaded := func(desc string, creator func(string) *Task) *Task {
		task := creator(desc)
		n, _ := strconv.ParseInt(task.ID, 10, 64)
		e.s.m.forgetTask(task.ID, n)
		if e.exists(task) {
			t.Fatalf("setup: task %s is still loaded", task.ID)
		}
		return task
	}
	stored := func(task *Task) bool {
		n, _ := strconv.ParseInt(task.ID, 10, 64)
		got, err := e.s.m.pg.GetTask(n)
		return err == nil && got != nil
	}
	for _, c := range []struct {
		name  string
		who   string
		make  func(string) *Task
		allow bool
	}{
		{"another operator, task not in memory", e.other, e.owned, false},
		{"legacy task not in memory, operator", e.creator, e.legacy, false},
		{"creator, task not in memory", e.creator, e.owned, true},
		{"admin, legacy task not in memory", e.admin, e.legacy, true},
	} {
		task := unloaded(c.name, c.make)
		code, body := e.do("DELETE", "/api/tasks/"+task.ID, "", c.who)
		switch {
		case !c.allow && (code != 403 || strings.TrimSpace(body) != `{"error":"Forbidden"}` || !stored(task)):
			t.Errorf("%s: status %d %s, stored=%v; want the fixed 403 and the row kept", c.name, code, body, stored(task))
		case c.allow && (code != 200 || stored(task)):
			t.Errorf("%s: status %d %s, stored=%v; want 200 and the row gone", c.name, code, body, stored(task))
		}
	}

	// No such task at all is a 404 for everyone, not a silent success.
	for _, who := range []string{e.other, e.admin} {
		if code, body := e.do("DELETE", "/api/tasks/999999999", "", who); code != 404 {
			t.Errorf("deleting a task that does not exist: status %d %s, want 404", code, body)
		}
	}
}

// Deleting an archive removes the task, so it follows the same rule, one by one
// and in bulk. The bulk path deletes what it may and reports each task it skipped.
func TestDeleteArchiveGuard(t *testing.T) {
	e := newDeleteGuardEnv(t)
	state := func(aid int64) string {
		var s string
		if err := e.s.m.pg.QueryRow(`SELECT state FROM task_archives WHERE id=$1`, aid).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}

	single := []struct {
		name  string
		who   string
		task  func() *Task
		allow bool
	}{
		{"creator", e.creator, func() *Task { return e.owned("archived own") }, true},
		{"another operator", e.other, func() *Task { return e.owned("archived other") }, false},
		{"legacy task, operator", e.creator, func() *Task { return e.legacy("archived legacy") }, false},
		{"legacy task, admin", e.admin, func() *Task { return e.legacy("archived legacy admin") }, true},
	}
	for _, c := range single {
		aid := e.archive(c.task())
		code, body := e.do("DELETE", fmt.Sprintf("/api/task-archives/%d", aid), "", c.who)
		want := map[bool]string{true: "delete_queued", false: "ready"}[c.allow]
		if (c.allow && code != 202) || (!c.allow && (code != 403 || strings.TrimSpace(body) != `{"error":"Forbidden"}`)) || state(aid) != want {
			t.Errorf("archive delete, %s: status %d %s, state %q; want allow=%v and state %q", c.name, code, body, state(aid), c.allow, want)
		}
	}

	// A missing archive is a 404 for the single call and an item error in bulk, never a deletion.
	if code, body := e.do("DELETE", "/api/task-archives/999999999", "", e.admin); code != 404 {
		t.Errorf("deleting a missing archive: status %d %s, want 404", code, body)
	}
	if code, resp := e.do("POST", "/api/task-archives/delete/batch", `{"archive_ids":[999999999]}`, e.other); code != 202 ||
		!strings.Contains(resp, `"ok":false`) || strings.Contains(resp, `"forbidden"`) {
		t.Errorf("bulk delete of a missing archive: %d %s, want one failed, not forbidden, item", code, resp)
	}

	// Bulk, as the creator: own task goes, another's and a legacy one are reported.
	mine, theirs, old := e.archive(e.owned("bulk own")), e.archive(e.ownedBy(e.otherUser, "bulk theirs")), e.archive(e.legacy("bulk legacy"))
	body := fmt.Sprintf(`{"archive_ids":[%d,%d,%d]}`, mine, theirs, old)
	code, resp := e.do("POST", "/api/task-archives/delete/batch", body, e.creator)
	if code != 202 {
		t.Fatalf("bulk archive delete: %d %s", code, resp)
	}
	var out struct {
		Items []archiveBatchItem `json:"items"`
	}
	if err := json.Unmarshal([]byte(resp), &out); err != nil || len(out.Items) != 3 {
		t.Fatalf("bulk response = %s (%v), want one item per archive", resp, err)
	}
	byArchive := map[int64]archiveBatchItem{}
	for _, it := range out.Items {
		byArchive[it.Archive] = it
	}
	if it := byArchive[mine]; !it.OK || !it.Queued || it.Forbidden || state(mine) != "delete_queued" {
		t.Errorf("own archive in bulk = %+v, state %q; want queued", it, state(mine))
	}
	for name, aid := range map[string]int64{"legacy": old, "another operator's": theirs} {
		it := byArchive[aid]
		if it.OK || it.Queued || !it.Forbidden || it.Error == "" || state(aid) != "ready" {
			t.Errorf("%s archive in bulk = %+v, state %q; want skipped, reported and untouched", name, it, state(aid))
		}
	}
	// An admin deletes the rest in one call.
	code, resp = e.do("POST", "/api/task-archives/delete/batch", fmt.Sprintf(`{"archive_ids":[%d,%d]}`, theirs, old), e.admin)
	if code != 202 || state(old) != "delete_queued" || state(theirs) != "delete_queued" {
		t.Errorf("admin bulk delete: %d %s; states %q %q", code, resp, state(theirs), state(old))
	}
}
