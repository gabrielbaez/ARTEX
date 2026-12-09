package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

func principalOfUser(u *db.User) *Principal {
	return &Principal{UserID: u.ID, Username: u.Username, DisplayName: u.DisplayName}
}

// asPrincipal is r as the authentication middleware would hand it on.
func asPrincipal(r *http.Request, p *Principal) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), principalKey{}, p))
}

type attributionFixture struct {
	t     *testing.T
	s     *Server
	m     *Manager
	ready bool // what the stand-in LLM resolver answers; false makes admission queue
}

func newAttributionFixture(t *testing.T) *attributionFixture {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	t.Cleanup(restoreConcurrencySetting(t, m))
	f := &attributionFixture{t: t, m: m, ready: true}
	f.s = newAdmissionTestServer(m, func(*Task) bool { return f.ready })
	return f
}

func (f *attributionFixture) user(name string) *db.User {
	f.t.Helper()
	return roleUser(f.t, f.m.pg, name, db.RoleOperator)
}

// task creates a legacy task (no creator) and removes it at the end.
func (f *attributionFixture) task(desc string) *Task {
	f.t.Helper()
	task, err := f.m.CreateTask(desc, "goal for "+desc, nil, 0, 0)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _, _ = f.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	return task
}

// stored is the attribution columns as the database holds them.
func (f *attributionFixture) stored(task *Task) (starter *int64, at *time.Time) {
	f.t.Helper()
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	if err := f.m.pg.QueryRow(`SELECT last_started_by_user_id, last_started_at FROM tasks WHERE id=$1`, id).Scan(&starter, &at); err != nil {
		f.t.Fatal(err)
	}
	return starter, at
}

func idEq(p *int64, want int64) bool { return p != nil && *p == want }

// wantStarter asserts the starter in the database and in memory, and returns the
// start time of the database row.
func (f *attributionFixture) wantStarter(step string, task *Task, want *db.User) time.Time {
	f.t.Helper()
	starter, at := f.stored(task)
	if !idEq(starter, want.ID) || at == nil {
		f.t.Fatalf("%s: stored starter = %v at %v, want user %d with a start time", step, starter, at, want.ID)
	}
	if got := task.lifecycleSnapshot().LastStartedByUserID; got != want.ID {
		f.t.Fatalf("%s: in-memory starter = %d, want %d", step, got, want.ID)
	}
	return *at
}

// Only an explicit human start records the starter. Queue promotion, reconcile,
// an automated resume (the chat bridge passes no principal) and a pause leave it
// alone, and a queued task keeps the person who asked rather than the moment a
// slot opened.
func TestLastStartedByIsHumanOnly(t *testing.T) {
	f := newAttributionFixture(t)
	alice, bob := f.user("alice"), f.user("bob")
	if err := f.m.SetConcurrency(true, 5); err != nil {
		t.Fatal(err)
	}
	task := f.task("starter attribution")
	if starter, at := f.stored(task); starter != nil || at != nil {
		t.Fatalf("a task nobody started has starter %v at %v", starter, at)
	}

	// Alice starts it while no LLM is usable: it queues, and is hers.
	f.ready = false
	queued, err := f.s.admitTaskBy(task, "resume", principalOfUser(alice))
	if err != nil || !queued {
		t.Fatalf("admission with no usable LLM: queued=%v err=%v, want queued", queued, err)
	}
	t0 := f.wantStarter("a queued start", task, alice)

	// The slot opens: the queue promotes it. That is automated.
	time.Sleep(1100 * time.Millisecond) // timestamps compare at the second
	f.ready = true
	f.s.reconcileConcurrency()
	if task.lifecycleSnapshot().Queued {
		t.Fatal("reconcile did not promote the queued task; the rest of this test would not exercise promotion")
	}
	if at := f.wantStarter("queue promotion", task, alice); !at.Equal(t0) {
		t.Fatalf("queue promotion moved the start time from %s to %s", t0, at)
	}

	// An automated admission of the same task (no principal) changes nothing.
	if _, err := f.s.admitTask(task, "resume"); err != nil {
		t.Fatal(err)
	}
	if at := f.wantStarter("automated admission", task, alice); !at.Equal(t0) {
		t.Fatalf("automated admission moved the start time from %s to %s", t0, at)
	}

	// A pause is not a start, whoever presses it.
	if _, err := f.s.applyTaskControlFor(task, "pause", nil, principalOfUser(bob)); err != nil {
		t.Fatal(err)
	}
	f.wantStarter("a pause by someone else", task, alice)

	// Resume without a principal: the chat bridge and the orchestrator.
	if _, err := f.s.applyTaskControl(task, "resume"); err != nil {
		t.Fatal(err)
	}
	f.wantStarter("an automated resume", task, alice)
	if _, err := f.s.applyTaskControl(task, "pause"); err != nil {
		t.Fatal(err)
	}

	// Bob resumes it: he is the last starter now.
	time.Sleep(1100 * time.Millisecond)
	if _, err := f.s.applyTaskControlFor(task, "resume", nil, principalOfUser(bob)); err != nil {
		t.Fatal(err)
	}
	if at := f.wantStarter("a resume by bob", task, bob); !at.After(t0) {
		t.Fatalf("a resume by bob left the start time at %s (was %s)", at, t0)
	}
}

// The HTTP entry points take the actor from the session, not from the request:
// control (single and batch) and the creation of a task.
func TestHumanStartPathsRecordThePrincipal(t *testing.T) {
	f := newAttributionFixture(t)
	alice, bob := f.user("alice"), f.user("bob")
	post := func(h http.HandlerFunc, path string, body any, who *db.User, id string) *httptest.ResponseRecorder {
		t.Helper()
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		if id != "" {
			r.SetPathValue("id", id)
		}
		rec := httptest.NewRecorder()
		h(rec, asPrincipal(r, principalOfUser(who)))
		return rec
	}

	single, batch := f.task("single control"), f.task("batch control")
	for _, task := range []*Task{single, batch} {
		if _, err := f.s.applyTaskControl(task, "pause"); err != nil {
			t.Fatal(err)
		}
	}
	if rec := post(f.s.control, "/api/tasks/"+single.ID+"/control", map[string]string{"action": "resume"}, alice, single.ID); rec.Code != 200 {
		t.Fatalf("control: %d %s", rec.Code, rec.Body.String())
	}
	f.wantStarter("resume through the control endpoint", single, alice)

	rec := post(f.s.controlTasksBatch, "/api/tasks/control/batch", map[string]any{"task_ids": []string{batch.ID}, "action": "resume"}, bob, "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("batch control: %d %s", rec.Code, rec.Body.String())
	}
	f.wantStarter("resume through the batch endpoint", batch, bob)

	// Creation: the creator is the caller whatever the body claims, and creating a
	// task starts it, so the creator is its first starter too.
	forged := map[string]any{"description": "created over HTTP", "goal": "[targetless] attribution probe",
		"created_by": map[string]any{"id": bob.ID}, "created_via": "agent", "created_by_user_id": bob.ID}
	rec = post(f.s.createTask, "/api/tasks", forged, alice, "")
	if rec.Code != 201 {
		t.Fatalf("create task: %d %s", rec.Code, rec.Body.String())
	}
	var created TaskDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	if created.CreatedBy == nil || created.CreatedBy.ID != alice.ID || created.CreatedBy.Username != alice.Username || created.CreatedVia != db.TaskCreatedViaUser {
		t.Fatalf("created task attributed to %+v via %q, want %s via user (the body must not decide)", created.CreatedBy, created.CreatedVia, alice.Username)
	}
	made, _ := f.m.Task(created.ID)
	f.wantStarter("creation", made, alice)
}

// Names in the DTOs come from the users table in one query; ?mine=1 keeps what
// the caller created or last started and nothing else.
func TestMineFilterAndAttributionDTO(t *testing.T) {
	f := newAttributionFixture(t)
	alice, bob, carol := f.user("alice"), f.user("bob"), f.user("carol")

	byAlice, err := f.m.CreateTaskWithOptions("made by alice", "goal", db.TaskCreateOptions{CreatedByUserID: &alice.ID, CreatedVia: db.TaskCreatedViaUser})
	if err != nil {
		t.Fatal(err)
	}
	byAgent, err := f.m.CreateTaskWithOptions("spawned by an agent of alice", "goal", db.TaskCreateOptions{CreatedByUserID: &alice.ID, CreatedVia: db.TaskCreatedViaAgent})
	if err != nil {
		t.Fatal(err)
	}
	byTrigger, err := f.m.CreateTaskWithOptions("made by a trigger", "goal", db.TaskCreateOptions{CreatedVia: db.TaskCreatedViaTrigger})
	if err != nil {
		t.Fatal(err)
	}
	legacy := f.task("old task")
	for _, task := range []*Task{byAlice, byAgent, byTrigger} {
		task := task
		t.Cleanup(func() { _, _ = f.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	}
	// Bob restarts the trigger's task: it is his now by the starter rule.
	if _, err := f.s.admitTaskBy(byTrigger, "resume", principalOfUser(bob)); err != nil {
		t.Fatal(err)
	}

	list := func(query string, who *db.User) map[string]TaskDTO {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/tasks"+query, nil)
		if who != nil {
			r = asPrincipal(r, principalOfUser(who))
		}
		rec := httptest.NewRecorder()
		f.s.listTasks(rec, r)
		if rec.Code != 200 {
			t.Fatalf("list %s: %d %s", query, rec.Code, rec.Body.String())
		}
		var out struct {
			Tasks []TaskDTO `json:"tasks"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		byID := map[string]TaskDTO{}
		for _, dto := range out.Tasks {
			byID[dto.ID] = dto
		}
		return byID
	}
	want := func(step string, got map[string]TaskDTO, in []*Task, out []*Task) {
		t.Helper()
		for _, task := range in {
			if _, ok := got[task.ID]; !ok {
				t.Errorf("%s: task %s (%s) is missing", step, task.ID, task.Description)
			}
		}
		for _, task := range out {
			if _, ok := got[task.ID]; ok {
				t.Errorf("%s: task %s (%s) is listed", step, task.ID, task.Description)
			}
		}
	}

	all := list("", alice)
	want("no filter", all, []*Task{byAlice, byAgent, byTrigger, legacy}, nil)
	want("mine, alice", list("?mine=1", alice), []*Task{byAlice, byAgent}, []*Task{byTrigger, legacy})
	want("mine, bob", list("?mine=1", bob), []*Task{byTrigger}, []*Task{byAlice, byAgent, legacy})
	want("mine, carol", list("?mine=1", carol), nil, []*Task{byAlice, byAgent, byTrigger, legacy})
	want("mine, no session", list("?mine=1", nil), nil, []*Task{byAlice, byAgent, byTrigger, legacy})

	a := all[byAlice.ID]
	if a.CreatedBy == nil || a.CreatedBy.ID != alice.ID || a.CreatedBy.Username != alice.Username || a.CreatedVia != "user" || a.LastStartedBy != nil || a.LastStartedAt != nil {
		t.Errorf("task made by alice = created_by %+v via %q started by %+v at %v", a.CreatedBy, a.CreatedVia, a.LastStartedBy, a.LastStartedAt)
	}
	if g := all[byAgent.ID]; g.CreatedVia != "agent" || g.CreatedBy == nil || g.CreatedBy.ID != alice.ID {
		t.Errorf("agent-spawned task = %+v via %q", g.CreatedBy, g.CreatedVia)
	}
	tr := all[byTrigger.ID]
	if tr.CreatedBy != nil || tr.CreatedVia != "trigger" || tr.LastStartedBy == nil || tr.LastStartedBy.ID != bob.ID || tr.LastStartedAt == nil {
		t.Errorf("trigger task restarted by bob = created_by %+v via %q started by %+v at %v", tr.CreatedBy, tr.CreatedVia, tr.LastStartedBy, tr.LastStartedAt)
	}
	if lg := all[legacy.ID]; lg.CreatedBy != nil || lg.CreatedVia != "legacy" || lg.LastStartedBy != nil {
		t.Errorf("legacy task = %+v via %q, want unknown (never guessed)", lg.CreatedBy, lg.CreatedVia)
	}

	// The detail endpoint says the same.
	r := httptest.NewRequest(http.MethodGet, "/api/tasks/"+byAlice.ID, nil)
	r.SetPathValue("id", byAlice.ID)
	rec := httptest.NewRecorder()
	f.s.getTask(rec, r)
	var detail TaskDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil || detail.CreatedBy == nil || detail.CreatedBy.ID != alice.ID || detail.CreatedVia != "user" {
		t.Errorf("task detail = %+v via %q (%v), want alice via user", detail.CreatedBy, detail.CreatedVia, err)
	}

	// A user who is deleted leaves the task with no name, not an error.
	if _, err := f.m.pg.Exec(`DELETE FROM users WHERE id=$1`, alice.ID); err != nil {
		t.Fatal(err)
	}
	if a := list("", bob)[byAlice.ID]; a.ID == "" || a.CreatedBy != nil || a.CreatedVia != "user" {
		t.Errorf("task of a deleted user = %+v via %q, want it listed with no creator", a.CreatedBy, a.CreatedVia)
	}
}

// Agent-spawned tasks: the creator is the creator of the calling task, taken from
// the server-owned run context. A model-written parent_ref decides nothing, and a
// trigger's run is never a person's.
func TestSpawnTaskAttribution(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	alice := roleUser(t, m.pg, "spawner", db.RoleOperator)
	caller, err := m.CreateTaskWithOptions("calling task", "goal", db.TaskCreateOptions{CreatedByUserID: &alice.ID, CreatedVia: db.TaskCreatedViaUser})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(caller.ID, DeleteTaskOptions{}) })
	callerCtx := func(c context.Context) context.Context {
		return intercept.WithTargetScope(c, intercept.TargetScope{TaskID: caller.ID, Enabled: func() bool { return false }})
	}

	spawn := func(c context.Context, parentRef string) *Task {
		t.Helper()
		in, _ := json.Marshal(map[string]any{"description": "child", "goal": "attribution probe", "parent_ref": parentRef})
		res, err := s.toolSpawnTask().Call(c, in, nil)
		if err != nil || res.IsError {
			t.Fatalf("spawn_task: err=%v res=%s", err, res.Flatten())
		}
		id := strings.TrimSpace(strings.TrimPrefix(res.Flatten(), "task created:"))
		t.Cleanup(func() { _, _ = m.DeleteTask(id, DeleteTaskOptions{}) })
		child, ok := m.Task(id)
		if !ok {
			t.Fatalf("spawned task %q not found", id)
		}
		return child
	}
	cases := []struct {
		name    string
		ctx     context.Context
		parent  string
		creator int64
		via     string
	}{
		{"a task agent spawns a child", callerCtx(ctx), "", alice.ID, "agent"},
		{"a chat session (no calling task)", ctx, "", 0, "agent"},
		{"a model-written parent_ref is not an owner", ctx, caller.ID, 0, "agent"},
		{"a trigger's run, even with a calling task", withTriggerRun(callerCtx(ctx)), caller.ID, 0, "trigger"},
	}
	for _, c := range cases {
		child := spawn(c.ctx, c.parent)
		if child.CreatedByUserID != c.creator || child.CreatedVia != c.via {
			t.Errorf("%s: creator %d via %q, want %d via %q", c.name, child.CreatedByUserID, child.CreatedVia, c.creator, c.via)
		}
		id, _ := strconv.ParseInt(child.ID, 10, 64)
		var stored *int64
		var via string
		if err := m.pg.QueryRow(`SELECT created_by_user_id, created_via FROM tasks WHERE id=$1`, id).Scan(&stored, &via); err != nil {
			t.Fatal(err)
		}
		if via != c.via || (c.creator == 0) != (stored == nil) || (stored != nil && *stored != c.creator) {
			t.Errorf("%s: stored creator %v via %q, want %d via %q", c.name, stored, via, c.creator, c.via)
		}
		// An agent never records a starter: no person asked for this start.
		if starter, _ := (&attributionFixture{t: t, m: m}).stored(child); starter != nil {
			t.Errorf("%s: an agent-spawned task has starter %d", c.name, *starter)
		}
	}
}

// The chat bridge and the orchestrator pause and resume as the system, never as a person.
var _ = agent.AbortPausedByUser
