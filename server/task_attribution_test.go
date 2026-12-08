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

// actions returns the task's task_action rows by action, oldest first.
func taskActions(t *testing.T, task *Task) map[string][]db.Activity {
	t.Helper()
	rows, _, err := task.Store.ActivityList(nil, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]db.Activity{}
	for _, a := range rows {
		if a.Kind != "task_action" {
			continue
		}
		var meta struct {
			Action string `json:"action"`
		}
		if err := json.Unmarshal(a.Metadata, &meta); err != nil {
			t.Fatalf("task_action metadata %s: %v", a.Metadata, err)
		}
		out[meta.Action] = append(out[meta.Action], a)
	}
	return out
}

func wantHuman(t *testing.T, step string, rows []db.Activity, who *db.User) {
	t.Helper()
	if len(rows) != 1 {
		t.Fatalf("%s: %d rows, want 1", step, len(rows))
	}
	a := rows[0]
	if a.ActorKind != db.ActorKindHuman || a.ActorUserID == nil || *a.ActorUserID != who.ID || a.ActorName != who.Username {
		t.Fatalf("%s: row = kind %q actor %v name %q, want human %d %q", step, a.ActorKind, a.ActorUserID, a.ActorName, who.ID, who.Username)
	}
}

// A person's action on a task is in its activity history with their id and a
// name snapshot; the system's own rows are automated with no actor, and an
// automated pause or resume writes no action at all. The list names the person
// from the users table, and keeps the snapshot after the account is deleted.
func TestHumanActionsCarryTheActor(t *testing.T) {
	f := newAttributionFixture(t)
	alice, bob := f.user("alice"), f.user("bob")
	task := f.task("activity actors")

	// A person pauses and resumes it.
	if _, err := f.s.applyTaskControlFor(task, "pause", nil, principalOfUser(alice)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.applyTaskControlFor(task, "resume", nil, principalOfUser(bob)); err != nil {
		t.Fatal(err)
	}
	acts := taskActions(t, task)
	wantHuman(t, "pause", acts["pause"], alice)
	wantHuman(t, "resume of a task that never ran is its start", acts["start"], bob)

	// The automated paths: no principal, no action row.
	if _, err := f.s.applyTaskControlWithCause(task, "pause", agent.AbortPausedByOrchestrator); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.applyTaskControl(task, "resume"); err != nil {
		t.Fatal(err)
	}
	if acts := taskActions(t, task); len(acts["pause"]) != 1 || len(acts["start"]) != 1 || len(acts["resume"]) != 0 {
		t.Fatalf("an automated pause or resume wrote an action row: %d pause, %d start, %d resume", len(acts["pause"]), len(acts["start"]), len(acts["resume"]))
	}
	// A row the system writes is automated, with no actor.
	auto := f.s.engine.emitActivity(task, db.Activity{Worker: "system", Kind: "text", Summary: "scheduler admitted the task"})
	rows, _, err := task.Store.ActivityPage(db.ActivitySessionFilter{}, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[int64]db.Activity{}
	for _, a := range rows {
		byID[a.ID] = a
	}
	if a := byID[auto.ID]; a.ActorKind != db.ActorKindAutomated || a.ActorUserID != nil || a.ActorName != "" {
		t.Fatalf("a system row = kind %q actor %v name %q, want automated with no actor", a.ActorKind, a.ActorUserID, a.ActorName)
	}
	// A row from before the columns reads as legacy.
	if _, err := f.m.pg.Exec(`UPDATE activity SET actor_kind='legacy', actor_user_id=NULL, actor_name=NULL WHERE id=$1`, auto.ID); err != nil {
		t.Fatal(err)
	}

	// The API names the person from the users table, in one query.
	dtos := f.s.activityDTOsWithActors(rows)
	var pauseDTO, legacyDTO *ActivityDTO
	for i := range dtos {
		switch dtos[i].Seq {
		case acts["pause"][0].ID:
			pauseDTO = &dtos[i]
		case auto.ID:
			legacyDTO = &dtos[i]
		}
	}
	if pauseDTO == nil || pauseDTO.Actor == nil || pauseDTO.Actor.ID != alice.ID || pauseDTO.Actor.Username != alice.Username || pauseDTO.ActorKind != "human" {
		t.Fatalf("pause in the list = %+v, want alice as a human actor", pauseDTO)
	}
	if rows2, _, err := task.Store.ActivityList(nil, 0, 1000); err != nil {
		t.Fatal(err)
	} else if dtos := f.s.activityDTOsWithActors(rows2); len(dtos) != len(rows2) {
		t.Fatalf("ActivityList = %d rows, %d DTOs", len(rows2), len(dtos))
	}
	if legacyDTO == nil || legacyDTO.Actor != nil {
		t.Fatalf("a legacy row in the list = %+v, want no actor", legacyDTO)
	}
	legacyRows, _, err := task.Store.ActivityPage(db.ActivitySessionFilter{}, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range legacyRows {
		if a.ID == auto.ID && a.ActorKind != db.ActorKindLegacy {
			t.Fatalf("a row from before the columns reads as %q, want legacy", a.ActorKind)
		}
	}

	// Delete the account: the row stays human with the name it was written with.
	if _, err := f.m.pg.Exec(`DELETE FROM users WHERE id=$1`, alice.ID); err != nil {
		t.Fatal(err)
	}
	rows, _, err = task.Store.ActivityPage(db.ActivitySessionFilter{}, 0, 200)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range rows {
		if a.ID == acts["pause"][0].ID {
			if a.ActorKind != db.ActorKindHuman || a.ActorUserID != nil || a.ActorName != alice.Username {
				t.Fatalf("after the user is deleted: kind %q actor %v name %q, want human, no id, the name kept", a.ActorKind, a.ActorUserID, a.ActorName)
			}
			if d := f.s.activityDTOsWithActors([]db.Activity{a})[0]; d.Actor != nil || d.ActorName != alice.Username {
				t.Fatalf("DTO after the user is deleted = %+v, want actor null and the name kept", d)
			}
		}
	}
	if feed, err := f.m.pg.ActivityRecentAll(200); err != nil {
		t.Fatal(err)
	} else {
		for _, a := range feed {
			if a.ID == acts["start"][0].ID && (a.ActorKind != db.ActorKindHuman || a.ActorUserID == nil || *a.ActorUserID != bob.ID) {
				t.Fatalf("global feed row = kind %q actor %v, want human bob", a.ActorKind, a.ActorUserID)
			}
		}
	}
}

// The HTTP edits that were already activity rows (target gate, scope) and the
// start of a task name the person from the session, not from the body.
func TestHandlersRecordTheSessionActor(t *testing.T) {
	f := newAttributionFixture(t)
	alice, bob := f.user("alice"), f.user("bob")
	task := f.task("handler actors")
	call := func(h http.HandlerFunc, method, path string, body any, who *db.User, pathValues map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, bytes.NewReader(raw))
		r.SetPathValue("id", task.ID)
		for k, v := range pathValues {
			r.SetPathValue(k, v)
		}
		rec := httptest.NewRecorder()
		h(rec, asPrincipal(r, principalOfUser(who)))
		return rec
	}

	// Scope: alice adds, bob removes. The body cannot name an actor.
	rec := call(f.s.taskScopeAdd, "POST", "/x", map[string]any{"kind": "root_domain", "value": "attr-scope.example.test", "reason": "test", "actor": "bob", "actor_user_id": bob.ID}, alice, nil)
	if rec.Code != 200 {
		t.Fatalf("scope add: %d %s", rec.Code, rec.Body.String())
	}
	taskNum, _ := strconv.ParseInt(task.ID, 10, 64)
	scopes, err := f.m.Assets().ListTaskScope(taskNum)
	if err != nil || len(scopes) == 0 {
		t.Fatalf("scope rows after the add: %v, %v", scopes, err)
	}
	added := struct{ ID int64 }{ID: scopes[len(scopes)-1].ID}
	if rec := call(f.s.taskScopeDelete, "DELETE", "/x", nil, bob, map[string]string{"sid": strconv.FormatInt(added.ID, 10)}); rec.Code != 200 {
		t.Fatalf("scope delete: %d %s", rec.Code, rec.Body.String())
	}
	acts := taskActions(t, task)
	wantHuman(t, "scope add", acts["scope_add"], alice)
	wantHuman(t, "scope delete", acts["scope_delete"], bob)

	// Target gate: the existing row names the person in its columns.
	if rec := call(f.s.updateTaskMetadata, "PATCH", "/x", map[string]any{"target_gate": true}, alice, nil); rec.Code != 200 {
		t.Fatalf("gate on: %d %s", rec.Code, rec.Body.String())
	}
	rows, _, err := task.Store.ActivityList(nil, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range rows {
		if a.Kind == "target_gate_changed" {
			found = true
			if a.ActorKind != db.ActorKindHuman || a.ActorUserID == nil || *a.ActorUserID != alice.ID || a.ActorName != alice.Username {
				t.Errorf("target gate row = kind %q actor %v name %q, want human alice", a.ActorKind, a.ActorUserID, a.ActorName)
			}
		}
	}
	if !found {
		t.Error("no target_gate_changed row")
	}

	// Creating a task records the creation and the start, both as the caller.
	rec = call(f.s.createTask, "POST", "/api/tasks", map[string]any{"description": "actor on create", "goal": "[targetless] activity actor probe"}, bob, nil)
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var created TaskDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	made, _ := f.m.Task(created.ID)
	acts = taskActions(t, made)
	wantHuman(t, "create", acts["create"], bob)
	wantHuman(t, "start", acts["start"], bob)

	// A response that replaces a task on the client keeps who created it.
	if rec := call(f.s.updateTaskMetadata, "PATCH", "/x", map[string]any{"pinned": true}, bob, map[string]string{"id": created.ID}); rec.Code != 200 {
		t.Fatalf("pin: %d %s", rec.Code, rec.Body.String())
	} else {
		var dto TaskDTO
		if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil || dto.CreatedBy == nil || dto.CreatedBy.ID != bob.ID || dto.CreatedVia != "user" {
			t.Fatalf("metadata response created_by = %+v via %q (%v), want bob via user", dto.CreatedBy, dto.CreatedVia, err)
		}
	}
}
