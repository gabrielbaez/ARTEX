package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// Three-user synthetic workload (release validation, docs/RELEASE-VALIDATION.md).
//
// An admin, an operator and an approver use one server at the same time
// through the production handler: each creates, pauses, resumes and deletes
// tasks of its own, opens the others', lists its own, raises approval requests
// and decides them (only the approver may), reads the audit log (only the
// admin may), and tries to delete a task of somebody else (only the admin
// may). The run fails on any 5xx, any answer that lets a person do what their
// role or ownership forbids, any task list or task that names the wrong
// creator, and any audit event whose actor is not the person who acted.
//
// Each person also creates chats and reads the others'. Chats are private: a
// person who does not own one, and holds no admin role, gets the same 404 as for
// a chat that does not exist on its messages, on sending to it and on its files
// in the workspace; the admin reads them (and is written to the audit log once
// for each chat, however often they read), may not send, and is the only one
// that can list everybody's chats with ?scope=all. The agents never run (the server context is cancelled, so the
// loops of an admitted task end at once); what is exercised is the API, the
// admission and queue bookkeeping, and the audit trail.
//
// ARTEX_WORKLOAD_ITERATIONS sets the iterations per person (default 6, about
// four seconds under -race); ARTEX_WORKLOAD_LONG=1 runs 150.
const (
	workloadIterationsEnv = "ARTEX_WORKLOAD_ITERATIONS"
	workloadLongEnv       = "ARTEX_WORKLOAD_LONG"
	workloadGoal          = "Assess http://127.0.0.1:9/lab for the workload check and report whether the exposed service answers requests"
)

func workloadIterations(t *testing.T) int {
	t.Helper()
	if v := os.Getenv(workloadIterationsEnv); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			t.Fatalf("%s=%q: want a positive number", workloadIterationsEnv, v)
		}
		return n
	}
	if os.Getenv(workloadLongEnv) != "" {
		return 150
	}
	return 6
}

type wlPerson struct {
	name     string
	user     *db.User
	tok      string
	admin    bool
	approver bool
}

type workload struct {
	t      *testing.T
	s      *Server
	h      http.Handler
	people []*wlPerson

	mu        sync.Mutex
	alive     map[string]*wlPerson // tasks that may still exist, by id
	owner     map[string]*wlPerson // every task the run created
	deleted   map[string]*wlPerson // tasks a 200 delete removed, by who asked
	chats     map[int64]*wlPerson  // every chat the run created, by id
	adminRead map[int64]bool       // chats of others that the admin read
	open      []int64              // approval requests nobody decided yet
	decided   map[int64]bool
	codes     map[int]int
}

// do sends one request as p; a 5xx fails the run wherever it happens.
func (w *workload) do(p *wlPerson, method, path, body string) (int, []byte) {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+p.tok)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	r.RemoteAddr = "203.0.113.20:4000"
	rec := httptest.NewRecorder()
	w.h.ServeHTTP(rec, r)
	w.mu.Lock()
	w.codes[rec.Code]++
	w.mu.Unlock()
	if rec.Code >= 500 {
		w.t.Errorf("%s %s %s: status %d %s", p.name, method, path, rec.Code, rec.Body.String())
	}
	return rec.Code, rec.Body.Bytes()
}

// wantAny fails unless code is one of the allowed answers.
func (w *workload) wantAny(p *wlPerson, what string, code int, body []byte, allowed ...int) {
	for _, a := range allowed {
		if code == a {
			return
		}
	}
	w.t.Errorf("%s: %s answered %d %s, want one of %v", p.name, what, code, body, allowed)
}

type wlTask struct {
	ID            string              `json:"id"`
	CreatedBy     *struct{ ID int64 } `json:"created_by"`
	LastStartedBy *struct{ ID int64 } `json:"last_started_by"`
}

// create makes a task of p's, and checks the creator the server names.
func (w *workload) create(p *wlPerson, i int) string {
	code, body := w.do(p, "POST", "/api/tasks", fmt.Sprintf(`{"description":"workload %s %d","goal":%q}`, p.name, i, workloadGoal))
	if code != 201 {
		w.t.Errorf("%s: create task answered %d %s, want 201", p.name, code, body)
		return ""
	}
	var task wlTask
	if err := json.Unmarshal(body, &task); err != nil || task.ID == "" {
		w.t.Errorf("%s: create task reply %s: %v", p.name, body, err)
		return ""
	}
	w.mu.Lock()
	w.alive[task.ID], w.owner[task.ID] = p, p
	w.mu.Unlock()
	return task.ID
}

// foreign is a task some other person created that may still exist.
func (w *workload) foreign(p *wlPerson, skip int) (string, *wlPerson) {
	w.mu.Lock()
	defer w.mu.Unlock()
	ids := make([]string, 0, len(w.alive))
	for id, o := range w.alive {
		if o != p {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return "", nil
	}
	sort.Strings(ids)
	id := ids[skip%len(ids)]
	return id, w.alive[id]
}

func (w *workload) person(p *wlPerson, iterations int) {
	for i := range iterations {
		last := i == iterations-1
		mine := w.create(p, i)

		// Start, pause and resume it (creating starts it). A task that the cap
		// queued answers a resume with 200 and queued=true.
		if mine != "" {
			for _, action := range []string{"pause", "resume"} {
				code, body := w.do(p, "POST", "/api/tasks/"+mine+"/control", fmt.Sprintf(`{"action":%q}`, action))
				w.wantAny(p, action+" own task", code, body, 200, 404, 409)
			}
		}

		// Open the tasks of the others: any signed-in role may, and the
		// creator the server names is the one who made it.
		for k := range 2 {
			id, o := w.foreign(p, i+k)
			if id == "" {
				continue
			}
			code, body := w.do(p, "GET", "/api/tasks/"+id, "")
			w.wantAny(p, "open a task of "+o.name, code, body, 200, 404)
			if code == 200 {
				var task wlTask
				if err := json.Unmarshal(body, &task); err != nil || task.CreatedBy == nil || task.CreatedBy.ID != o.user.ID {
					w.t.Errorf("%s: task %s created_by = %+v (%v), want %s (%d)", p.name, id, task.CreatedBy, err, o.name, o.user.ID)
				}
			}
		}

		w.chatStep(p, i)

		// "Mine" lists nobody else's task.
		code, body := w.do(p, "GET", "/api/tasks?mine=1", "")
		w.wantAny(p, "list own tasks", code, body, 200)
		var list struct {
			Tasks []wlTask `json:"tasks"`
		}
		if code == 200 && json.Unmarshal(body, &list) == nil {
			for _, task := range list.Tasks {
				if (task.CreatedBy == nil || task.CreatedBy.ID != p.user.ID) && (task.LastStartedBy == nil || task.LastStartedBy.ID != p.user.ID) {
					w.t.Errorf("%s: ?mine=1 returned task %s that is not theirs (%+v)", p.name, task.ID, task)
				}
			}
		}

		// An approval request on the task: everybody may try to decide it,
		// only the approver's decision takes effect.
		if mine != "" {
			id, err := w.s.m.pg.CreateInterceptPending(0, 0, mine, "worker", "Bash", []byte(`{"command":"id"}`), "rule says ask")
			if err != nil {
				w.t.Errorf("%s: raise an approval request: %v", p.name, err)
			} else {
				path := fmt.Sprintf("/api/intercept/pending/%d/decide", id)
				code, body := w.do(p, "POST", path, `{"decision":"allowed"}`)
				if p.approver {
					w.wantAny(p, "decide as approver", code, body, 200)
					w.markDecided(id)
				} else {
					w.wantAny(p, "decide without the role", code, body, 403)
					w.mu.Lock()
					w.open = append(w.open, id)
					w.mu.Unlock()
				}
			}
		}
		if p.approver {
			w.decideOthers(p)
		}

		// The audit log is the admin's.
		code, body = w.do(p, "GET", "/api/admin/identity/audit", "")
		if p.admin {
			w.wantAny(p, "read the audit log as admin", code, body, 200)
		} else {
			w.wantAny(p, "read the audit log without the role", code, body, 403)
		}

		// Try to delete a task of somebody else: refused for anybody but the
		// admin (404 when its owner got there first).
		if id, o := w.foreign(p, i); id != "" && (!p.admin || i%3 == 2) {
			code, body := w.do(p, "DELETE", "/api/tasks/"+id, `{}`)
			if p.admin {
				w.wantAny(p, "delete a task of "+o.name+" as admin", code, body, 200, 404, 409)
				w.noteDelete(id, p, code)
			} else {
				w.wantAny(p, "delete a task of "+o.name, code, body, 403, 404)
			}
		}

		// Delete the own task, keeping the last one so the cap can be read.
		if mine != "" && !last {
			w.mu.Lock()
			delete(w.alive, mine)
			w.mu.Unlock()
			code, body := w.do(p, "DELETE", "/api/tasks/"+mine, `{}`)
			w.wantAny(p, "delete own task", code, body, 200, 404, 409)
			w.noteDelete(mine, p, code)
			if code == 409 { // still has running agents: leave it for the end
				w.mu.Lock()
				w.alive[mine] = p
				w.mu.Unlock()
			}
		}
	}
}

// chatStep creates a chat of p's with a file in its workspace directory, then
// reads, writes to and lists the chats of the others as p's role allows.
func (w *workload) chatStep(p *wlPerson, i int) {
	code, body := w.do(p, "POST", "/api/conversations", fmt.Sprintf(`{"agent_key":"mainagent","title":"workload %s %d"}`, p.name, i))
	var made struct {
		ID int64 `json:"id"`
	}
	if code != 200 || json.Unmarshal(body, &made) != nil || made.ID <= 0 {
		w.t.Errorf("%s: create chat answered %d %s, want 200 and an id", p.name, code, body)
		return
	}
	dir := filepath.Join(w.s.m.dir, "sessions", fmt.Sprintf("conv-%d", made.ID))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "note.txt"), []byte("note of "+p.name), 0o644); err != nil {
		w.t.Fatal(err)
	}
	// Published only now, so the admin never picks a chat whose file is not there yet.
	w.mu.Lock()
	w.chats[made.ID] = p
	w.mu.Unlock()

	// Their own chat answers its owner.
	code, body = w.do(p, "GET", fmt.Sprintf("/api/conversations/%d/messages", made.ID), "")
	w.wantAny(p, "read the own chat", code, body, 200)
	code, body = w.do(p, "GET", wsQuery("read", fmt.Sprintf("sessions/conv-%d/note.txt", made.ID)), "")
	w.wantAny(p, "read the own chat's file", code, body, 200)

	// The chats of others: another person's is a 404 on all three; the admin
	// reads two of them and may not send.
	for k := range 2 {
		id, o := w.foreignChat(p, i+k)
		if id == 0 {
			continue
		}
		read := fmt.Sprintf("/api/conversations/%d/messages", id)
		file := wsQuery("read", fmt.Sprintf("sessions/conv-%d/note.txt", id))
		if p.admin {
			code, body := w.do(p, "GET", read, "")
			w.wantAny(p, "read a chat of "+o.name+" as admin", code, body, 200)
			code, body = w.do(p, "GET", file, "")
			w.wantAny(p, "read a file of a chat of "+o.name+" as admin", code, body, 200)
			code, body = w.do(p, "POST", read, `{"message":"hello"}`)
			w.wantAny(p, "send to a chat of "+o.name+" as admin", code, body, 403)
			w.mu.Lock()
			w.adminRead[id] = true
			w.mu.Unlock()
			continue
		}
		code, body := w.do(p, "GET", read, "")
		w.wantAny(p, "read a chat of "+o.name, code, body, 404)
		code, body = w.do(p, "POST", read, `{"message":"hello"}`)
		w.wantAny(p, "send to a chat of "+o.name, code, body, 404)
		code, body = w.do(p, "GET", file, "")
		w.wantAny(p, "read a file of a chat of "+o.name, code, body, 404)
	}

	// Nobody's own list holds another's chat; only the admin lists everybody's.
	code, body = w.do(p, "GET", "/api/conversations", "")
	w.wantAny(p, "list own chats", code, body, 200)
	var list struct {
		Conversations []struct {
			ID int64 `json:"id"`
		} `json:"conversations"`
	}
	if code == 200 && json.Unmarshal(body, &list) == nil {
		w.mu.Lock()
		for _, c := range list.Conversations {
			if o, ok := w.chats[c.ID]; !ok || o != p {
				w.t.Errorf("%s: the chat list holds chat %d (owner %v)", p.name, c.ID, o != nil && ok)
			}
		}
		w.mu.Unlock()
	}
	w.mu.Lock()
	known := make([]int64, 0, len(w.chats))
	for id := range w.chats {
		known = append(known, id)
	}
	w.mu.Unlock()
	code, body = w.do(p, "GET", "/api/conversations?scope=all", "")
	if !p.admin {
		w.wantAny(p, "list every chat without the role", code, body, 403)
		return
	}
	w.wantAny(p, "list every chat as admin", code, body, 200)
	if code == 200 && json.Unmarshal(body, &list) == nil {
		got := map[int64]bool{}
		for _, c := range list.Conversations {
			got[c.ID] = true
		}
		for _, id := range known {
			if !got[id] {
				w.t.Errorf("admin: scope=all misses chat %d", id)
			}
		}
	}
}

// foreignChat is a chat some other person created.
func (w *workload) foreignChat(p *wlPerson, skip int) (int64, *wlPerson) {
	w.mu.Lock()
	defer w.mu.Unlock()
	ids := make([]int64, 0, len(w.chats))
	for id, o := range w.chats {
		if o != p {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return 0, nil
	}
	slices.Sort(ids)
	id := ids[skip%len(ids)]
	return id, w.chats[id]
}

func (w *workload) noteDelete(id string, by *wlPerson, code int) {
	if code != 200 {
		return
	}
	w.mu.Lock()
	w.deleted[id] = by
	delete(w.alive, id)
	w.mu.Unlock()
}

func (w *workload) markDecided(id int64) {
	w.mu.Lock()
	w.decided[id] = true
	w.mu.Unlock()
}

// decideOthers has the approver decide every open request of the others.
func (w *workload) decideOthers(p *wlPerson) {
	w.mu.Lock()
	open := w.open
	w.open = nil
	w.mu.Unlock()
	for _, id := range open {
		code, body := w.do(p, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", id), `{"decision":"denied"}`)
		w.wantAny(p, "decide a request of another person", code, body, 200)
		w.markDecided(id)
	}
}

func (w *workload) auditSince(since int64) []db.AuditEvent {
	var out []db.AuditEvent
	var before int64
	for {
		rows, err := w.s.m.pg.ListAudit(before, db.AuditListMax, "")
		if err != nil {
			w.t.Fatal(err)
		}
		for _, row := range rows {
			if row.ID > since {
				out = append(out, row)
			}
		}
		if len(rows) < db.AuditListMax || rows[len(rows)-1].ID <= since {
			return out
		}
		before = rows[len(rows)-1].ID
	}
}

func TestThreeUserWorkload(t *testing.T) {
	started := time.Now()
	s, _ := sessionTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // admitted tasks never start their loops
	s.ctx = ctx
	s.engine = NewEngine(s.m)
	planner, worker := new(agent.Planner), new(agent.Worker)
	s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, worker })
	s.chatBusy = map[string]bool{}
	s.chatCancel = map[string]context.CancelCauseFunc{}
	t.Cleanup(restoreConcurrencySetting(t, s.m))
	const limit = 2
	if err := s.m.SetConcurrency(true, limit); err != nil {
		t.Fatal(err)
	}

	w := &workload{t: t, s: s, h: s.Handler(),
		alive: map[string]*wlPerson{}, owner: map[string]*wlPerson{}, deleted: map[string]*wlPerson{},
		decided: map[int64]bool{}, codes: map[int]int{},
		chats: map[int64]*wlPerson{}, adminRead: map[int64]bool{}}
	add := func(name string, admin, approver bool, roles ...string) {
		u, tok := gateUser(t, s, "workload-"+name, roles...)
		w.people = append(w.people, &wlPerson{name: name, user: u, tok: tok, admin: admin, approver: approver})
	}
	add("admin", true, false, db.RoleOperator, db.RoleAdmin)
	add("operator", false, false, db.RoleOperator)
	add("approver", false, true, db.RoleOperator, db.RoleApprover)
	approver := w.people[2]
	byID := map[int64]*wlPerson{}
	for _, p := range w.people {
		byID[p.user.ID] = p
	}
	var since int64
	if rows, err := s.m.pg.ListAudit(0, 1, ""); err != nil {
		t.Fatal(err)
	} else if len(rows) > 0 {
		since = rows[0].ID
	}
	t.Cleanup(func() {
		for id := range w.owner {
			_, _ = s.m.DeleteTask(id, DeleteTaskOptions{})
			_, _ = s.m.pg.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, id)
		}
		for id := range w.chats {
			_ = s.m.pg.DeleteConversation(id)
			_ = os.RemoveAll(filepath.Join(s.m.dir, "sessions", fmt.Sprintf("conv-%d", id)))
		}
	})

	iterations := workloadIterations(t)
	var wg sync.WaitGroup
	for _, p := range w.people {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.person(p, iterations)
		}()
	}
	wg.Wait()
	w.decideOthers(approver)
	t.Logf("%d iterations each, %d requests, statuses %v, %s", iterations, sumCodes(w.codes), w.codes, time.Since(started).Round(time.Millisecond))

	// Every request left open was decided, by the approver and nobody else.
	rows, err := s.m.pg.Query(`SELECT id, decided_by_user_id FROM intercept_pending WHERE id = ANY($1)`, int64Keys(w.decided))
	if err != nil {
		t.Fatal(err)
	}
	decidedRows := 0
	for rows.Next() {
		var id int64
		var by *int64
		if err := rows.Scan(&id, &by); err != nil {
			t.Fatal(err)
		}
		decidedRows++
		if by == nil || *by != approver.user.ID {
			t.Errorf("approval request %d decided by %v, want the approver %d", id, by, approver.user.ID)
		}
	}
	rows.Close()
	if decidedRows != len(w.decided) {
		t.Errorf("%d decided approval requests found, want %d", decidedRows, len(w.decided))
	}

	// Attribution: every event the run wrote names the person who acted.
	events := w.auditSince(since)
	intercepts, deletes := 0, 0
	viewed := map[int64]int{}
	for _, ev := range events {
		if ev.ActorUserID == nil {
			continue // a sign-in or a system event: nobody of ours acted
		}
		p, ok := byID[*ev.ActorUserID]
		if !ok {
			continue // another test's user, still in the shared log
		}
		if ev.ActorUsername != p.user.Username {
			t.Errorf("event %d (%s): actor name %q, want %q", ev.ID, ev.Event, ev.ActorUsername, p.user.Username)
		}
		switch ev.Event {
		case auditEventChatViewed:
			cid, _ := ev.Detail["conversation_id"].(float64)
			viewed[int64(cid)]++
			if !p.admin {
				t.Errorf("chat.viewed %d written for %s, who is not an admin", ev.ID, p.name)
			}
		case auditEventDecisionIntercept:
			intercepts++
			if p != approver {
				t.Errorf("decision.intercept %d written for %s, want the approver", ev.ID, p.name)
			}
		case auditEventTaskDeleted:
			deletes++
			id, _ := ev.Detail["task_id"].(float64)
			task := strconv.FormatInt(int64(id), 10)
			if o, ok := w.owner[task]; !ok {
				t.Errorf("task.deleted %d names task %s that the run did not create", ev.ID, task)
			} else if p != o && !p.admin {
				t.Errorf("task.deleted %d: %s deleted the task of %s", ev.ID, p.name, o.name)
			} else if by := w.deleted[task]; by != p {
				t.Errorf("task.deleted %d for task %s written for %s, the delete came from %v", ev.ID, task, p.name, by)
			}
		}
	}
	if intercepts != len(w.decided) {
		t.Errorf("%d decision.intercept events, want one for each of the %d decisions", intercepts, len(w.decided))
	}
	if deletes != len(w.deleted) {
		t.Errorf("%d task.deleted events, want one for each of the %d deleted tasks", deletes, len(w.deleted))
	}

	// The admin's reads of the chats of others wrote one chat.viewed for each
	// chat, in one session, however many times they read it; nobody's refused
	// read wrote one.
	for id := range w.adminRead {
		if viewed[id] != 1 {
			t.Errorf("chat %d: %d chat.viewed events for the admin's reads, want 1", id, viewed[id])
		}
	}
	for id, n := range viewed {
		if !w.adminRead[id] {
			t.Errorf("chat %d: %d chat.viewed events though the admin did not read it", id, n)
		}
	}

	// The cap held: the tasks left standing occupy at most the limit.
	deadline := time.Now().Add(5 * time.Second)
	var running int
	for {
		running = 0
		for id := range w.alive {
			if task, ok := s.m.Task(id); ok && s.occupiesConcurrencySlot(task) {
				running++
			}
		}
		if running <= limit || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if running > limit {
		t.Errorf("%d of the run's tasks occupy a running slot, the cap is %d", running, limit)
	}
}

func sumCodes(m map[int]int) int {
	n := 0
	for _, c := range m {
		n += c
	}
	return n
}

func int64Keys(m map[int64]bool) []int64 {
	out := make([]int64, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
