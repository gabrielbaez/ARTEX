package server

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// Selecting a task (POST /api/active) is a view action: it may resume the
// engine of a live task, but never starts a terminal one.
func TestSetActiveDoesNotStartTerminalTask(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	s.ctx = ctx
	t.Cleanup(func() {
		cancel()
		for _, task := range s.m.List() {
			s.engine.StopTask(task.ID)
		}
	})
	newTask := func(name string) *Task {
		t.Helper()
		task, err := s.m.CreateTask(name, "verify task selection", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := strconv.ParseInt(task.ID, 10, 64)
		t.Cleanup(func() { _ = s.m.pg.DeleteTask(id) })
		return task
	}
	live, finished := newTask("select live"), newTask("select finished")
	if won, err := s.m.SetTaskStatusGuarded(finished.ID, "done", ""); err != nil || !won {
		t.Fatalf("mark task done: won=%v err=%v", won, err)
	}

	for _, task := range []*Task{finished, live} {
		resp := request("POST", "/api/active", `{"id":"`+task.ID+`"}`)
		if resp.Code != http.StatusOK {
			t.Fatalf("select task %s: HTTP %d: %s", task.ID, resp.Code, resp.Body.String())
		}
		if got := s.m.ActiveTask(); got != task {
			t.Fatalf("task %s was not made active", task.ID)
		}
	}
	if s.engine.Started(finished.ID) {
		t.Fatal("selecting a terminal task started its planner/worker loops")
	}
	if !s.engine.Started(live.ID) {
		t.Fatal("selecting a live, unstarted task must still resume its engine")
	}
}

// healthCountingClient counts sandbox runner probes.
type healthCountingClient struct {
	*stubSandboxClient
	healthCalls atomic.Int32
}

func (c *healthCountingClient) Health(ctx context.Context) (sandbox.HealthResponse, error) {
	c.healthCalls.Add(1)
	return c.stubSandboxClient.Health(ctx)
}

// Selecting an already started task must not probe the sandbox runner (the
// probe runs under concMu) and must not pause the running task when it fails.
func TestSetActiveStartedTaskSkipsSandboxProbe(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	s.ctx = ctx
	stub := &stubSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true}}
	client := &healthCountingClient{stubSandboxClient: stub}
	s.engine.SetSandbox(client, sandbox.ModeRequired, t.TempDir())
	task, err := s.m.CreateTask("select started", "verify task selection", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		cancel()
		s.engine.StopTask(task.ID)
		_ = s.m.pg.DeleteTask(id)
	})
	sel := func() {
		t.Helper()
		if resp := request("POST", "/api/active", `{"id":"`+task.ID+`"}`); resp.Code != http.StatusOK {
			t.Fatalf("select: HTTP %d: %s", resp.Code, resp.Body.String())
		}
	}

	sel() // the first start probes the runner once
	if !s.engine.Started(task.ID) || client.healthCalls.Load() != 1 {
		t.Fatalf("first selection: started=%v probes=%d, want started with 1 probe", s.engine.Started(task.ID), client.healthCalls.Load())
	}
	stub.mu.Lock()
	stub.healthEr = errors.New("runner hung")
	stub.mu.Unlock()
	sel()
	if n := client.healthCalls.Load(); n != 1 {
		t.Fatalf("selecting a started task probed the sandbox runner (%d probes)", n)
	}
	if s.engine.IsPaused(task.ID) {
		t.Fatal("selecting a started task paused it")
	}
}
