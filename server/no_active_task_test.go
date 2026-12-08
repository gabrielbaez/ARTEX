package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpolicy"
)

// newNamedTasks creates two tasks whose descriptions are unique markers, then
// removes them. The marker of either task showing up in a response that never
// named a task is the old "active task" fallback answering.
func newNamedTasks(t *testing.T, s *Server) (a, b *Task) {
	t.Helper()
	mk := func(name string) *Task {
		task, err := s.m.CreateTask(name, "goal for "+name, nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := strconv.ParseInt(task.ID, 10, 64)
		t.Cleanup(func() { _ = s.m.pg.DeleteTask(id) })
		return task
	}
	return mk("NOACTIVE-MARKER-ALPHA"), mk("NOACTIVE-MARKER-BRAVO")
}

// boundedRequest is request with a deadline, so a route that wrongly resolves a
// task and opens its live stream fails the test instead of hanging it.
func boundedRequest(t *testing.T, s *Server) func(method, path, body string) *httptest.ResponseRecorder {
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return func(method, path, body string) *httptest.ResponseRecorder {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		r := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx)
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
}

// Every route that used to fall back to the process-wide active task must now
// refuse a request that names no task. Two tasks exist, so the old fallback
// (the most recently created or selected one) would have answered 200 about
// one of them.
func TestNoRouteFallsBackToAnActiveTask(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	request := boundedRequest(t, s)
	a, b := newNamedTasks(t, s)

	needsTask := []struct{ method, path string }{
		{"GET", "/api/exploration/frontier"},
		{"GET", "/api/exploration/intents"},
		{"GET", "/api/exploration/graph"},
		{"GET", "/api/exploration/nodes"},
		{"GET", "/api/exploration/activity/history"},
		{"GET", "/api/exploration/activity/stream"},
		{"GET", "/api/exploration/activity/1"},
		{"GET", "/api/exploration/main-sessions"},
		{"POST", "/api/exploration/main-session/new"},
		{"GET", "/api/audit"},
		{"GET", "/api/report"},
		{"POST", "/api/chat"},
	}
	for _, rt := range needsTask {
		t.Run(rt.method+" "+rt.path, func(t *testing.T) {
			resp := request(rt.method, rt.path, "{}")
			if resp.Code != http.StatusBadRequest || !strings.Contains(resp.Body.String(), errTaskRequired) {
				t.Fatalf("no task: HTTP %d %s, want 400 %q", resp.Code, resp.Body.String(), errTaskRequired)
			}
			for _, tk := range []*Task{a, b} {
				if strings.Contains(resp.Body.String(), tk.Description) {
					t.Fatalf("answered about task %s without being asked: %s", tk.ID, resp.Body.String())
				}
			}
			// "active" is not an alias, and an unknown id is a 404.
			for _, id := range []string{"active", "999999999"} {
				sep := "?"
				if strings.Contains(rt.path, "?") {
					sep = "&"
				}
				if resp := request(rt.method, rt.path+sep+"task="+id, "{}"); resp.Code != http.StatusNotFound || !strings.Contains(resp.Body.String(), errTaskNotFound) {
					t.Fatalf("task=%s: HTTP %d %s, want 404 %q", id, resp.Code, resp.Body.String(), errTaskNotFound)
				}
			}
		})
	}

	// The same for the routes that carry the task in the path or in another
	// parameter.
	for _, rt := range []struct{ method, path string }{
		{"GET", "/api/tasks/active/chat/status"},
		{"POST", "/api/tasks/active/chat/stop"},
		{"POST", "/api/chat/upload?scope=task&id=active"},
		{"GET", "/api/exploration/findings?task=active"},
		{"GET", "/api/stats?task=active"},
	} {
		if resp := request(rt.method, rt.path, "{}"); resp.Code != http.StatusNotFound {
			t.Errorf("%s %s: HTTP %d %s, want 404", rt.method, rt.path, resp.Code, resp.Body.String())
		}
	}

	// Routes with a meaningful global view answer with the aggregate, never with
	// a task's own fields.
	t.Run("stats", func(t *testing.T) {
		resp := request("GET", "/api/stats", "")
		var out map[string]any
		if resp.Code != http.StatusOK || json.Unmarshal(resp.Body.Bytes(), &out) != nil {
			t.Fatalf("HTTP %d %s", resp.Code, resp.Body.String())
		}
		for _, key := range []string{"exploration", "active_task", "in_flight", "goals_total"} {
			if _, ok := out[key]; ok {
				t.Fatalf("global stats carry the task field %q: %s", key, resp.Body.String())
			}
		}
		if _, ok := out["llm_configured"]; !ok {
			t.Fatalf("global stats lost llm_configured: %s", resp.Body.String())
		}
	})
	t.Run("token stats", func(t *testing.T) {
		resp := request("GET", "/api/exploration/tokens", "")
		var out struct {
			Workers  []any          `json:"workers"`
			Sessions []any          `json:"sessions"`
			Total    map[string]any `json:"total"`
		}
		if resp.Code != http.StatusOK || json.Unmarshal(resp.Body.Bytes(), &out) != nil || out.Total == nil {
			t.Fatalf("HTTP %d %s", resp.Code, resp.Body.String())
		}
		if len(out.Workers) != 0 || len(out.Sessions) != 0 {
			t.Fatalf("global token stats carry per-worker rows: %s", resp.Body.String())
		}
	})
	t.Run("activity feed", func(t *testing.T) {
		resp := request("GET", "/api/exploration/activity?limit=5", "")
		var out struct {
			Items  []map[string]any `json:"items"`
			Cursor int64            `json:"cursor"`
		}
		if resp.Code != http.StatusOK || json.Unmarshal(resp.Body.Bytes(), &out) != nil || out.Items == nil {
			t.Fatalf("HTTP %d %s", resp.Code, resp.Body.String())
		}
		if out.Cursor != 0 {
			t.Fatalf("a global feed has no task cursor, got %d", out.Cursor)
		}
	})
	t.Run("task list", func(t *testing.T) {
		resp := request("GET", "/api/tasks", "")
		var out map[string]json.RawMessage
		if resp.Code != http.StatusOK || json.Unmarshal(resp.Body.Bytes(), &out) != nil {
			t.Fatalf("HTTP %d %s", resp.Code, resp.Body.String())
		}
		if _, ok := out["active"]; ok {
			t.Fatalf("the task list still reports an active task: %s", resp.Body.String())
		}
	})
}

// The global activity feed orders rows of different tasks by their global id
// and names the task each one belongs to.
func TestGlobalActivityFeedNamesTheTask(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	a, b := newNamedTasks(t, s)
	for _, task := range []*Task{a, b} {
		if _, err := task.Store.AppendActivity(db.Activity{Worker: "planner", Kind: "text", Summary: "feed row of " + task.ID}); err != nil {
			t.Fatal(err)
		}
	}
	resp := request("GET", "/api/exploration/activity?limit=2", "")
	var out struct {
		Items []struct {
			Summary string `json:"summary"`
			TaskID  string `json:"task_id"`
		} `json:"items"`
	}
	if resp.Code != http.StatusOK || json.Unmarshal(resp.Body.Bytes(), &out) != nil || len(out.Items) != 2 {
		t.Fatalf("HTTP %d %s", resp.Code, resp.Body.String())
	}
	// newest first: b's row, then a's.
	if out.Items[0].TaskID != b.ID || out.Items[1].TaskID != a.ID {
		t.Fatalf("task ids %q,%q want %q,%q", out.Items[0].TaskID, out.Items[1].TaskID, b.ID, a.ID)
	}
}

// Opening a task is a view: the routes a detail page reads must not start or
// resume a task's engine.
func TestViewingATaskStartsNothing(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	a, _ := newNamedTasks(t, s)
	for _, path := range []string{"/api/stats?task=", "/api/exploration/intents?task=", "/api/exploration/activity?task=", "/api/exploration/main-sessions?task="} {
		if resp := request("GET", path+a.ID, ""); resp.Code != http.StatusOK {
			t.Fatalf("%s: HTTP %d %s", path, resp.Code, resp.Body.String())
		}
	}
	if s.engine.Started(a.ID) {
		t.Fatal("viewing a task started its planner/worker loops")
	}
}

// POST /api/active is gone: the mux answers 404 or 405, and nothing selects a
// task server-side.
func TestSetActiveRouteIsGone(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	a, _ := newNamedTasks(t, s)
	resp := request("POST", "/api/active", `{"id":"`+a.ID+`"}`)
	if resp.Code != http.StatusNotFound && resp.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/active: HTTP %d %s, want 404 or 405", resp.Code, resp.Body.String())
	}
	for pattern := range s.apiRoutes().perms {
		if strings.HasSuffix(pattern, " /api/active") {
			t.Fatalf("route %q is still registered", pattern)
		}
	}
	if s.engine.Started(a.ID) {
		t.Fatal("the retired route started a task")
	}
}

// An LLM settings change wakes every task waiting for a provider, not one.
func TestApplyLLMWakesEveryTask(t *testing.T) {
	s, _ := legacyAffinityServer(t, llmpolicy.Off)
	a, b := newNamedTasks(t, s)
	c, err := s.m.CreateTask("NOACTIVE-MARKER-CHARLIE", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cid, _ := strconv.ParseInt(c.ID, 10, 64)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(cid) })
	tasks := []*Task{a, b, c}
	for _, task := range tasks {
		select { // drain wake-ups left by task creation
		case <-task.notify:
		default:
		}
	}
	cfg, ok := s.loadLLMConfig()
	if !ok {
		t.Fatal("load active profile")
	}
	if err := s.applyLLM(cfg); err != nil {
		t.Fatal(err)
	}
	for _, task := range tasks {
		if len(task.notify) != 1 {
			t.Errorf("task %s was not woken by the LLM change", task.ID)
		}
	}
}
