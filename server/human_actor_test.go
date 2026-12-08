package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A person's action is never recorded as automated work because the session store was
// down: the handler answers 503 and does nothing. Only a caller with no session at all
// is automated.
func TestRequireHumanActorFailsClosed(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0, store.user, jwtTTL, 0)
	if err != nil {
		t.Fatal(err)
	}
	authed := func(token string) *http.Request {
		r := httptest.NewRequest("POST", "/x", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		return r
	}
	// A session this process has not looked up yet: a live one is cached, so the store
	// is only read for a token it has not seen.
	unseen, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0, store.user, jwtTTL, 0)
	if err != nil {
		t.Fatal(err)
	}

	// A live session is the person.
	w := httptest.NewRecorder()
	p, ok := s.requireHumanActor(w, authed(tok))
	if !ok || p == nil || p.UserID != store.user.ID {
		t.Fatalf("live session: principal %+v ok=%v, want user %d", p, ok, store.user.ID)
	}

	// No session at all is an automated caller: no actor, and the request goes on.
	w = httptest.NewRecorder()
	if p, ok := s.requireHumanActor(w, httptest.NewRequest("POST", "/x", nil)); !ok || p != nil || w.Code != 200 {
		t.Fatalf("no session: principal %+v ok=%v status %d, want nil, true, 200", p, ok, w.Code)
	}

	// A store that cannot be read is neither: 503, and the handler must stop.
	store.err = errors.New("db down")
	w = httptest.NewRecorder()
	if p, ok := s.requireHumanActor(w, authed(unseen)); ok || p != nil || w.Code != 503 {
		t.Fatalf("store error: principal %+v ok=%v status %d, want nil, false, 503", p, ok, w.Code)
	}
}

// Every handler that records a person's action asks for the actor before it does anything,
// so with the session store down none of them touches a task (the server here has no
// manager: any work before the check would panic).
func TestHumanHandlersAnswer503WhenTheSessionStoreIsDown(t *testing.T) {
	store := newMemSessions()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: store}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), 0, store.user, jwtTTL, 0)
	if err != nil {
		t.Fatal(err)
	}
	store.err = errors.New("db down")
	handlers := map[string]http.HandlerFunc{
		"control":            s.control,
		"createTask":         s.createTask,
		"addGoal":            s.addGoal,
		"editGoal":           s.editGoal,
		"rerunIntent":        s.rerunIntent,
		"rerunBlocked":       s.rerunBlocked,
		"deepenFinding":      s.deepenFinding,
		"chat":               s.chat,
		"controlTasksBatch":  s.controlTasksBatch,
		"controlIntent":      s.controlIntent,
		"taskScopeAdd":       s.taskScopeAdd,
		"taskScopeDelete":    s.taskScopeDelete,
		"extendTaskHandler":  s.extendTaskHandler,
		"updateTaskMetadata": s.updateTaskMetadata,
		"retargetTask":       s.retargetTaskHandler,
		"deleteTask":         s.pgDeleteTask,
	}
	for name, h := range handlers {
		r := httptest.NewRequest("POST", "/x", strings.NewReader(`{}`))
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		h(w, r)
		if w.Code != 503 {
			t.Errorf("%s with the session store down: status %d %s, want 503", name, w.Code, w.Body.String())
		}
	}
}

// No handler asks for the actor in a way that turns a store error into "automated":
// the only way to read it is requireHumanActor.
func TestNoHandlerReadsTheActorWithoutFailingClosed(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for n, line := range strings.Split(string(src), "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "//") && strings.Contains(line, ".humanActor(") {
				t.Errorf("%s:%d calls humanActor, which no longer exists: use requireHumanActor and stop on !ok", f, n+1)
			}
		}
	}
}
