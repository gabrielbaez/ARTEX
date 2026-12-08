package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// A partial PUT /api/settings fills the fields it omits from current state and
// writes the merged result back. Two concurrent partial PUTs that touch
// different halves of one group must both land: without putSettings
// serialized, both read the same snapshot and the later write restores the
// other's old value. The race is probabilistic: it can pass on unserialized
// code, so the loop repeats it; without the lock it fails on the first pass in
// practice.
func TestPutSettingsConcurrentPartialUpdatesKeepBoth(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	put := func(body string) int {
		req := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec.Code
	}

	for i := 0; i < 25; i++ {
		if err := m.SetWebSearch(false, "tavily", nil, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		codes := make([]int, 2)
		var wg sync.WaitGroup
		for j, body := range []string{`{"web_search_enabled":true}`, `{"web_search_backend":"keenable"}`} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				codes[j] = put(body)
			}()
		}
		close(start)
		wg.Wait()
		if codes[0] != 200 || codes[1] != 200 {
			t.Fatalf("iteration %d: status %v, want 200 200", i, codes)
		}
		if on, backend, _, _, _, _ := m.WebSearch(); !on || backend != "keenable" {
			t.Fatalf("iteration %d: lost update, web search on=%v backend=%q, want on=true backend=keenable", i, on, backend)
		}
	}
}

// The body of a PUT /api/settings is read at the client's pace (the server's
// read timeout is 30 minutes). A client that stalls mid-body must not hold
// settingsMu, or every handler that rebuilds the agents would hang behind it.
func TestPutSettingsStalledBodyDoesNotBlockOtherApplyPaths(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	pr, pw := io.Pipe()
	req := httptest.NewRequest(http.MethodPut, "/api/settings", pr)
	req.Header.Set("Authorization", "Bearer "+token)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Handler().ServeHTTP(httptest.NewRecorder(), req)
	}()
	// An unbuffered pipe: Write returns once the handler's decoder has consumed
	// the bytes, so the handler is now blocked waiting for the rest of the body.
	if _, err := pw.Write([]byte(`{"workers":`)); err != nil {
		t.Fatal(err)
	}
	defer func() {
		pw.CloseWithError(io.ErrClosedPipe)
		<-done
	}()

	finished := make(chan struct{})
	go func() {
		defer close(finished)
		s.reapplyActiveProfile()
		s.rebuildAgentsForProxy()
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("reapplyActiveProfile/rebuildAgentsForProxy blocked behind a PUT /api/settings that is still sending its body")
	}
}
