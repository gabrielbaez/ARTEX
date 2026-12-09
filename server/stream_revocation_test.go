package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sidequestion"
)

// Revocation latency (epic H2): once a session is revoked (logout, an admin's
// revoke-sessions, the user disabled, or a revocation written to the database
// by another process) every long-lived stream ends on its own, without waiting
// for an event. In production that takes at most streamPingInterval +
// sessionRecheck; the tests shorten both.

// The production bound stays inside the 25 s target.
func TestRevocationBoundIsWithinTarget(t *testing.T) {
	if got := streamPingInterval + sessionRecheck; got > 25*time.Second {
		t.Fatalf("a revoked session ends a stream within %v, target is 25s", got)
	}
}

// shortenRevocationClock makes the session cache trust a row for 20 ms and the
// streams check every 50 ms, and puts the production values back.
func shortenRevocationClock(t *testing.T) {
	t.Helper()
	ping, recheck := streamPingInterval, sessionRecheck
	streamPingInterval, sessionRecheck = 50*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { streamPingInterval, sessionRecheck = ping, recheck })
}

func TestStreamsEndAfterRevocation(t *testing.T) {
	f := newSideHTTPFixture(t)
	s, pg := f.s, f.m.pg
	s.browser = newSharedBrowser(s.ctx, sharedBrowserConfig{})
	task, err := f.m.CreateTask("revocation stream", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if id, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
			_ = pg.DeleteTask(id)
		}
	})
	ts := httptest.NewServer(f.handler)
	// A stream the server failed to end would block Close for as long as it
	// lives: cut the connections first so a failure is a failure, not a hang.
	t.Cleanup(func() { ts.CloseClientConnections(); ts.Close() })

	version, ok := s.sessionVersion()
	if !ok {
		t.Fatal("password version unreadable")
	}
	issue := func(u *db.User) string {
		t.Helper()
		tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), version, u, jwtTTL, 0)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	do := func(method, path, token, body string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, bytes.NewReader([]byte(body)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	artex, err := pg.GetUserByUsername(artexUsername)
	if err != nil || artex == nil {
		t.Fatalf("ARTEX user: %v %v", artex, err)
	}
	adminTok := issue(artex)

	type revocation struct {
		name   string
		revoke func(u *db.User, tok string) *http.Response // nil: done in the database
	}
	revocations := []revocation{
		{"logout", func(_ *db.User, tok string) *http.Response { return do("POST", "/api/auth/logout", tok, "") }},
		{"revoke-sessions", func(u *db.User, _ string) *http.Response {
			return do("POST", fmt.Sprintf("/api/admin/users/%d/revoke-sessions", u.ID), adminTok, "")
		}},
		{"user disabled", func(u *db.User, _ string) *http.Response {
			return do("PATCH", fmt.Sprintf("/api/admin/users/%d", u.ID), adminTok, `{"disabled":true}`)
		}},
		{"revoked by another process", nil},
	}
	streams := []struct {
		name string
		// path returns the stream's URL for the user, doing what the stream needs first.
		path func(u *db.User, tok string) string
	}{
		{"logs", func(*db.User, string) string { return "/api/logs/stream" }},
		{"activity", func(*db.User, string) string { return "/api/exploration/activity/stream?task=" + task.ID }},
		{"shared browser", func(*db.User, string) string { return "/api/browser/stream" }},
		{"side question events", func(u *db.User, tok string) string {
			// The question stays running (the provider waits), so only the
			// session check can end the stream.
			// Chats are private: the person whose stream it is owns the chat.
			c, err := pg.CreateConversationOwned(&u.ID, "mainagent", "side HTTP", nil, false)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = pg.DeleteConversation(c.ID) })
			p, path := sidequestion.Parent{ConversationID: c.ID}, fmt.Sprintf("/api/conversations/%d/side-questions", c.ID)
			f.checkpoint(t, p)
			resp := do("POST", path, tok, `{"question":"q","client_request_id":"rev"}`)
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 202 {
				t.Fatalf("side question: status %d %s", resp.StatusCode, body)
			}
			var side struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(body, &side); err != nil || side.ID == "" {
				t.Fatalf("side question reply %s: %v", body, err)
			}
			select {
			case <-f.provider.started:
			case <-time.After(3 * time.Second):
				t.Fatal("side question did not start")
			}
			return "/api/side-questions/" + side.ID + "/events"
		}},
	}

	for _, st := range streams {
		for _, rv := range revocations {
			t.Run(st.name+"/"+rv.name, func(t *testing.T) {
				shortenRevocationClock(t)
				// An admin (the log stream needs the role) who is not the last one.
				u := roleUser(t, pg, "revoked", db.RoleAdmin, db.RoleOperator, db.RoleApprover)
				tok := issue(u)
				resp := do("GET", st.path(u, tok), tok, "")
				if resp.StatusCode != 200 {
					t.Fatalf("stream: status %d", resp.StatusCode)
				}
				ended := make(chan struct{})
				go func() {
					defer close(ended)
					defer resp.Body.Close()
					_, _ = io.Copy(io.Discard, resp.Body)
				}()
				select {
				case <-ended:
					t.Fatal("the stream ended before any revocation")
				case <-time.After(300 * time.Millisecond): // several ping intervals
				}

				if rv.revoke == nil {
					if _, err := pg.Exec(`UPDATE user_sessions SET revoked_at=now() WHERE user_id=$1`, u.ID); err != nil {
						t.Fatal(err)
					}
				} else {
					r := rv.revoke(u, tok)
					r.Body.Close()
					if r.StatusCode/100 != 2 {
						t.Fatalf("%s: status %d", rv.name, r.StatusCode)
					}
				}
				start := time.Now()
				select {
				case <-ended:
					t.Logf("ended %v after the revocation", time.Since(start).Round(time.Millisecond))
				case <-time.After(3 * time.Second):
					t.Fatalf("the stream is still open 3s after %s", rv.name)
				}
			})
		}
	}
}

// With no ping to help (an hour away), a frame that arrives after the session
// was revoked is not written: the shared browser stream checks the session
// before every frame, so a revoked person never receives the page they were
// not allowed to see.
func TestBrowserStreamChecksSessionBeforeEachFrame(t *testing.T) {
	f := newSideHTTPFixture(t)
	s := f.s
	s.browser = newSharedBrowser(s.ctx, sharedBrowserConfig{})
	ping := streamPingInterval
	streamPingInterval = time.Hour
	t.Cleanup(func() { streamPingInterval = ping })
	ts := httptest.NewServer(f.handler)
	t.Cleanup(func() { ts.CloseClientConnections(); ts.Close() })

	u := roleUser(t, f.m.pg, "frame", db.RoleOperator)
	tok := tokenFor(t, s, u)
	req, _ := http.NewRequest("GET", ts.URL+"/api/browser/stream", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := ts.Client().Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("stream: %v %v", resp, err)
	}
	defer resp.Body.Close()
	body := make(chan []byte, 1)
	go func() { b, _ := io.ReadAll(resp.Body); body <- b }()

	time.Sleep(100 * time.Millisecond) // subscribed
	out, err := http.NewRequest("POST", ts.URL+"/api/auth/logout", nil)
	if err != nil {
		t.Fatal(err)
	}
	out.Header.Set("Authorization", "Bearer "+tok)
	r, err := ts.Client().Do(out)
	if err != nil || r.StatusCode/100 != 2 {
		t.Fatalf("logout: %v %v", r, err)
	}
	r.Body.Close()
	s.browser.publish([]byte(`{"secret":"frame-after-revocation"}`))

	select {
	case b := <-body:
		if bytes.Contains(b, []byte("frame-after-revocation")) {
			t.Fatalf("a revoked session was sent a frame: %q", b)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the stream is still open after a frame arrived for a revoked session")
	}
}
