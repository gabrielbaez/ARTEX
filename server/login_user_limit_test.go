package server

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// userLimitFixture is the login handler with the per-username limiter on a fake
// clock; every request comes from a new address, so the per-IP limit never
// decides here.
type userLimitFixture struct {
	t   *testing.T
	s   *Server
	clk *fakeClock
	n   int
}

func newUserLimitFixture(t *testing.T) *userLimitFixture {
	t.Helper()
	clk := newFakeClock()
	s, _ := loginServer(t, clk)
	s.userLimit = newUserLoginLimiter(clk.now)
	return &userLimitFixture{t: t, s: s, clk: clk}
}

func (f *userLimitFixture) post(user, password string) *httptest.ResponseRecorder {
	f.n++
	r := httptest.NewRequest("POST", "/api/auth/login",
		strings.NewReader(fmt.Sprintf(`{"username":%q,"password":%q}`, user, password)))
	r.RemoteAddr = fmt.Sprintf("198.51.%d.%d:4000", f.n/250, f.n%250+1)
	w := httptest.NewRecorder()
	f.s.authLogin(w, r)
	return w
}

// fails sends n wrong passwords for user, which must all be answered 401.
func (f *userLimitFixture) fails(user string, n int) {
	f.t.Helper()
	for i := range n {
		if w := f.post(user, "wrong-password"); w.Code != 401 {
			f.t.Fatalf("failure %d of %s: status %d, want 401", i+1, user, w.Code)
		}
	}
}

func (f *userLimitFixture) wantBlocked(what, user string, retryAfter string) {
	f.t.Helper()
	w := f.post(user, oldPassword) // the right password is refused while blocked
	if w.Code != 429 || w.Header().Get("Retry-After") != retryAfter {
		f.t.Fatalf("%s: status %d Retry-After %q, want 429 and %s", what, w.Code, w.Header().Get("Retry-After"), retryAfter)
	}
}

// The per-username limiter counts failed password checks from every address: a
// guesser who moves to a new IP for each attempt still reaches the username's
// ceiling. Other usernames are not touched, the name is matched like the login
// lookup (case, spaces), a name that does not exist is counted the same, and a
// successful login starts the count over.
func TestLoginRateLimitIsPerUsername(t *testing.T) {
	f := newUserLimitFixture(t)
	for i := range loginUserMaxAttempts {
		user := "ARTEX"
		switch i % 3 { // spellings of one account share the count
		case 1:
			user = "artex"
		case 2:
			user = "  Artex "
		}
		if w := f.post(user, "wrong-password"); w.Code != 401 {
			t.Fatalf("attempt %d: status %d, want 401", i+1, w.Code)
		}
	}
	f.wantBlocked("over the username ceiling", "ARTEX", "60")
	if w := f.post("someone-else", "wrong-password"); w.Code != 401 {
		t.Fatalf("another username: status %d, want 401", w.Code)
	}

	// A name that does not exist is limited the same way, so the 429 does not
	// say whether an account exists.
	f.fails("nobody", loginUserMaxAttempts)
	if got := f.post("nobody", "wrong-password"); got.Code != 429 {
		t.Fatalf("unknown name over the ceiling: status %d, want 429", got.Code)
	}

	// The block ends, and a successful login clears the count.
	f.clk.advance(loginBaseBlock)
	if w := f.post("ARTEX", oldPassword); w.Code != 200 {
		t.Fatalf("after the block: status %d, want 200", w.Code)
	}
	f.fails("ARTEX", loginUserMaxAttempts-1) // a success started the count over
	if w := f.post("ARTEX", oldPassword); w.Code != 200 {
		t.Fatalf("after %d failures: status %d, want 200 (not blocked yet)", loginUserMaxAttempts-1, w.Code)
	}
}

// A block ends at the time it was set for. Attempts made during it, from any
// address and with any password, are refused and change nothing: they do not
// extend it, do not restart it and do not count toward the next one, so
// knocking on an account does not keep it locked. A block that trips again
// after it ended is twice as long, and ends on time as well.
func TestLoginUserBlockIsNotExtendedByAttemptsDuringIt(t *testing.T) {
	f := newUserLimitFixture(t)
	f.fails("ARTEX", loginUserMaxAttempts)
	f.wantBlocked("tripped", "ARTEX", "60")

	// Knock every 5 seconds, right and wrong passwords: the wait only shrinks.
	for elapsed := 5; elapsed < 60; elapsed += 5 {
		f.clk.advance(5 * time.Second)
		pw := "wrong-password"
		if elapsed%10 == 0 {
			pw = oldPassword
		}
		w := f.post("ARTEX", pw)
		if want := fmt.Sprint(60 - elapsed); w.Code != 429 || w.Header().Get("Retry-After") != want {
			t.Fatalf("%d s in: status %d Retry-After %q, want 429 and %s (the end is fixed)", elapsed, w.Code, w.Header().Get("Retry-After"), want)
		}
	}
	f.clk.advance(5 * time.Second) // exactly the end of the block
	if w := f.post("ARTEX", oldPassword); w.Code != 200 {
		t.Fatalf("at the end of the block: status %d, want 200", w.Code)
	}

	// The knocks counted for nothing: a full ceiling is needed to trip again,
	// and that block is twice as long.
	f.fails("ARTEX", loginUserMaxAttempts)
	f.fails("someone-else", 1)
	f.wantBlocked("tripped again", "ARTEX", "60")
	f.clk.advance(loginBaseBlock)
	f.fails("ARTEX", loginUserMaxAttempts-1)
	f.fails("ARTEX", 1) // the ceiling again, after the block: it doubles
	f.wantBlocked("escalated", "ARTEX", "120")
	f.clk.advance(2*loginBaseBlock - time.Second)
	f.wantBlocked("a second before the end", "ARTEX", "1")
	f.clk.advance(time.Second)
	if w := f.post("ARTEX", "wrong-password"); w.Code != 401 {
		t.Fatalf("at the end of the second block: status %d, want 401 (open again)", w.Code)
	}
}
