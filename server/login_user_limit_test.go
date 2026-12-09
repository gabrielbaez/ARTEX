package server

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

// The per-username limiter counts attempts from every address: a guesser who
// moves to a new IP for each attempt still reaches the username's ceiling, and
// the block doubles like the per-IP one. Other usernames are not touched, the
// name is matched like the login lookup (case, spaces), a name that does not
// exist is counted the same, and a successful login starts the count over.
func TestLoginRateLimitIsPerUsername(t *testing.T) {
	clk := newFakeClock()
	s, _ := loginServer(t, clk)
	s.userLimit = newUserLoginLimiter(clk.now)
	n := 0
	post := func(user, password string) *httptest.ResponseRecorder {
		n++ // a new address every time: the per-IP limit never decides here
		r := httptest.NewRequest("POST", "/api/auth/login",
			strings.NewReader(fmt.Sprintf(`{"username":%q,"password":%q}`, user, password)))
		r.RemoteAddr = fmt.Sprintf("198.51.%d.%d:4000", n/250, n%250+1)
		w := httptest.NewRecorder()
		s.authLogin(w, r)
		return w
	}

	for i := range loginUserMaxAttempts {
		user := "ARTEX"
		switch i % 3 { // spellings of one account share the count
		case 1:
			user = "artex"
		case 2:
			user = "  Artex "
		}
		if w := post(user, "wrong-password"); w.Code != 401 {
			t.Fatalf("attempt %d: status %d, want 401", i+1, w.Code)
		}
	}
	w := post("ARTEX", oldPassword) // the right password is refused while blocked
	if w.Code != 429 || w.Header().Get("Retry-After") != "60" {
		t.Fatalf("over the username ceiling: status %d Retry-After %q, want 429 and 60", w.Code, w.Header().Get("Retry-After"))
	}
	if got := post("artex", "wrong-password").Header().Get("Retry-After"); got != "120" {
		t.Fatalf("a second attempt in the block: Retry-After %q, want 120", got)
	}
	if w := post("someone-else", "wrong-password"); w.Code != 401 {
		t.Fatalf("another username: status %d, want 401", w.Code)
	}

	// A name that does not exist is limited the same way, so the 429 does not
	// say whether an account exists.
	for range loginUserMaxAttempts {
		post("nobody", "wrong-password")
	}
	if got := post("nobody", "wrong-password"); got.Code != 429 {
		t.Fatalf("unknown name over the ceiling: status %d, want 429", got.Code)
	}

	// The block ends, and a successful login clears the count.
	clk.advance(loginMaxBlock)
	if w := post("ARTEX", oldPassword); w.Code != 200 {
		t.Fatalf("after the block: status %d, want 200", w.Code)
	}
	for i := range loginUserMaxAttempts {
		if w := post("ARTEX", "wrong-password"); w.Code != 401 {
			t.Fatalf("after a success, attempt %d: status %d, want 401", i+1, w.Code)
		}
	}
}
