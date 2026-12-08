package server

import "testing"

// A test sign-in is not a login: its state does nothing at the login
// handoff, and a login's state is not a test.
func TestIdentityTestStateIsNotALogin(t *testing.T) {
	e := newIdentityEnv(t, true)
	draft := e.put(0, nil)
	ck, q := e.testLogin(e.tok, draft.Revision, ssoClaims("sub-x", "artex-admins"))
	before := e.created()
	cb := e.callback(q, ck)
	e.wantTestResult(cb, "ok")
	if after := e.created(); after != before {
		t.Errorf("created %v before, %v after; want nothing", before, after)
	}
	if e.identities() != 0 || e.sessions() != 0 {
		t.Errorf("%d identities and %d sessions of the provider, want none", e.identities(), e.sessions())
	}
	// A regular login's state at the test callback path still takes the login route.
	loc, lc := e.start()
	lq := e.idp.authorize(t, loc, ssoClaims("sub-login", "artex-ops"))
	if !isHandoff(e.callback(lq, lc)) {
		t.Error("a regular sign-in no longer ends in a handoff")
	}
}
