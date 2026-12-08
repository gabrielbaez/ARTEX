package server

import (
	"bytes"
	"context"
	"log"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/chatbridge"
)

// setSSOActive makes single sign-on active for the test: an active provider
// row, removed with the test. Nothing reads the row but ssoActive.
func setSSOActive(t *testing.T, s *Server) (off func()) {
	t.Helper()
	off = func() {
		if _, err := s.m.pg.Exec(`DELETE FROM identity_providers WHERE id='bridge-sso-test'`); err != nil {
			t.Error(err)
		}
	}
	if _, err := s.m.pg.Exec(`INSERT INTO identity_providers (id, state) VALUES ('bridge-sso-test', 'active')`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(off)
	return off
}

// While single sign-on is active the chat bridge does not decide a request,
// control a task or start a chat: it answers a fixed notice and changes
// nothing, a refused press leaves its button working, and no new buttons are
// pushed. The commands that read keep working. With single sign-on off again
// everything is as in local mode, and the refusal was logged once.
func TestChatBridgeRefusesChangesWhileSSOActive(t *testing.T) {
	s, task, fake := bridgeCommandServer(t)
	ctx := context.Background()
	pg := s.m.PG()
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	if err := pg.SetChatBridgeTask(ctx, fakeBridgeKind, "100", chatbridge.ChatTypePrivate, tid); err != nil {
		t.Fatal(err)
	}
	newPending := func() int64 {
		t.Helper()
		id, err := pg.CreateInterceptPending(0, 0, task.ID, "worker-1", "bash", []byte(`{"command":"id"}`), "rule says ask")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		return id
	}
	status := func(id int64) string {
		t.Helper()
		p, err := pg.GetInterceptPending(id)
		if err != nil || p == nil {
			t.Fatalf("pending %d: %v, %v", id, p, err)
		}
		return p.Status
	}

	// Local mode: the request is pushed and the task can be controlled.
	first := newPending()
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 1 {
		t.Fatalf("pushes in local mode = %+v, want one", fake.buttons)
	}
	allow := fake.buttons[0].rows[0][0].Data
	if got := runBridgeCommand(t, s, "pause", ""); !strings.Contains(got, "paused") {
		t.Fatalf("/pause in local mode = %q", got)
	}

	var logs bytes.Buffer
	prevOut := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(prevOut) })
	off := setSSOActive(t, s)

	for _, name := range []string{"resume", "pause", ""} {
		if got := runBridgeCommand(t, s, name, "how is it going?"); got != bridgeSSOReply {
			t.Errorf("/%s while single sign-on is active = %q, want the fixed notice", name, got)
		}
	}
	if !task.lifecycleSnapshot().Paused {
		t.Error("/resume resumed the task while single sign-on is active")
	}
	if acts, _, err := task.Store.ActivityList(nil, 0, 200); err != nil {
		t.Fatal(err)
	} else {
		for _, a := range acts {
			if a.Worker == "mainagent" && a.Kind == "user" {
				t.Errorf("a chat message reached the main agent while single sign-on is active: %+v", a)
			}
		}
	}

	press := chatbridge.Request{Kind: fakeBridgeKind, ChatID: "100", ChatType: chatbridge.ChatTypePrivate, UserID: "7", UserName: "op", Args: allow, MessageID: fake.buttons[0].messageID}
	if reply := s.bridgeApprovalPress(ctx, press); reply.Toast != bridgeSSOReply || reply.Edit != "" {
		t.Errorf("press while single sign-on is active = %+v, want the notice and no edit", reply)
	}
	if got := status(first); got != "pending" {
		t.Errorf("a chat press decided the request while single sign-on is active: %q", got)
	}

	second := newPending()
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 1 {
		t.Errorf("pushes while single sign-on is active = %+v, want none new", fake.buttons)
	}

	for _, name := range []string{"tasks", "task", "findings", "whoami"} {
		if got := runBridgeCommand(t, s, name, ""); got == bridgeSSOReply || got == "" {
			t.Errorf("/%s while single sign-on is active = %q, want it to keep working", name, got)
		}
	}
	if n := strings.Count(logs.String(), "single sign-on is active: the chat bridges"); n != 1 {
		t.Errorf("the refusal was logged %d times, want once: %q", n, logs.String())
	}

	// Off again: the button the refused press left alone works, the task
	// resumes, the held request is pushed and text reaches the main agent.
	off()
	if reply := s.bridgeApprovalPress(ctx, press); !strings.Contains(reply.Toast, "Allowed by @op") {
		t.Errorf("press after single sign-on went off = %+v", reply)
	}
	if got := status(first); got != "allowed" {
		t.Errorf("request after the press = %q, want allowed", got)
	}
	if got := runBridgeCommand(t, s, "resume", ""); !strings.Contains(got, "resumed") {
		t.Errorf("/resume after single sign-on went off = %q", got)
	}
	if got := runBridgeCommand(t, s, "", "how is it going?"); !strings.Contains(got, "rule mode") {
		t.Errorf("text after single sign-on went off = %q", got)
	}
	s.chatBridgeApprovalTick(ctx, fakeBridgeKind)
	if len(fake.buttons) != 2 || status(second) != "pending" {
		t.Errorf("after single sign-on went off: pushes %d, second request %q; want the held request pushed", len(fake.buttons), status(second))
	}
}
