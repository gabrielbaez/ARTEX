package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// chatAccessEnv is an egressEnv with a chat's owner, who is an operator like the others, and
// helpers that make chats with something in them worth stealing.
type chatAccessEnv struct {
	*egressEnv
	alice    *db.User
	aliceTok string
	seq      int
}

const chatSecret = "SECRET-OF-ALICE"

func newChatAccessEnv(t *testing.T) *chatAccessEnv {
	t.Helper()
	e := &chatAccessEnv{egressEnv: newEgressEnv(t)}
	e.alice, e.aliceTok = gateUser(t, e.s, "chat-alice", db.RoleOperator)
	return e
}

// chat makes a chat for owner (nil: nobody's) with a secret as its title and its transcript.
func (e *chatAccessEnv) chat(owner *db.User) *db.Conversation {
	e.t.Helper()
	e.seq++
	var ownerID *int64
	if owner != nil {
		ownerID = &owner.ID
	}
	c, err := e.s.m.pg.CreateConversationOwned(ownerID, "mainagent", fmt.Sprintf("%s-%d", chatSecret, e.seq), nil, false)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = e.s.m.pg.DeleteConversation(c.ID) })
	if _, err := e.s.m.pg.AppendConvActivity(c.ID, db.Activity{Worker: "mainagent", Kind: "user", Summary: chatSecret, Detail: chatSecret + " in the transcript"}); err != nil {
		e.t.Fatal(err)
	}
	return c
}

// The classification of every route that names a chat: what it asks of the caller.
//
//	read      the owner, or an admin (read-only, audited): anyone else gets the 404 of a missing chat
//	owner     the owner only: an admin gets 403, anyone else the 404
//	moderate  the owner or an admin
//	assign    an admin (route permission), on any chat
//	caller    no chat id: the list and the creation, which act for the caller
//	batch     the batch delete: per item, as moderate
var chatRouteClass = map[string]string{
	"GET /api/conversations":                                "caller",
	"POST /api/conversations":                               "caller",
	"POST /api/conversations/delete/batch":                  "batch",
	"PATCH /api/conversations/{id}":                         "owner",
	"PATCH /api/conversations/{id}/profile":                 "owner",
	"DELETE /api/conversations/{id}":                        "moderate",
	"GET /api/conversations/{id}/messages":                  "read",
	"POST /api/conversations/{id}/messages":                 "owner",
	"POST /api/conversations/{id}/stop":                     "moderate",
	"GET /api/conversations/{id}/messages/{seq}":            "read",
	"PUT /api/conversations/{id}/owner":                     "assign",
	"GET /api/conversations/{id}/side-questions":            "read",
	"POST /api/conversations/{id}/side-questions":           "owner",
	"DELETE /api/conversations/{id}/side-questions":         "owner",
	"GET /api/conversations/{id}/target-pins":               "read",
	"POST /api/conversations/{id}/target-pins/{pid}/revoke": "moderate",
}

func chatRequest(pattern string, id int64, assignTo int64) (method, path, body string) {
	method, path, _ = strings.Cut(pattern, " ")
	path = strings.NewReplacer("{id}", strconv.FormatInt(id, 10), "{seq}", "1", "{pid}", "1").Replace(path)
	switch pattern {
	case "PATCH /api/conversations/{id}":
		body = `{"title":"renamed"}`
	case "PATCH /api/conversations/{id}/profile":
		body = `{"llm_profile_id":null}`
	case "POST /api/conversations/{id}/messages":
		body = `{"message":"hello"}`
	case "PUT /api/conversations/{id}/owner":
		body = fmt.Sprintf(`{"user_id":%d}`, assignTo)
	case "POST /api/conversations/{id}/side-questions":
		body = `{"question":"q","client_request_id":"c"}`
	}
	return
}

// Every route that names a chat is classified above, and each class holds for the owner, another
// operator, an approver, an admin who is not the owner, and for a chat nobody owns. The refusals
// of someone who may not know the chat are the answer for a chat that does not exist, and no
// refusal carries the chat's data.
func TestChatRoutesAccessTable(t *testing.T) {
	e := newChatAccessEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	e.s.ctx = ctx
	e.s.initSideQuestions()
	t.Cleanup(func() {
		cancel()
		<-e.s.side.done
	})

	for pattern := range e.s.apiRoutes().perms {
		_, path, _ := strings.Cut(pattern, " ")
		if _, ok := chatRouteClass[pattern]; !ok && strings.HasPrefix(path, "/api/conversations") {
			t.Errorf("route %q names a chat and is not classified in chatRouteClass", pattern)
		}
	}
	for pattern := range chatRouteClass {
		if _, ok := e.s.apiRoutes().perms[pattern]; !ok {
			t.Errorf("chatRouteClass lists %q, which is not a route", pattern)
		}
	}

	type actor struct {
		name, tok string
		owner     bool
		admin     bool
	}
	actors := []actor{
		{"owner", e.aliceTok, true, false},
		{"other operator", e.operator, false, false},
		{"approver", e.approver, false, false},
		{"admin", e.admin, false, true},
	}
	for pattern, class := range chatRouteClass {
		if class == "caller" || class == "batch" {
			continue // the list, the creation and the batch have tests of their own
		}
		for _, a := range actors {
			for _, owned := range []bool{true, false} {
				if !owned && a.owner {
					continue // nobody owns it: the owner is not one
				}
				name := fmt.Sprintf("%s as %s, chat owned=%v", pattern, a.name, owned)
				t.Run(name, func(t *testing.T) {
					var owner *db.User
					if owned {
						owner = e.alice
					}
					c := e.chat(owner)
					method, path, body := chatRequest(pattern, c.ID, e.operatorUser.ID)
					code, resp := e.do(method, path, body, a.tok)
					_, missingPath, _ := chatRequest(pattern, c.ID+1_000_000, e.operatorUser.ID)
					missing, missingResp := e.do(method, missingPath, body, a.tok)

					level := "none"
					switch {
					case a.owner:
						level = "owner"
					case a.admin:
						level = "admin"
					}
					want := 404
					switch {
					case class == "assign":
						want = 403 // the route needs the admin role: refused before the chat is looked at
						if a.admin {
							want = 200
						}
					case level == "owner", level == "admin" && class != "owner":
						want = 0 // let through: the handler answers whatever it answers
					case level == "admin":
						want = 403
					}
					if want == 0 {
						if code == 401 || code == 403 || strings.Contains(resp, errConvNotFound) {
							t.Errorf("status %d %s: this caller is to reach the handler", code, resp)
						}
					} else if code != want {
						t.Errorf("status %d %s, want %d", code, resp, want)
					}
					if want == 404 && (code != missing || resp != missingResp) {
						t.Errorf("a chat the caller may not know answers %d %s, a missing one %d %s: the ids can be told apart", code, resp, missing, missingResp)
					}
					if want == 404 || want == 403 {
						if strings.Contains(resp, chatSecret) {
							t.Errorf("the refusal carries the chat's data: %s", resp)
						}
					}
				})
			}
		}
	}
}

// A chat's data stays in the chat: the same fresh chat is read by its owner and an admin, and by
// nobody else, whether it is the title or the transcript they ask for.
func TestChatReadsAreOwnerAndAdminOnly(t *testing.T) {
	e := newChatAccessEnv(t)
	c := e.chat(e.alice)
	for _, tc := range []struct {
		name, tok string
		want      int
	}{{"owner", e.aliceTok, 200}, {"admin", e.admin, 200}, {"operator", e.operator, 404}, {"approver", e.approver, 404}} {
		code, body := e.do("GET", fmt.Sprintf("/api/conversations/%d/messages", c.ID), "", tc.tok)
		if code != tc.want {
			t.Errorf("%s: status %d %s, want %d", tc.name, code, body, tc.want)
		}
		if (tc.want == 200) != strings.Contains(body, chatSecret) {
			t.Errorf("%s: the transcript is in the body = %v, want %v", tc.name, strings.Contains(body, chatSecret), tc.want == 200)
		}
	}
}

func auditChatEvents(t *testing.T, e *chatAccessEnv, event string, convID int64) []db.AuditEvent {
	t.Helper()
	all, err := e.s.m.pg.ListAudit(0, db.AuditListMax, event)
	if err != nil {
		t.Fatal(err)
	}
	var out []db.AuditEvent
	for _, ev := range all {
		if id, _ := ev.Detail["conversation_id"].(float64); int64(id) == convID {
			out = append(out, ev)
		}
	}
	return out
}

// An admin reading a chat that is not theirs is written to the audit log once for each session
// and chat, however many reads and however many at once; another session writes it again; the
// owner's own reads write nothing. The event carries ids, never a message.
func TestChatViewedIsAuditedOncePerSession(t *testing.T) {
	e := newChatAccessEnv(t)
	c := e.chat(e.alice)
	path := fmt.Sprintf("/api/conversations/%d/messages", c.ID)
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if code, body := e.do("GET", path, "", e.admin); code != 200 {
				t.Errorf("admin read: %d %s", code, body)
			}
		}()
	}
	wg.Wait()
	events := auditChatEvents(t, e, "chat.viewed", c.ID)
	if len(events) != 1 {
		t.Fatalf("%d chat.viewed events for 12 reads in one session, want 1", len(events))
	}
	ev := events[0]
	if ev.ActorUserID == nil || *ev.ActorUserID != e.adminUser.ID || ev.SubjectUserID == nil || *ev.SubjectUserID != e.alice.ID || ev.Outcome != db.AuditSuccess {
		t.Errorf("chat.viewed = %+v, want the admin as actor and alice as subject", ev)
	}
	raw, _ := json.Marshal(ev.Detail)
	if strings.Contains(string(raw), chatSecret) || len(ev.Detail) != 2 {
		t.Errorf("chat.viewed detail %s, want the chat and owner ids only", raw)
	}

	if code, _ := e.do("GET", path, "", tokenFor(t, e.s, e.adminUser)); code != 200 {
		t.Fatalf("admin read in a new session: %d", code)
	}
	if n := len(auditChatEvents(t, e, "chat.viewed", c.ID)); n != 2 {
		t.Errorf("%d chat.viewed events after a second session read, want 2", n)
	}
	other := e.chat(e.alice)
	e.do("GET", fmt.Sprintf("/api/conversations/%d/messages", other.ID), "", e.aliceTok)
	e.do("GET", fmt.Sprintf("/api/conversations/%d/messages", other.ID), "", e.operator)
	if n := len(auditChatEvents(t, e, "chat.viewed", other.ID)); n != 0 {
		t.Errorf("%d chat.viewed events for the owner's and a refused read, want 0", n)
	}
}

// A read whose audit event cannot be written does not happen: the admin is told the data source
// is unavailable and the transcript is not in the answer.
func TestChatViewedFailsClosedWhenTheAuditCannotBeWritten(t *testing.T) {
	e := newChatAccessEnv(t)
	c := e.chat(e.alice)
	if _, err := e.s.m.pg.Exec(`ALTER TABLE chat_view_marks RENAME TO chat_view_marks_off`); err != nil {
		t.Fatal(err)
	}
	restore := func() { _, _ = e.s.m.pg.Exec(`ALTER TABLE IF EXISTS chat_view_marks_off RENAME TO chat_view_marks`) }
	t.Cleanup(restore)
	code, body := e.do("GET", fmt.Sprintf("/api/conversations/%d/messages", c.ID), "", e.admin)
	if code != 503 || strings.Contains(body, chatSecret) {
		t.Errorf("admin read with no way to audit it: %d %s, want 503 without the transcript", code, body)
	}
	restore()
	if code, _ := e.do("GET", fmt.Sprintf("/api/conversations/%d/messages", c.ID), "", e.aliceTok); code != 200 {
		t.Errorf("the owner's read does not need the audit: %d", code)
	}
}

// The list for each role: own chats; an admin's own list does not hold what they do not own;
// scope=all is the admin's.
func TestChatListPerRole(t *testing.T) {
	e := newChatAccessEnv(t)
	mine, theirs, unowned := e.chat(e.alice), e.chat(e.operatorUser), e.chat(nil)
	list := func(tok, q string) (int, []int64) {
		code, body := e.do("GET", "/api/conversations"+q, "", tok)
		if code != 200 {
			return code, nil
		}
		return code, chatIDs(decodeChatList(t, code, body))
	}
	has := func(ids []int64, c *db.Conversation) bool { return slices.Contains(ids, c.ID) }
	for _, tc := range []struct {
		who, tok, q string
		code        int
		see         []*db.Conversation
		hide        []*db.Conversation
	}{
		{"owner", e.aliceTok, "", 200, []*db.Conversation{mine}, []*db.Conversation{theirs, unowned}},
		{"operator", e.operator, "", 200, []*db.Conversation{theirs}, []*db.Conversation{mine, unowned}},
		{"approver", e.approver, "", 200, nil, []*db.Conversation{mine, theirs, unowned}},
		{"admin", e.admin, "", 200, nil, []*db.Conversation{mine, theirs, unowned}},
		{"admin all", e.admin, "?scope=all", 200, []*db.Conversation{mine, theirs, unowned}, nil},
		{"operator all", e.operator, "?scope=all", 403, nil, nil},
		{"approver all", e.approver, "?scope=all", 403, nil, nil},
		{"owner all", e.aliceTok, "?scope=all", 403, nil, nil},
	} {
		code, ids := list(tc.tok, tc.q)
		if code != tc.code {
			t.Errorf("%s: status %d, want %d", tc.who, code, tc.code)
		}
		for _, c := range tc.see {
			if !has(ids, c) {
				t.Errorf("%s: the list misses chat %d", tc.who, c.ID)
			}
		}
		for _, c := range tc.hide {
			if has(ids, c) {
				t.Errorf("%s: the list shows chat %d, which is not theirs", tc.who, c.ID)
			}
		}
	}
}

// An admin assigns an unowned chat: it becomes the new owner's, who can then open it, and the
// admin no longer speaks in it. A disabled or unknown user cannot own one, and the change is audited.
func TestChatOwnerAssignment(t *testing.T) {
	e := newChatAccessEnv(t)
	c := e.chat(nil)
	path := fmt.Sprintf("/api/conversations/%d", c.ID)
	if code, _ := e.do("GET", path+"/messages", "", e.operator); code != 404 {
		t.Fatalf("operator reads an unowned chat: %d, want 404", code)
	}
	assign := func(tok string, user int64) (int, string) {
		return e.do("PUT", path+"/owner", fmt.Sprintf(`{"user_id":%d}`, user), tok)
	}
	if code, _ := assign(e.operator, e.operatorUser.ID); code != 403 {
		t.Errorf("an operator assigns an owner: %d, want 403", code)
	}
	if code, _ := assign(e.admin, 1<<40); code != 404 {
		t.Errorf("assign to an unknown user: %d, want 404", code)
	}
	if code, _ := assign(e.admin, 0); code != 400 {
		t.Errorf("assign to no user: %d, want 400", code)
	}
	off, _ := gateUser(t, e.s, "chat-disabled", db.RoleOperator)
	if _, err := e.s.m.pg.Exec(`UPDATE users SET disabled_at=now() WHERE id=$1`, off.ID); err != nil {
		t.Fatal(err)
	}
	if code, _ := assign(e.admin, off.ID); code != 400 {
		t.Errorf("assign to a disabled user: %d, want 400", code)
	}
	if code, body := assign(e.admin, e.operatorUser.ID); code != 200 || !strings.Contains(body, `"username":"`+e.operatorUser.Username+`"`) {
		t.Fatalf("assign: %d %s", code, body)
	}
	if code, _ := e.do("GET", path+"/messages", "", e.operator); code != 200 {
		t.Errorf("the new owner reads the chat: %d, want 200", code)
	}
	code, body := e.do("GET", "/api/conversations", "", e.operator)
	if !slices.Contains(chatIDs(decodeChatList(t, code, body)), c.ID) {
		t.Errorf("the chat is not in the new owner's list")
	}
	if code, _ := e.do("POST", path+"/messages", `{"message":"hi"}`, e.admin); code != 403 {
		t.Errorf("the admin speaks in a chat they do not own: %d, want 403", code)
	}
	events := auditChatEvents(t, e, "chat.owner_assigned", c.ID)
	if len(events) != 1 || events[0].ActorUserID == nil || *events[0].ActorUserID != e.adminUser.ID ||
		events[0].SubjectUserID == nil || *events[0].SubjectUserID != e.operatorUser.ID {
		t.Fatalf("chat.owner_assigned = %+v, want one by the admin about the operator", events)
	}
	// Assigning it to its owner again changes nothing and writes nothing more.
	if code, _ := assign(e.admin, e.operatorUser.ID); code != 200 {
		t.Errorf("assign again: %d", code)
	}
	if n := len(auditChatEvents(t, e, "chat.owner_assigned", c.ID)); n != 1 {
		t.Errorf("%d chat.owner_assigned events after a no-op assignment, want 1", n)
	}
}

// Delete and stop: the owner and an admin may, anyone else is told there is no such chat and the
// chat stays; a delete is audited with the title (the chat is gone), a stop only when it stopped a run.
func TestChatDeleteAndStopAreAuditedAndGuarded(t *testing.T) {
	e := newChatAccessEnv(t)
	exists := func(id int64) bool {
		c, err := e.s.m.pg.GetConversation(id)
		if err != nil {
			t.Fatal(err)
		}
		return c != nil
	}
	c := e.chat(e.alice)
	path := fmt.Sprintf("/api/conversations/%d", c.ID)
	for _, tok := range []string{e.operator, e.approver} {
		if code, _ := e.do("DELETE", path, "", tok); code != 404 || !exists(c.ID) {
			t.Fatalf("a stranger deletes it: %d, exists=%v", code, exists(c.ID))
		}
	}
	if code, body := e.do("DELETE", path, "", e.admin); code != 200 || exists(c.ID) {
		t.Fatalf("an admin deletes it: %d %s", code, body)
	}
	events := auditChatEvents(t, e, "chat.deleted", c.ID)
	if len(events) != 1 || events[0].Reason != auditReasonChatAdmin || events[0].Detail["title"] != c.Title || events[0].ActorUserID == nil || *events[0].ActorUserID != e.adminUser.ID {
		t.Errorf("chat.deleted = %+v, want one by the admin with the title", events)
	}
	own := e.chat(e.alice)
	if code, _ := e.do("DELETE", fmt.Sprintf("/api/conversations/%d", own.ID), "", e.aliceTok); code != 200 {
		t.Fatalf("the owner deletes it: %d", code)
	}
	if ev := auditChatEvents(t, e, "chat.deleted", own.ID); len(ev) != 1 || ev[0].Reason != auditReasonChatOwner {
		t.Errorf("chat.deleted of the owner's delete = %+v", ev)
	}

	// Stop: a running turn is stopped by its owner or an admin and recorded; idle, nothing.
	run := e.chat(e.alice)
	stop := fmt.Sprintf("/api/conversations/%d/stop", run.ID)
	if code, _ := e.do("POST", stop, "{}", e.operator); code != 404 {
		t.Errorf("a stranger stops it: %d, want 404", code)
	}
	if code, body := e.do("POST", stop, "{}", e.admin); code != 200 || !strings.Contains(body, "idle") {
		t.Errorf("stop of an idle chat: %d %s", code, body)
	}
	if n := len(auditChatEvents(t, e, "chat.stopped", run.ID)); n != 0 {
		t.Errorf("%d chat.stopped events for a stop that stopped nothing", n)
	}
	cancelled := make(chan struct{})
	e.s.chatMu.Lock()
	e.s.chatCancel[e.s.convBusyKey(run.ID)] = func(error) { close(cancelled) }
	e.s.chatMu.Unlock()
	if code, body := e.do("POST", stop, "{}", e.admin); code != 200 || !strings.Contains(body, "stopping") {
		t.Fatalf("stop of a running chat: %d %s", code, body)
	}
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("the run was not cancelled")
	}
	if ev := auditChatEvents(t, e, "chat.stopped", run.ID); len(ev) != 1 || ev[0].Reason != auditReasonChatAdmin {
		t.Errorf("chat.stopped = %+v, want one by the admin", ev)
	}
}

// The batch delete decides for each id: what the caller may delete goes, everything else is
// reported as not found and stays, whether it is someone else's, nobody's or not there.
func TestChatBatchDeleteIsPerItem(t *testing.T) {
	e := newChatAccessEnv(t)
	type result struct {
		Items []struct {
			ID    int64  `json:"id"`
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		} `json:"items"`
	}
	run := func(tok string, ids ...int64) result {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"ids": ids})
		code, body := e.do("POST", "/api/conversations/delete/batch", string(raw), tok)
		if code != 200 {
			t.Fatalf("batch: %d %s", code, body)
		}
		var out result
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	exists := func(id int64) bool {
		c, err := e.s.m.pg.GetConversation(id)
		if err != nil {
			t.Fatal(err)
		}
		return c != nil
	}
	mine, foreign, unowned := e.chat(e.operatorUser), e.chat(e.alice), e.chat(nil)
	gone := mine.ID + 1_000_000
	got := run(e.operator, mine.ID, foreign.ID, unowned.ID, gone)
	for _, it := range got.Items {
		wantOK := it.ID == mine.ID
		if it.OK != wantOK || (!wantOK && it.Error != errConvNotFound) {
			t.Errorf("operator's batch item %d = %+v, want ok=%v", it.ID, it, wantOK)
		}
	}
	if len(got.Items) != 4 || exists(mine.ID) || !exists(foreign.ID) || !exists(unowned.ID) {
		t.Errorf("after the operator's batch: items=%d mine=%v foreign=%v unowned=%v", len(got.Items), exists(mine.ID), exists(foreign.ID), exists(unowned.ID))
	}
	got = run(e.admin, foreign.ID, unowned.ID, gone)
	for _, it := range got.Items {
		if it.OK != (it.ID != gone) {
			t.Errorf("admin's batch item %+v", it)
		}
	}
	if exists(foreign.ID) || exists(unowned.ID) {
		t.Errorf("an admin's batch leaves chats: foreign=%v unowned=%v", exists(foreign.ID), exists(unowned.ID))
	}
	if n := len(auditChatEvents(t, e, "chat.deleted", foreign.ID)); n != 1 {
		t.Errorf("%d chat.deleted events for the admin's batch delete, want 1", n)
	}
}

// A chat's directory has one spelling. Any other (a sign, leading zeros, another case, a trailing
// dot) is not a chat directory, so two names never reach the same chat.
func TestParseChatDir(t *testing.T) {
	for name, want := range map[string]int64{"conv-1": 1, "conv-42": 42, "conv-999999999999999999": 999999999999999999} {
		if got, ok := parseChatDir(name); !ok || got != want {
			t.Errorf("parseChatDir(%q) = %d, %v; want %d", name, got, ok, want)
		}
	}
	for _, name := range []string{"", "conv-", "conv-0", "conv-007", "conv--1", "conv-+1", "CONV-7", "conv-7.", "conv-7 ", "conv-1000000000000000000", "xconv-7", "conv-7/x", "retest-7", "task-7"} {
		if got, ok := parseChatDir(name); ok {
			t.Errorf("parseChatDir(%q) = %d, true; want false", name, got)
		}
	}
}

// The key of chat_view_marks is the session of a person who signed in the real way: an admin who
// signs in with a password and reads someone else's chat is let through (not 503), and the mark
// belongs to the session row that sign-in made. Otherwise every admin read would fail.
func TestChatViewedUsesTheSessionOfARealSignIn(t *testing.T) {
	s, login := sessionTestServer(t)
	s.engine = NewEngine(s.m)
	s.chatBusy = map[string]bool{}
	s.chatCancel = map[string]context.CancelCauseFunc{}
	token := login()
	owner, _ := gateUser(t, s, "login-owner", db.RoleOperator)
	c, err := s.m.pg.CreateConversationOwned(&owner.ID, "mainagent", "someone else's", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteConversation(c.ID) })

	r := httptest.NewRequest("GET", fmt.Sprintf("/api/conversations/%d/messages", c.ID), nil)
	r.Header.Set("Authorization", "Bearer "+token)
	r.RemoteAddr = "192.0.2.7:1234"
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("an admin who signed in with a password reads the chat: %d %s", w.Code, w.Body.String())
	}
	var marks int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM chat_view_marks m
JOIN user_sessions us ON us.id = m.session_id JOIN users u ON u.id = us.user_id
WHERE m.conversation_id = $1 AND u.username = 'ARTEX' AND us.revoked_at IS NULL`, c.ID).Scan(&marks); err != nil {
		t.Fatal(err)
	}
	if marks != 1 {
		t.Errorf("%d marks belong to the sign-in's session, want 1", marks)
	}
	events, err := s.m.pg.ListAudit(0, db.AuditListMax, auditEventChatViewed)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, ev := range events {
		if id, _ := ev.Detail["conversation_id"].(float64); int64(id) == c.ID {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d chat.viewed events, want 1", n)
	}
}

// On a single-user install the chat a trigger starts is that user's, as it was before accounts.
// A database of its own holds just the seeded ARTEX account. (The same trigger on a database with
// several users leaves the chat unowned: TestTriggerChatOnAMultiUserInstallIsUnowned.)
func TestTriggerChatOnASingleUserInstallBelongsToTheUser(t *testing.T) {
	base, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	u, err := url.Parse(base)
	if err != nil || strings.Trim(u.Path, "/") == "" {
		t.Skip("DSN has no database name")
	}
	name := strings.TrimPrefix(u.Path, "/") + "_sole_user_trigger"
	admin := *u
	admin.Path = "/postgres"
	conn, err := sql.Open("pgx", admin.String())
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	drop := func() { _, _ = conn.Exec(`DROP DATABASE IF EXISTS "` + name + `" WITH (FORCE)`) }
	drop()
	t.Cleanup(func() { drop(); conn.Close() })
	u.Path = "/" + name
	t.Setenv("ARTEX_PG_DSN", u.String())

	g := newGateServer(t)
	sole, err := g.m.pg.SoleUserID()
	if err != nil || sole == nil {
		t.Fatalf("SoleUserID = %v, %v; a new database holds one user", sole, err)
	}
	g.s.cfgMu.Lock()
	g.s.chatAgent = agent.NewChatAgent(newScopeProbeProvider(), "test-model", g.m.dir, nil, 10000)
	g.s.cfgMu.Unlock()
	key := fmt.Sprintf("owner-trigger-%d", time.Now().UnixNano())
	g.s.StartTriggeredRun(key, "trigger", "event body", 0, false, "desc", "goal")
	g.s.queueMu.Lock()
	item := g.s.nextTriggerRun(key, triggerBehavior{runMode: "serial", mergeMode: "none"})
	delete(g.s.triggerQ, key)
	delete(g.s.triggerCfg, key)
	g.s.queueMu.Unlock()
	item.title = key
	g.s.runTriggeredRun(item)
	convs, err := g.m.pg.ListConversations()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range convs {
		if c.Title == key {
			if c.CreatedByUserID == nil || *c.CreatedByUserID != *sole {
				t.Errorf("the trigger chat's owner = %v; want the only user %d", c.CreatedByUserID, *sole)
			}
			return
		}
	}
	t.Fatal("the trigger created no conversation")
}
