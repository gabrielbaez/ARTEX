package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sidequestion"
	"github.com/Autumn-27/norma/llm"
)

// The other places a chat's data could leave through: the files of its session directory, its side
// questions, the approval requests it made, and the chat a retest opens. Each is held to the chat's
// access, or keeps what a decision needs and drops the rest.

func (e *chatAccessEnv) upload(id string, token string) (int, string) {
	e.t.Helper()
	body, ctype := buildUploadMultipart(e.t, "file", "note.txt", "UPLOADED")
	r := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=session&id="+id, body)
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", ctype)
	w := httptest.NewRecorder()
	e.s.Handler().ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

// Only a chat's owner adds files to its directory. A stranger is answered as for a chat that does
// not exist and nothing is written; an admin reads but does not add; every other spelling of a
// chat's directory is refused so none reaches the files around the check.
func TestChatUploadFollowsTheChat(t *testing.T) {
	e := newChatAccessEnv(t)
	c := e.chat(e.alice)
	id := fmt.Sprintf("conv-%d", c.ID)
	dir := filepath.Join(e.s.m.dir, "sessions", id, "uploads")
	written := func() bool { _, err := os.Stat(filepath.Join(dir, "note.txt")); return err == nil }

	missing, missingBody := e.upload(fmt.Sprintf("conv-%d", c.ID+1_000_000), e.operator)
	for name, tok := range map[string]string{"operator": e.operator, "approver": e.approver} {
		if code, body := e.upload(id, tok); code != 404 || code != missing || body != missingBody || written() {
			t.Errorf("%s: upload to another's chat: %d %s (a missing chat: %d %s), written=%v", name, code, body, missing, missingBody, written())
		}
	}
	if code, body := e.upload(id, e.admin); code != 403 || written() {
		t.Errorf("admin: upload to a chat they do not own: %d %s, written=%v", code, body, written())
	}
	for _, bad := range []string{fmt.Sprintf("conv-0%d", c.ID), fmt.Sprintf("CONV-%d", c.ID), fmt.Sprintf("Conv-%d", c.ID), "conv-0", "conv-", "conv-x", "conv--1"} {
		if code, _ := e.upload(bad, e.aliceTok); code != 400 {
			t.Errorf("session id %q: status %d, want 400", bad, code)
		}
	}
	if code, body := e.upload(id, e.aliceTok); code != 200 || !written() {
		t.Fatalf("owner: upload to their chat: %d %s, written=%v", code, body, written())
	}
}

// A chat's side questions follow the chat: the history is the chat's to read, asking and
// clearing are the owner's, and a stranger's cancel or event stream is answered like a question
// that does not exist; an admin may not cancel the owner's.
func TestChatSideQuestionRequestsFollowTheChat(t *testing.T) {
	e := newChatAccessEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	e.s.ctx = ctx
	e.s.initSideQuestions()
	t.Cleanup(func() {
		cancel()
		<-e.s.side.done
	})
	c := e.chat(e.alice)
	base := fmt.Sprintf("/api/conversations/%d/side-questions", c.ID)
	missingBase := fmt.Sprintf("/api/conversations/%d/side-questions", c.ID+1_000_000)
	for _, tc := range []struct {
		method, tok string
		who         string
		want        int // 0: reaches the handler
	}{
		{"GET", e.operator, "operator", 404}, {"GET", e.approver, "approver", 404}, {"GET", e.admin, "admin", 0}, {"GET", e.aliceTok, "owner", 0},
		{"POST", e.operator, "operator", 404}, {"POST", e.admin, "admin", 403}, {"POST", e.aliceTok, "owner", 0},
		{"DELETE", e.operator, "operator", 404}, {"DELETE", e.admin, "admin", 403}, {"DELETE", e.aliceTok, "owner", 0},
	} {
		code, body := e.do(tc.method, base, `{"question":"q","client_request_id":"c"}`, tc.tok)
		if tc.want == 0 && (code == 401 || code == 403 || strings.Contains(body, errConvNotFound)) {
			t.Errorf("%s %s as %s: %d %s, want it to reach the handler", tc.method, base, tc.who, code, body)
		}
		if tc.want != 0 && code != tc.want {
			t.Errorf("%s %s as %s: %d %s, want %d", tc.method, base, tc.who, code, body, tc.want)
		}
		if tc.want == 404 {
			if mc, mb := e.do(tc.method, missingBase, `{"question":"q","client_request_id":"c"}`, tc.tok); mc != code || mb != body {
				t.Errorf("%s as %s: another's chat answers %d %s, a missing one %d %s", tc.method, tc.who, code, body, mc, mb)
			}
		}
	}

	snap := sidequestion.Snapshot{Parent: sidequestion.Parent{ConversationID: c.ID}, RunID: time.Now().UnixNano(), Version: 1, CapturedAt: time.Now().UTC(),
		Request: llm.CompletionRequest{MaxTokens: 128, Messages: []llm.Message{llm.UserText("context")}}}
	if err := e.s.m.pg.SaveSideSnapshot(t.Context(), snap); err != nil {
		t.Fatal(err)
	}
	ex, _, err := e.s.m.pg.StartSideRequest(t.Context(), snap, "c1", "a question")
	if err != nil {
		t.Fatal(err)
	}
	cancelPath, eventsPath := "/api/side-questions/"+ex.ID+"/cancel", "/api/side-questions/"+ex.ID+"/events"
	for _, tok := range []string{e.operator, e.approver} {
		for _, p := range [][3]string{{"POST", cancelPath, "/api/side-questions/nope/cancel"}, {"GET", eventsPath, "/api/side-questions/nope/events"}} {
			code, body := e.do(p[0], p[1], "", tok)
			ucode, ubody := e.do(p[0], p[2], "", tok)
			if code != 404 || code != ucode || body != ubody {
				t.Errorf("%s %s by a stranger: %d %s; an unknown question: %d %s", p[0], p[1], code, body, ucode, ubody)
			}
		}
	}
	if code, _ := e.do("POST", cancelPath, "", e.admin); code != 403 {
		t.Errorf("an admin cancels the owner's side question: %d, want 403", code)
	}
	if code, body := e.do("POST", cancelPath, "", e.aliceTok); code != 200 {
		t.Errorf("the owner cancels it: %d %s", code, body)
	}
}

// approvalFromChat makes an approval request of a chat with a recorded call, and what the
// request recorded of the chat around it: the message, the steps before, what the tool printed.
func (e *chatAccessEnv) approvalFromChat(c *db.Conversation) int64 {
	e.t.Helper()
	pg := e.s.m.pg
	for _, a := range []db.Activity{
		{Worker: "mainagent", Kind: "tool_use", Tool: "Bash", ToolUseID: "tu-1", Summary: "run it"},
		{Worker: "mainagent", Kind: "tool_result", Tool: "Bash", ToolUseID: "tu-1", Summary: "ran"},
	} {
		if _, err := pg.AppendConvActivity(c.ID, a); err != nil {
			e.t.Fatal(err)
		}
	}
	audit := &db.InterceptAudit{RunID: "run-1", ToolUseID: "tu-1", Correlation: "exact", InputDigest: "d",
		UserMessage: chatSecret + " user message", Context: []db.InterceptContextEntry{{Kind: "text", Text: chatSecret + " context"}},
		ModelFallback: true, ModelInput: json.RawMessage(`{"prompt":"` + chatSecret + ` judge input"}`),
		InitialAction: "ask", InitialReason: "rule says ask", Output: chatSecret + " output", CapturedAt: time.Now()}
	id, err := pg.CreateInterceptPending(0, c.ID, "", "mainagent", "Bash", []byte(`{"command":"id"}`), "rule says ask", audit)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
	return id
}

// An approver decides a request from someone's private chat from what the decision needs, and
// does not get the chat: not its title, not the message, the steps before the call, what the judge
// was shown or what the tool printed, and not the recorded steps behind the source link. The
// owner has it all; an admin has the title and reads the rest by opening the chat (audited).
func TestApprovalFromAPrivateChatDoesNotCarryTheChat(t *testing.T) {
	e := newChatAccessEnv(t)
	c := e.chat(e.alice)
	id := e.approvalFromChat(c)
	detailPath := fmt.Sprintf("/api/intercept/history/%d", id)
	execPath := detailPath + "/execution"

	type view struct {
		who, tok                                      string
		title, transcript, execution, decisionVisible bool
	}
	for _, v := range []view{
		{"owner", e.aliceTok, true, true, true, true},
		{"admin", e.admin, true, false, true, true},
		{"approver", e.approver, false, false, false, true},
		{"operator", e.operator, false, false, false, true},
	} {
		code, body := e.do("GET", detailPath, "", v.tok)
		if code != 200 {
			t.Fatalf("%s: detail %d %s", v.who, code, body)
		}
		var d struct {
			ConvTitle string          `json:"conv_title"`
			ToolName  string          `json:"tool_name"`
			ToolInput json.RawMessage `json:"tool_input"`
			Audit     struct {
				UserMessage string            `json:"user_message"`
				Context     []json.RawMessage `json:"context"`
				ModelInput  json.RawMessage   `json:"model_input"`
				Output      string            `json:"output"`
				Initial     string            `json:"initial_reason"`
			} `json:"audit"`
		}
		if err := json.Unmarshal([]byte(body), &d); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(d.ConvTitle, chatSecret); got != v.title {
			t.Errorf("%s: the title is in the detail = %v, want %v", v.who, got, v.title)
		}
		transcript := d.Audit.UserMessage + string(d.Audit.ModelInput) + d.Audit.Output
		for _, c := range d.Audit.Context {
			transcript += string(c)
		}
		if got := strings.Contains(transcript, chatSecret); got != v.transcript {
			t.Errorf("%s: the chat's message and steps are in the detail = %v, want %v", v.who, got, v.transcript)
		}
		if d.ToolName != "Bash" || !strings.Contains(string(d.ToolInput), "id") || d.Audit.Initial != "rule says ask" {
			t.Errorf("%s: the detail lost what a decision needs: %s", v.who, body)
		}
		code, hist := e.do("GET", "/api/intercept/history?status=pending", "", v.tok)
		if code != 200 || strings.Contains(hist, chatSecret) == !v.title {
			t.Errorf("%s: history %d, title in it = %v, want %v", v.who, code, strings.Contains(hist, chatSecret), v.title)
		}
		code, exec := e.do("GET", execPath, "", v.tok)
		if v.execution && (code != 200 || !strings.Contains(exec, "run it")) {
			t.Errorf("%s: the recorded call: %d %s, want it", v.who, code, exec)
		}
		if !v.execution {
			mcode, mbody := e.do("GET", fmt.Sprintf("/api/intercept/history/%d/execution", id+1_000_000), "", v.tok)
			if code != 404 || code != mcode || exec != mbody || strings.Contains(exec, "run it") {
				t.Errorf("%s: the recorded call: %d %s; an unknown approval: %d %s", v.who, code, exec, mcode, mbody)
			}
		}
		code, pend := e.do("GET", "/api/intercept/pending", "", v.tok)
		if code != 200 || !strings.Contains(pend, `"tool_name":"Bash"`) || strings.Contains(pend, chatSecret) {
			t.Errorf("%s: the pending list: %d %s", v.who, code, pend)
		}
	}
	if n := len(auditChatEvents(t, e, "chat.viewed", c.ID)); n != 1 {
		t.Errorf("%d chat.viewed events for the admin reading the recorded call, want 1", n)
	}
	// Deciding does not need the chat.
	if code, body := e.do("POST", fmt.Sprintf("/api/intercept/pending/%d/decide", id), `{"decision":"denied"}`, e.approver); code != 200 {
		t.Errorf("approver decides: %d %s", code, body)
	}
}

// A retest opens a chat for the person who started it: theirs to read and drive, and nobody
// else's, whatever else is shown of the retest.
func TestRetestChatBelongsToWhoStartedIt(t *testing.T) {
	s, fid := newRetestServer(t)
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("no verdict")}}, "end_turn", llm.Usage{}, nil
	}})
	starter := retestUser(t, s, "retest-starter", db.RoleOperator)
	r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader([]byte(`{}`)))
	r.SetPathValue("id", fmt.Sprint(fid))
	r = r.WithContext(context.WithValue(r.Context(), principalKey{}, &Principal{UserID: starter.ID, Username: starter.Username, Roles: []string{db.RoleOperator}}))
	w := httptest.NewRecorder()
	s.startFindingRetest(w, r)
	if w.Code != 202 {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	var body struct {
		Retest db.FindingRetest `json:"retest"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Retest.ConversationID == nil {
		t.Fatalf("no conversation in %s: %v", w.Body, err)
	}
	waitRetestIdle(t, s)
	c, err := s.m.pg.GetConversation(*body.Retest.ConversationID)
	if err != nil || c == nil || c.CreatedByUserID == nil || *c.CreatedByUserID != starter.ID {
		t.Fatalf("the retest chat = %+v, %v; want it owned by the starter %d", c, err, starter.ID)
	}
	var sender *int64
	if err := s.m.pg.QueryRow(`SELECT sender_user_id FROM conversation_activities WHERE conversation_id=$1 AND kind='user' ORDER BY id LIMIT 1`, c.ID).Scan(&sender); err != nil || sender == nil || *sender != starter.ID {
		t.Errorf("sender of the first retest message = %v, %v; want the starter", sender, err)
	}
}
