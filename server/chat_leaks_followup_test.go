package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// The request made in a chat outlives the chat, and so does what it carries: after the chat is
// deleted the message, the steps and the judge's input stay with admins, and no one else sees them.
func TestApprovalOfADeletedChatStaysScrubbed(t *testing.T) {
	e := newChatAccessEnv(t)
	c := e.chat(e.alice)
	id := e.approvalFromChat(c)
	if code, body := e.do("DELETE", fmt.Sprintf("/api/conversations/%d", c.ID), "", e.aliceTok); code != 200 {
		t.Fatalf("delete the chat: %d %s", code, body)
	}
	detailPath := fmt.Sprintf("/api/intercept/history/%d", id)
	for _, v := range []struct {
		who, tok   string
		transcript bool
	}{{"former owner", e.aliceTok, false}, {"operator", e.operator, false}, {"approver", e.approver, false}, {"admin", e.admin, true}} {
		code, body := e.do("GET", detailPath, "", v.tok)
		if code != 200 {
			t.Fatalf("%s: detail %d %s", v.who, code, body)
		}
		var d struct {
			ToolName string `json:"tool_name"`
			Audit    struct {
				UserMessage string            `json:"user_message"`
				Context     []json.RawMessage `json:"context"`
				ModelInput  json.RawMessage   `json:"model_input"`
				Output      string            `json:"output"`
			} `json:"audit"`
		}
		if err := json.Unmarshal([]byte(body), &d); err != nil {
			t.Fatal(err)
		}
		transcript := d.Audit.UserMessage + string(d.Audit.ModelInput) + d.Audit.Output
		for _, c := range d.Audit.Context {
			transcript += string(c)
		}
		if got := strings.Contains(transcript, chatSecret); got != v.transcript {
			t.Errorf("%s: the deleted chat's message and steps are in the detail = %v, want %v", v.who, got, v.transcript)
		}
		if d.ToolName != "Bash" {
			t.Errorf("%s: the detail lost what a decision needs: %s", v.who, body)
		}
	}
	// A request from a task has nothing of a chat in it and is shown whole to everyone.
	taskRow, err := e.s.m.pg.CreateInterceptPending(0, 0, "42", "worker", "Bash", []byte(`{"command":"id"}`), "rule says ask",
		&db.InterceptAudit{RunID: "r", UserMessage: "task message", CapturedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = e.s.m.pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, taskRow) })
	if code, body := e.do("GET", fmt.Sprintf("/api/intercept/history/%d", taskRow), "", e.operator); code != 200 || !strings.Contains(body, "task message") {
		t.Errorf("a task's request is shown whole: %d %s", code, body)
	}
}

// The link of a stale approval names a chat. Whether that chat exists is not told to a caller
// who has no access to it: for them the answer is the same for a chat that exists, one that does
// not, and an approval that is not there. Admins may be told that the chat is gone.
func TestApprovalLinkDoesNotTellWhetherAChatExists(t *testing.T) {
	e := newChatAccessEnv(t)
	live := e.chat(e.alice)
	gone := e.chat(e.alice)
	if code, body := e.do("DELETE", fmt.Sprintf("/api/conversations/%d", gone.ID), "", e.aliceTok); code != 200 {
		t.Fatalf("delete the chat: %d %s", code, body)
	}
	missing := int64(1 << 40)
	ask := func(tok string, chat int64) (int, string) {
		return e.do("GET", fmt.Sprintf("/api/intercept/history/%d/execution?conversation=%d", missing, chat), "", tok)
	}
	for _, who := range []struct{ name, tok string }{{"operator", e.operator}, {"approver", e.approver}, {"owner", e.aliceTok}} {
		c1, b1 := ask(who.tok, live.ID)
		c2, b2 := ask(who.tok, gone.ID)
		c3, b3 := ask(who.tok, live.ID+1_000_000)
		if c1 != c2 || b1 != b2 || c1 != c3 || b1 != b3 {
			t.Errorf("%s can tell chats apart: live %d %s, deleted %d %s, never existed %d %s", who.name, c1, b1, c2, b2, c3, b3)
		}
	}
	if code, _ := ask(e.admin, gone.ID); code != 410 {
		t.Errorf("an admin following a link to a deleted chat: %d, want 410", code)
	}
}

// The record of one model call holds the whole prompt, so an admin who opens that of someone
// else's chat is audited like opening the chat; a call that belongs to no chat is not.
func TestLLMRecordOfAChatIsAuditedForAnAdmin(t *testing.T) {
	e := newChatAccessEnv(t)
	pg := e.s.m.pg
	c := e.chat(e.alice)
	model := fmt.Sprintf("record-test-%d", time.Now().UnixNano())
	insert := func(session string) int64 {
		t.Helper()
		if err := pg.InsertLLMRecord(&db.LLMRecord{Model: model, SessionID: session, Status: "ok", RequestBody: chatSecret + " prompt"}); err != nil {
			t.Fatal(err)
		}
		recs, _, err := pg.ListLLMRecords(model, session, "", 0, 5)
		if err != nil || len(recs) == 0 {
			t.Fatalf("list the record: %v %v", recs, err)
		}
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_records WHERE model=$1`, model) })
		return recs[0].ID
	}
	chatRec, taskRec := insert(fmt.Sprintf("conv-%d", c.ID)), insert("task-session")
	if code, body := e.do("GET", fmt.Sprintf("/api/llm/records/%d", chatRec), "", e.admin); code != 200 || !strings.Contains(body, chatSecret) {
		t.Fatalf("the admin reads the chat's record: %d %s", code, body)
	}
	if n := len(auditChatEvents(t, e, "chat.viewed", c.ID)); n != 1 {
		t.Errorf("%d chat.viewed events after the admin read the chat's record, want 1", n)
	}
	if code, _ := e.do("GET", fmt.Sprintf("/api/llm/records/%d", taskRec), "", e.admin); code != 200 {
		t.Errorf("a record of no chat: %d", code)
	}
	if code, _ := e.do("GET", fmt.Sprintf("/api/llm/records/%d", chatRec), "", e.operator); code != 403 {
		t.Errorf("an operator reads a record: %d, want 403", code)
	}
	// The chat's own owner, who is an admin, is not audited for reading their own; a record whose
	// chat is gone is still the admin's.
	if code, body := e.do("DELETE", fmt.Sprintf("/api/conversations/%d", c.ID), "", e.aliceTok); code != 200 {
		t.Fatalf("delete: %d %s", code, body)
	}
	if code, _ := e.do("GET", fmt.Sprintf("/api/llm/records/%d", chatRec), "", e.admin); code != 200 {
		t.Errorf("the record of a deleted chat: %d, want 200", code)
	}
}
