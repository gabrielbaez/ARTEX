package server

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestWorkspaceChatIDsAreCanonicalOnly(t *testing.T) {
	for rel, want := range map[string][]int64{
		"sessions/conv-7/a":                 {7},
		"sessions/CONV-7. /a":               {7},
		"spill/sessions/conv-12":            {12},
		"tasks/retest-7":                    {7},
		"tasks/RETEST-7/out":                {7},
		"a/conv-1/b/conv-2":                 {1, 2},
		"sessions/conv-007":                 nil,
		"sessions/conv-0":                   nil,
		"tasks/retest-07":                   nil,
		"tasks/retest-x":                    nil,
		"tasks/12":                          nil,
		"sessions/conv-7x":                  nil,
		"sessions/xconv-7":                  nil,
		"sessions/conv-%37":                 nil,
		"sessions/conv-1000000000000000000": nil,
	} {
		if got := wsChatIDs(rel); !slices.Equal(got, want) {
			t.Errorf("wsChatIDs(%q) = %v, want %v", rel, got, want)
		}
	}
}

// A directory that holds chats' directories is the admin's to change, by any operation: deleting
// sessions, spill, spill/sessions or tasks would delete every person's chat files, and writing
// there is not a chat's own directory, so no chat access decides it. Nothing is removed, however
// the path is spelled or reached.
func TestWorkspaceParentsOfChatDirsChangeOnlyForAdmins(t *testing.T) {
	f := wsChatFixture(t)
	mine := filepath.Join(f.s.m.dir, filepath.FromSlash(f.chatDir), "secret.txt")
	theirs := filepath.Join(f.s.m.dir, filepath.FromSlash(f.otherDir), "secret.txt")
	spilled := filepath.Join(f.s.m.dir, "spill", filepath.FromSlash(f.chatDir), "secret.txt")
	intact := func(when string) {
		t.Helper()
		for _, p := range []string{mine, theirs, spilled} {
			if raw, err := os.ReadFile(p); err != nil || !strings.Contains(string(raw), chatSecret) {
				t.Fatalf("%s: %s is gone or changed: %q %v", when, p, raw, err)
			}
		}
	}
	for _, link := range []struct{ name, to string }{{"to-sessions", "../sessions"}, {"to-spill", "../spill"}} {
		if err := os.Symlink(link.to, filepath.Join(f.s.m.dir, "tasks", link.name)); err != nil {
			t.Fatal(err)
		}
	}
	paths := []string{
		"sessions", "spill", "spill/sessions", "tasks",
		"SESSIONS", "Spill/Sessions", "sessions/", "sessions/.", "spill/../sessions", "sessions ", "sessions.",
		"tasks/to-sessions", "tasks/to-spill", "tasks/to-spill/sessions",
	}
	for name, tok := range map[string]string{"operator": f.operator, "approver": f.approver, "chat owner": f.aliceTok} {
		for _, p := range paths {
			if code, body := f.do("DELETE", wsQuery("delete", p), "", tok); code == 200 {
				t.Errorf("delete %q as %s: %d %s, want it refused", p, name, code, body)
			}
			if code, body := f.do("POST", "/api/workspace/mkdir", fmt.Sprintf(`{"path":%q}`, p), tok); code == 200 {
				t.Errorf("mkdir %q as %s: %d %s, want it refused", p, name, code, body)
			}
			if code, body := f.do("POST", "/api/workspace/write", fmt.Sprintf(`{"path":%q,"content":"x"}`, p), tok); code == 200 {
				t.Errorf("write %q as %s: %d %s, want it refused", p, name, code, body)
			}
			upload, ctype := buildUploadMultipart(t, "file", "dropped.txt", "D")
			if rec := serve(f.s, wsRequest("POST", "/api/workspace/upload?path="+url.QueryEscape(p), upload, ctype, tok)); rec.Code == 200 {
				t.Errorf("upload into %q as %s: %d %s, want it refused", p, name, rec.Code, rec.Body)
			}
		}
		intact("after " + name)
	}
	for _, dir := range []string{"sessions", "spill/sessions", "tasks/to-sessions"} {
		if _, err := os.Stat(filepath.Join(f.s.m.dir, filepath.FromSlash(dir), "dropped.txt")); err == nil {
			t.Errorf("an upload landed in %s", dir)
		}
	}
	// An admin may. The delete of a directory that holds chats is audited, with no chat to name.
	if code, body := f.do("DELETE", wsQuery("delete", "spill/sessions"), "", f.admin); code != 200 {
		t.Fatalf("admin deletes spill/sessions: %d %s", code, body)
	}
	if _, err := os.Stat(spilled); err == nil {
		t.Error("the admin's delete left the spilled chat files")
	}
	if raw, err := os.ReadFile(mine); err != nil || !strings.Contains(string(raw), chatSecret) {
		t.Errorf("the delete of spill/sessions reached sessions: %q %v", raw, err)
	}
	all, err := f.s.m.pg.ListAudit(0, 200, auditEventChatFilesDeleted)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range all {
		if ev.ActorUserID != nil && *ev.ActorUserID == f.adminUser.ID && ev.Detail["path"] == "spill/sessions" {
			found = true
		}
	}
	if !found {
		t.Errorf("no chat.files_deleted event for the admin's delete of spill/sessions: %+v", all)
	}
}

// What an admin writes into a chat's directory, the agent reads on the owner's next turn, so
// writing there is the owner's alone, as sending to the chat is (and as an upload to it). An admin
// may remove files, and that is audited with the chat, its owner and the path, never the content.
func TestWorkspaceAdminCannotWriteInAnotherChatsFilesButMayDelete(t *testing.T) {
	f := wsChatFixture(t)
	dir := filepath.Join(f.s.m.dir, filepath.FromSlash(f.chatDir))
	for _, op := range []struct{ method, path, body string }{
		{"POST", "/api/workspace/write", fmt.Sprintf(`{"path":%q,"content":"planted"}`, f.chatDir+"/planted.txt")},
		{"POST", "/api/workspace/write", fmt.Sprintf(`{"path":%q,"content":"planted"}`, f.chatDir+"/secret.txt")},
		{"POST", "/api/workspace/mkdir", fmt.Sprintf(`{"path":%q}`, f.chatDir+"/planted")},
		{"POST", "/api/workspace/write", fmt.Sprintf(`{"path":%q,"content":"planted"}`, "spill/"+f.chatDir+"/planted.txt")},
	} {
		if code, body := f.do(op.method, op.path, op.body, f.admin); code != 403 {
			t.Errorf("admin %s %s: %d %s, want 403", op.method, op.body, code, body)
		}
	}
	upload, ctype := buildUploadMultipart(t, "file", "planted.txt", "P")
	if rec := serve(f.s, wsRequest("POST", "/api/workspace/upload?path="+url.QueryEscape(f.chatDir), upload, ctype, f.admin)); rec.Code != 403 {
		t.Errorf("admin uploads into the chat's directory: %d %s, want 403", rec.Code, rec.Body)
	}
	for _, name := range []string{"planted.txt", "planted"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			t.Errorf("the admin planted %s in the chat's directory", name)
		}
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "secret.txt")); !strings.Contains(string(raw), chatSecret) {
		t.Errorf("the admin's refused write changed the file: %q", raw)
	}
	// The owner writes and deletes there without an audit event.
	if code, b := f.do("POST", "/api/workspace/write", fmt.Sprintf(`{"path":%q,"content":"mine"}`, f.chatDir+"/note.txt"), f.aliceTok); code != 200 {
		t.Fatalf("owner writes: %d %s", code, b)
	}
	if code, b := f.do("DELETE", wsQuery("delete", f.chatDir+"/note.txt"), "", f.aliceTok); code != 200 {
		t.Fatalf("owner deletes: %d %s", code, b)
	}
	if n := len(auditChatEvents(t, f.chatAccessEnv, auditEventChatFilesDeleted, f.chatID)); n != 0 {
		t.Errorf("%d chat.files_deleted events for the owner's own delete, want 0", n)
	}
	// The admin deletes a file: it goes, and one event names the chat, its owner and the path.
	if code, b := f.do("DELETE", wsQuery("delete", f.chatDir+"/secret.txt"), "", f.admin); code != 200 {
		t.Fatalf("admin deletes: %d %s", code, b)
	}
	if _, err := os.Stat(filepath.Join(dir, "secret.txt")); err == nil {
		t.Error("the admin's delete left the file")
	}
	events := auditChatEvents(t, f.chatAccessEnv, auditEventChatFilesDeleted, f.chatID)
	if len(events) != 1 {
		t.Fatalf("%d chat.files_deleted events, want 1: %+v", len(events), events)
	}
	ev := events[0]
	raw, _ := json.Marshal(ev.Detail)
	if ev.ActorUserID == nil || *ev.ActorUserID != f.adminUser.ID || ev.SubjectUserID == nil || *ev.SubjectUserID != f.alice.ID ||
		ev.Reason != auditReasonChatAdmin || ev.Detail["path"] != f.chatDir+"/secret.txt" || ev.Detail["owner_user_id"] != float64(f.alice.ID) ||
		strings.Contains(string(raw), chatSecret) || len(ev.Detail) != 3 {
		t.Errorf("chat.files_deleted = %+v (%s), want the admin, alice, the path, and no content", ev, raw)
	}
	// The directory of a chat that is gone has no owner whose agent could read it: it is the admin's alone.
	if code, b := f.do("POST", "/api/workspace/write", fmt.Sprintf(`{"path":%q,"content":"x"}`, f.orphanDir+"/x.txt"), f.admin); code != 200 {
		t.Errorf("admin writes into the directory of a chat that is gone: %d %s, want 200", code, b)
	}
	if code, _ := f.do("POST", "/api/workspace/write", fmt.Sprintf(`{"path":%q,"content":"x"}`, f.orphanDir+"/y.txt"), f.operator); code != 404 {
		t.Errorf("operator writes into the directory of a chat that is gone: %d, want 404", code)
	}
}

// A finding retest's chat works in tasks/retest-<chat id>, outside any conv-<id> directory. Its
// files are the chat's: the person who started the retest and admins, nobody else, and a listing
// of tasks leaves the directory out for everyone else.
func TestWorkspaceRetestChatFilesFollowTheChat(t *testing.T) {
	f := wsChatFixture(t)
	retest := f.chat(f.alice)
	dir := fmt.Sprintf("tasks/retest-%d", retest.ID)
	wsPut(t, f.chatAccessEnv, dir+"/evidence.txt", chatSecret+" retest output")
	for _, op := range []string{"read", "download"} {
		for _, who := range []struct {
			name, tok string
			want      int
		}{{"owner", f.aliceTok, 200}, {"admin", f.admin, 200}, {"operator", f.operator, 404}, {"approver", f.approver, 404}} {
			code, body := f.do("GET", wsQuery(op, dir+"/evidence.txt"), "", who.tok)
			if code != who.want || (who.want == 404 && strings.Contains(body, chatSecret)) {
				t.Errorf("%s of a retest file as %s: %d %s, want %d", op, who.name, code, body, who.want)
			}
		}
	}
	if code, _ := f.do("GET", wsQuery("list", dir), "", f.operator); code != 404 {
		t.Errorf("list a retest chat's directory as an operator: %d, want 404", code)
	}
	if code, _ := f.do("POST", "/api/workspace/write", fmt.Sprintf(`{"path":%q,"content":"x"}`, dir+"/planted.txt"), f.operator); code != 404 {
		t.Errorf("write into it as an operator: %d, want 404", code)
	}
	if code, _ := f.do("POST", "/api/workspace/write", fmt.Sprintf(`{"path":%q,"content":"x"}`, dir+"/planted.txt"), f.admin); code != 403 {
		t.Errorf("write into it as an admin: %d, want 403", code)
	}
	if code, _ := f.do("DELETE", wsQuery("delete", dir), "", f.operator); code != 404 {
		t.Errorf("delete it as an operator: %d, want 404", code)
	}
	if _, err := os.Stat(filepath.Join(f.s.m.dir, filepath.FromSlash(dir), "evidence.txt")); err != nil {
		t.Errorf("the retest chat's file is gone: %v", err)
	}
	for _, who := range []struct {
		name, tok string
		sees      bool
	}{{"owner", f.aliceTok, true}, {"admin", f.admin, true}, {"operator", f.operator, false}} {
		code, body := f.do("GET", wsQuery("list", "tasks"), "", who.tok)
		if code != 200 {
			t.Fatalf("list tasks as %s: %d %s", who.name, code, body)
		}
		names := wsNames(t, body)
		if got := slices.Contains(names, filepath.Base(dir)); got != who.sees {
			t.Errorf("%s: tasks lists the retest directory = %v, want %v (%v)", who.name, got, who.sees, names)
		}
		if !slices.Contains(names, "1") {
			t.Errorf("%s: tasks lost a task directory: %v", who.name, names)
		}
	}
}
