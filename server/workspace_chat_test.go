package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type wsFixture struct {
	*chatAccessEnv
	chatDir, otherDir, orphanDir string
	chatID, otherID              int64
}

// wsChatFixture makes three directories of chats in the workspace: alice's, another operator's and
// one of a chat that is gone, each with a file of the chat's secret, and a task directory.
func wsChatFixture(t *testing.T) *wsFixture {
	t.Helper()
	e := newChatAccessEnv(t)
	f := &wsFixture{chatAccessEnv: e}
	mine, other := e.chat(e.alice), e.chat(e.operatorUser)
	f.chatID, f.otherID = mine.ID, other.ID
	f.chatDir = fmt.Sprintf("sessions/conv-%d", mine.ID)
	f.otherDir = fmt.Sprintf("sessions/conv-%d", other.ID)
	f.orphanDir = "sessions/conv-987654321"
	for _, d := range []string{f.chatDir, f.otherDir, f.orphanDir, "spill/" + f.chatDir} {
		wsPut(t, e, d+"/secret.txt", chatSecret+" file")
	}
	wsPut(t, e, "tasks/1/result.txt", "shared task file")
	return f
}

func wsPut(t *testing.T, e *chatAccessEnv, rel, content string) {
	t.Helper()
	p := filepath.Join(e.s.m.dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func wsQuery(op, path string) string {
	return "/api/workspace/" + op + "?path=" + url.QueryEscape(path)
}

func wsNames(t *testing.T, body string) []string {
	t.Helper()
	var out struct {
		Entries []struct {
			Name string `json:"name"`
		} `json:"entries"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("%s: %v", body, err)
	}
	var names []string
	for _, e := range out.Entries {
		names = append(names, e.Name)
	}
	return names
}

// A chat's files are its owner's and an admin's, for every way to look at them. Anyone else is
// answered "path does not exist", the same as for a chat that is gone, and what they ask for is not
// in the answer. An admin's look is audited like opening the chat.
func TestWorkspaceChatFilesAreOwnerAndAdminOnly(t *testing.T) {
	f := wsChatFixture(t)
	file := f.chatDir + "/secret.txt"
	for _, op := range []struct{ name, url string }{
		{"list", wsQuery("list", f.chatDir)}, {"read", wsQuery("read", file)}, {"download", wsQuery("download", file)},
		{"read spill", wsQuery("read", "spill/"+file)},
	} {
		for _, who := range []struct {
			name, tok string
			want      int
		}{{"owner", f.aliceTok, 200}, {"admin", f.admin, 200}, {"operator", f.operator, 404}, {"approver", f.approver, 404}} {
			code, body := f.do("GET", op.url, "", who.tok)
			if code != who.want {
				t.Errorf("%s as %s: status %d %s, want %d", op.name, who.name, code, body, who.want)
			}
			if who.want == 404 && (strings.Contains(body, chatSecret) || !strings.Contains(body, "path does not exist")) {
				t.Errorf("%s as %s: the refusal is %s", op.name, who.name, body)
			}
		}
	}
	// A chat that is not there, and the chat of someone else, answer alike.
	_, gone := f.do("GET", wsQuery("read", f.orphanDir+"/secret.txt"), "", f.operator)
	_, theirs := f.do("GET", wsQuery("read", file), "", f.operator)
	if gone != theirs {
		t.Errorf("another's chat answers %s, a chat that is gone %s", theirs, gone)
	}
	if n := len(auditChatEvents(t, f.chatAccessEnv, "chat.viewed", f.chatID)); n != 1 {
		t.Errorf("%d chat.viewed events for the admin's reads of a chat's files, want 1 for the session", n)
	}
	// What is not a chat's stays open to everyone.
	if code, _ := f.do("GET", wsQuery("read", "tasks/1/result.txt"), "", f.operator); code != 200 {
		t.Errorf("a task file as an operator: %d, want 200", code)
	}
}

// The same holds for changing: write, mkdir, delete and upload under a chat's directory are the
// owner's (and an admin's delete); a stranger changes nothing.
func TestWorkspaceChatFilesChangeOnlyForOwnerAndAdmin(t *testing.T) {
	f := wsChatFixture(t)
	file := filepath.Join(f.s.m.dir, filepath.FromSlash(f.chatDir), "secret.txt")
	for _, who := range []struct{ name, tok string }{{"operator", f.operator}, {"approver", f.approver}} {
		for _, op := range []struct{ method, path, body string }{
			{"POST", "/api/workspace/write", fmt.Sprintf(`{"path":%q,"content":"changed"}`, f.chatDir+"/secret.txt")},
			{"POST", "/api/workspace/write", fmt.Sprintf(`{"path":%q,"content":"new"}`, f.chatDir+"/new.txt")},
			{"POST", "/api/workspace/mkdir", fmt.Sprintf(`{"path":%q}`, f.chatDir+"/sub")},
			{"DELETE", wsQuery("delete", f.chatDir+"/secret.txt"), ""},
			{"DELETE", wsQuery("delete", f.chatDir), ""},
		} {
			if code, body := f.do(op.method, op.path, op.body, who.tok); code != 404 {
				t.Errorf("%s %s as %s: %d %s, want 404", op.method, op.path, who.name, code, body)
			}
		}
	}
	if raw, err := os.ReadFile(file); err != nil || !strings.Contains(string(raw), chatSecret) {
		t.Fatalf("a stranger's change reached the file: %q %v", raw, err)
	}
	for _, p := range []string{"new.txt", "sub"} {
		if _, err := os.Stat(filepath.Join(filepath.Dir(file), p)); err == nil {
			t.Errorf("a stranger created %s in the chat's directory", p)
		}
	}
	// An upload names a directory of the chat.
	body, ctype := buildUploadMultipart(t, "file", "up.txt", "UP")
	req := wsRequest("POST", "/api/workspace/upload?path="+url.QueryEscape(f.chatDir), body, ctype, f.operator)
	if rec := serve(f.s, req); rec.Code != 404 {
		t.Errorf("upload into a chat's directory as an operator: %d %s, want 404", rec.Code, rec.Body)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(file), "up.txt")); err == nil {
		t.Error("a stranger uploaded into the chat's directory")
	}
	// The owner may change it. An admin may only delete there (see
	// TestWorkspaceAdminCannotWriteInAnotherChatsFilesButMayDelete).
	if code, b := f.do("POST", "/api/workspace/write", fmt.Sprintf(`{"path":%q,"content":"mine"}`, f.chatDir+"/note.txt"), f.aliceTok); code != 200 {
		t.Errorf("owner writes: %d %s", code, b)
	}
	if code, b := f.do("POST", "/api/workspace/mkdir", fmt.Sprintf(`{"path":%q}`, f.chatDir+"/mine"), f.aliceTok); code != 200 {
		t.Errorf("owner makes a directory: %d %s", code, b)
	}
	if code, b := f.do("DELETE", wsQuery("delete", f.chatDir+"/note.txt"), "", f.aliceTok); code != 200 {
		t.Errorf("owner deletes: %d %s", code, b)
	}
}

// Every spelling that reaches a chat's directory is held to the chat: case, trailing slash and
// dot, repeated and dotted segments, leading zeros, a percent-encoded name, a way around by
// .., and a symlink from elsewhere in the workspace. None of them answers with the chat's files.
func TestWorkspaceChatPathTricksAreRefused(t *testing.T) {
	f := wsChatFixture(t)
	id := fmt.Sprint(f.chatID)
	alias := filepath.Join(f.s.m.dir, "tasks", "alias")
	if err := os.Symlink(filepath.Join(f.s.m.dir, f.chatDir), alias); err != nil {
		t.Fatal(err)
	}
	relAlias := filepath.Join(f.s.m.dir, "tasks", "rel-alias")
	if err := os.Symlink("../"+f.chatDir, relAlias); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		"sessions/CONV-" + id + "/secret.txt",
		"sessions/Conv-" + id + "/secret.txt",
		"sessions/conv-" + id + "/",
		"sessions/conv-" + id + "/./secret.txt",
		"sessions//conv-" + id + "/secret.txt",
		"/sessions/conv-" + id + "/secret.txt",
		"sessions/conv-" + id + ". /secret.txt",
		"sessions/conv-0" + id + "/secret.txt",
		"sessions/tasks/../conv-" + id + "/secret.txt",
		"tasks/../" + f.chatDir + "/secret.txt",
		"sessions/conv%2D" + id + "/secret.txt",
		"tasks/alias/secret.txt",
		"tasks/rel-alias/secret.txt",
		"tasks/alias",
		"spill/" + f.chatDir + "/secret.txt",
	} {
		for _, op := range []string{"read", "download", "list"} {
			for name, tok := range map[string]string{"operator": f.operator, "approver": f.approver} {
				// The path is sent as written: the one with %2D reaches the handler decoded once.
				code, body := f.do("GET", "/api/workspace/"+op+"?path="+strings.NewReplacer("#", "%23", " ", "%20").Replace(p), "", tok)
				if code == 200 || strings.Contains(body, chatSecret) {
					t.Errorf("%s %q as %s: %d %s, the chat's files came back", op, p, name, code, body)
				}
			}
		}
	}
	// An alias an owner follows is their own chat: it works.
	if code, body := f.do("GET", wsQuery("read", "tasks/alias/secret.txt"), "", f.aliceTok); code != 200 || !strings.Contains(body, chatSecret) {
		t.Errorf("the owner through the alias: %d %s", code, body)
	}
}

// The workspace root is the admin's to browse. Everyone else gets to their files by path, and a
// listing of the directory above the chats leaves out the chats that are not theirs.
func TestWorkspaceRootIsAdminsAndListingsHideOthersChats(t *testing.T) {
	f := wsChatFixture(t)
	for name, tok := range map[string]string{"operator": f.operator, "approver": f.approver, "chat owner": f.aliceTok} {
		if code, body := f.do("GET", wsQuery("list", ""), "", tok); code != 403 {
			t.Errorf("list the root as %s: %d %s, want 403", name, code, body)
		}
		if code, _ := f.do("GET", wsQuery("list", "."), "", tok); code != 403 {
			t.Errorf("list . as %s: %d, want 403", name, code)
		}
		body, ctype := buildUploadMultipart(t, "file", "root.txt", "R")
		if rec := serve(f.s, wsRequest("POST", "/api/workspace/upload?path=", body, ctype, tok)); rec.Code != 403 {
			t.Errorf("upload into the root as %s: %d, want 403", name, rec.Code)
		}
	}
	if code, body := f.do("GET", wsQuery("list", ""), "", f.admin); code != 200 || !slices.Contains(wsNames(t, body), "sessions") {
		t.Errorf("list the root as admin: %d %s", code, body)
	}
	own, other, orphan := filepath.Base(f.chatDir), filepath.Base(f.otherDir), filepath.Base(f.orphanDir)
	for _, c := range []struct {
		name, tok string
		see, hide []string
	}{
		{"chat owner", f.aliceTok, []string{own}, []string{other, orphan}},
		{"other operator", f.operator, []string{other}, []string{own, orphan}},
		{"approver", f.approver, nil, []string{own, other, orphan}},
		{"admin", f.admin, []string{own, other, orphan}, nil},
	} {
		code, body := f.do("GET", wsQuery("list", "sessions"), "", c.tok)
		names := wsNames(t, body)
		if code != 200 {
			t.Fatalf("list sessions as %s: %d %s", c.name, code, body)
		}
		for _, n := range c.see {
			if !slices.Contains(names, n) {
				t.Errorf("%s: sessions lacks %s: %v", c.name, n, names)
			}
		}
		for _, n := range c.hide {
			if slices.Contains(names, n) {
				t.Errorf("%s: sessions lists %s, which is not theirs: %v", c.name, n, names)
			}
		}
	}
	if code, _ := f.do("GET", wsQuery("list", "tasks/1"), "", f.operator); code != 200 {
		t.Errorf("an operator lists a task directory: %d, want 200", code)
	}
}

func wsRequest(method, target string, body *bytes.Buffer, ctype, token string) *http.Request {
	r := httptest.NewRequest(method, target, body)
	r.Header.Set("Content-Type", ctype)
	r.Header.Set("Authorization", "Bearer "+token)
	return r
}

func serve(s *Server, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}
