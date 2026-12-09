package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// retestUser provisions a user for a test that needs a real owner (the owner is a foreign key).
func retestUser(t *testing.T, s *Server, name string, roles ...string) *db.User {
	t.Helper()
	issuer := fmt.Sprintf("https://retest-%d.test", time.Now().UnixNano())
	u, err := s.m.pg.ProvisionOIDCUser(issuer, name, db.OIDCClaims{PreferredUsername: name}, roles)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM users WHERE id=$1`, u.ID) })
	return u
}

// convOwnedByArtex creates a chat owned by the seeded ARTEX account: what a caller with a token
// from before session rows, or the local sign-in, owns.
func convOwnedByArtex(t *testing.T, pg *db.DB, agentKey, title string) *db.Conversation {
	t.Helper()
	u, err := pg.GetUserByUsername("ARTEX")
	if err != nil || u == nil {
		t.Fatalf("ARTEX user: %v %v", u, err)
	}
	c, err := pg.CreateConversationOwned(&u.ID, agentKey, title, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteConversation(c.ID) })
	return c
}

type chatListItem struct {
	ID    int64  `json:"id"`
	Title string `json:"title"`
	Owner *struct {
		ID          int64  `json:"id"`
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
	} `json:"owner"`
}

func decodeChatList(t *testing.T, code int, body string) []chatListItem {
	t.Helper()
	if code != 200 {
		t.Fatalf("list: status %d %s", code, body)
	}
	var out struct {
		Conversations []chatListItem `json:"conversations"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	return out.Conversations
}

func chatIDs(items []chatListItem) []int64 {
	ids := []int64{}
	for _, it := range items {
		ids = append(ids, it.ID)
	}
	slices.Sort(ids)
	return ids
}

// A chat is made by the session user, whatever the request says: it records them as the owner and
// shows it on the item. The list is the caller's own chats, an admin's too; ?scope=all is an admin's
// view of everyone's, with each owner and null for an unowned chat, and nobody else's.
func TestConversationOwnerAndListScope(t *testing.T) {
	e := newEgressEnv(t)
	alice, aliceTok := gateUser(t, e.s, "owner-alice", db.RoleOperator)
	bob, bobTok := gateUser(t, e.s, "owner-bob", db.RoleOperator)
	_, adminTok := gateUser(t, e.s, "owner-admin", db.RoleOperator, db.RoleAdmin)
	pg := e.s.m.pg
	create := func(tok, title string) int64 {
		t.Helper()
		code, body := e.do("POST", "/api/conversations", fmt.Sprintf(`{"agent_key":"mainagent","title":%q,"created_by_user_id":1,"owner":{"id":1}}`, title), tok)
		if code != 200 {
			t.Fatalf("create %s: status %d %s", title, code, body)
		}
		id := jsonID(t, body)
		t.Cleanup(func() { _ = pg.DeleteConversation(id) })
		var item chatListItem
		if err := json.Unmarshal([]byte(body), &item); err != nil {
			t.Fatal(err)
		}
		return id
	}
	a, b := create(aliceTok, "alice's chat"), create(bobTok, "bob's chat")
	unowned, err := pg.CreateConversation("mainagent", "nobody's chat", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteConversation(unowned.ID) })

	if got, err := pg.GetConversation(a); err != nil || got == nil || got.CreatedByUserID == nil || *got.CreatedByUserID != alice.ID {
		t.Fatalf("owner of alice's chat = %+v, %v; want alice (%d) whatever the body said", got, err, alice.ID)
	}
	list := func(tok, query string) []chatListItem {
		code, body := e.do("GET", "/api/conversations"+query, "", tok)
		return decodeChatList(t, code, body)
	}
	if got := chatIDs(list(aliceTok, "")); !slices.Equal(got, []int64{a}) {
		t.Errorf("alice's list = %v, want only %d", got, a)
	}
	if got := chatIDs(list(bobTok, "?scope=mine")); !slices.Equal(got, []int64{b}) {
		t.Errorf("bob's list = %v, want only %d", got, b)
	}
	if got := list(adminTok, ""); len(got) != 0 {
		t.Errorf("an admin's own list = %v, want none (they own no chat)", chatIDs(got))
	}
	all := list(adminTok, "?scope=all")
	byID := map[int64]chatListItem{}
	for _, it := range all {
		byID[it.ID] = it
	}
	for id, want := range map[int64]*db.User{a: alice, b: bob, unowned.ID: nil} {
		it, ok := byID[id]
		switch {
		case !ok:
			t.Errorf("scope=all misses chat %d", id)
		case want == nil && it.Owner != nil:
			t.Errorf("unowned chat %d shows owner %+v, want null", id, it.Owner)
		case want != nil && (it.Owner == nil || it.Owner.ID != want.ID || it.Owner.Username != want.Username):
			t.Errorf("chat %d owner = %+v, want %s", id, it.Owner, want.Username)
		}
	}
	if own := list(aliceTok, ""); len(own) != 1 || own[0].Owner == nil || own[0].Owner.ID != alice.ID {
		t.Errorf("an item of the own list lacks its owner: %+v", own)
	}
	for _, tok := range []string{aliceTok, bobTok} {
		code, body := e.do("GET", "/api/conversations?scope=all", "", tok)
		if code != 403 || strings.Contains(body, "alice's chat") || strings.Contains(body, "bob's chat") {
			t.Errorf("scope=all as an operator: status %d %s, want a 403 that lists nothing", code, body)
		}
	}
	if code, _ := e.do("GET", "/api/conversations?scope=everything", "", adminTok); code != 400 {
		t.Errorf("an unknown scope: status %d, want 400", code)
	}
}

// Local single-user mode: the ARTEX account that signs in makes chats and owns them, so its own
// list is as it was before private chats.
func TestLocalModeChatIsOwnedByARTEX(t *testing.T) {
	e := newEgressEnv(t)
	artex, err := e.s.m.pg.GetUserByUsername("ARTEX")
	if err != nil || artex == nil {
		t.Fatalf("ARTEX: %v %v", artex, err)
	}
	tok := tokenFor(t, e.s, artex)
	code, body := e.do("POST", "/api/conversations", `{"agent_key":"mainagent","title":"local chat"}`, tok)
	if code != 200 {
		t.Fatalf("create: status %d %s", code, body)
	}
	id := jsonID(t, body)
	t.Cleanup(func() { _ = e.s.m.pg.DeleteConversation(id) })
	if got, err := e.s.m.pg.GetConversation(id); err != nil || got == nil || got.CreatedByUserID == nil || *got.CreatedByUserID != artex.ID {
		t.Fatalf("owner = %+v, %v; want ARTEX (%d)", got, err, artex.ID)
	}
	code, body = e.do("GET", "/api/conversations", "", tok)
	if got := decodeChatList(t, code, body); !slices.Contains(chatIDs(got), id) {
		t.Errorf("ARTEX's list %v misses its own chat %d", chatIDs(got), id)
	}
}

// The message a person sends records them as its sender; the agent's steps record nobody.
func TestSentMessageRecordsItsSender(t *testing.T) {
	s, _ := newRetestServer(t)
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("hello back")}}, "end_turn", llm.Usage{}, nil
	}})
	owner := retestUser(t, s, "sender-owner", db.RoleAdmin)
	c, err := s.m.pg.CreateConversationOwned(&owner.ID, "auto", "sender test", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { waitRetestIdle(t, s); _, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, c.ID) })
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"message":"hello","sender_user_id":1}`))
	r.SetPathValue("id", strconv.FormatInt(c.ID, 10))
	r = r.WithContext(context.WithValue(r.Context(), principalKey{}, &Principal{UserID: owner.ID, Username: owner.Username, Roles: []string{db.RoleAdmin}}))
	w := httptest.NewRecorder()
	s.pgSendConversationMessage(w, r)
	if w.Code != 202 {
		t.Fatalf("send: %d %s", w.Code, w.Body)
	}
	waitRetestIdle(t, s)
	rows, err := s.m.pg.Query(`SELECT kind, sender_user_id FROM conversation_activities WHERE conversation_id=$1`, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	humans, others := 0, 0
	for rows.Next() {
		var kind string
		var sender *int64
		if err := rows.Scan(&kind, &sender); err != nil {
			t.Fatal(err)
		}
		switch {
		case kind == "user" && sender != nil && *sender == owner.ID:
			humans++
		case kind != "user" && sender == nil:
			others++
		default:
			t.Errorf("a %q row has sender %v", kind, sender)
		}
	}
	if humans != 1 || others == 0 {
		t.Errorf("%d human rows with the sender and %d agent rows without; want 1 and at least 1", humans, others)
	}
}
