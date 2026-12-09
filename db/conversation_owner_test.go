package db

import (
	"io/fs"
	"slices"
	"testing"
)

func convIDs(cs []*Conversation) []int64 {
	var ids []int64
	for _, c := range cs {
		ids = append(ids, c.ID)
	}
	return ids
}

// A chat records its creator; one made without a creator has none and is nobody's. The lists
// follow: a user's own chats, and all of them.
func TestConversationOwnerAndLists(t *testing.T) {
	d := openTargetDB(t)
	alice, bob := attributionUser(t, d, "chat-alice"), attributionUser(t, d, "chat-bob")
	mk := func(owner *int64, title string) *Conversation {
		c, err := d.CreateConversationOwned(owner, "mainagent", title, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteConversation(c.ID) })
		return c
	}
	a, b, none := mk(&alice, "alice's"), mk(&bob, "bob's"), mk(nil, "unowned")
	legacy, err := d.CreateConversation("mainagent", "made the old way", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteConversation(legacy.ID) })

	wantUser(t, "owner of alice's chat", a.CreatedByUserID, &alice)
	wantUser(t, "owner of a chat made without a creator", none.CreatedByUserID, nil)
	wantUser(t, "owner of a chat made the old way", legacy.CreatedByUserID, nil)
	if got, err := d.GetConversation(b.ID); err != nil || got == nil {
		t.Fatalf("GetConversation: %v %v", got, err)
	} else {
		wantUser(t, "owner read back", got.CreatedByUserID, &bob)
	}

	mine, err := d.ListConversationsOwnedBy(alice)
	if err != nil || !slices.Equal(convIDs(mine), []int64{a.ID}) {
		t.Fatalf("alice's list = %v, %v; want only %d", convIDs(mine), err, a.ID)
	}
	all, err := d.ListConversations()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []*Conversation{a, b, none, legacy} {
		if !slices.Contains(convIDs(all), c.ID) {
			t.Errorf("the list of all chats misses %d (%s)", c.ID, c.Title)
		}
	}
}

// Deleting a user does not delete their chats: they become unowned, for an admin to see.
func TestConversationOwnerDeletedBecomesUnowned(t *testing.T) {
	d := openTargetDB(t)
	u, err := d.CreateUser(NewUser{Username: "chat-leaver"})
	if err != nil {
		t.Fatal(err)
	}
	c, err := d.CreateConversationOwned(&u.ID, "mainagent", "leaver's", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteConversation(c.ID) })
	id, err := d.AppendConvActivity(c.ID, Activity{Worker: "mainagent", Kind: "user", Summary: "hi", ActorUserID: &u.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM users WHERE id=$1`, u.ID); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetConversation(c.ID)
	if err != nil || got == nil {
		t.Fatalf("the chat is gone with its owner: %v %v", got, err)
	}
	wantUser(t, "owner after the user was deleted", got.CreatedByUserID, nil)
	wantUser(t, "sender after the user was deleted", userColumn(t, d, "conversation_activities", "sender_user_id", id), nil)
}

// A human message records its sender; an agent step, and a sender who no longer exists, record none.
func TestConversationActivitySender(t *testing.T) {
	d := openTargetDB(t)
	alice := attributionUser(t, d, "chat-sender")
	c, err := d.CreateConversationOwned(&alice, "mainagent", "senders", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteConversation(c.ID) })
	add := func(a Activity) int64 {
		id, err := d.AppendConvActivity(c.ID, a)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	gone := int64(1) << 40
	wantUser(t, "sender of a human message", userColumn(t, d, "conversation_activities", "sender_user_id",
		add(Activity{Worker: "mainagent", Kind: "user", Summary: "hi", ActorUserID: &alice})), &alice)
	wantUser(t, "sender of an agent step", userColumn(t, d, "conversation_activities", "sender_user_id",
		add(Activity{Worker: "mainagent", Kind: "text", Summary: "hello"})), nil)
	wantUser(t, "sender who does not exist", userColumn(t, d, "conversation_activities", "sender_user_id",
		add(Activity{Worker: "mainagent", Kind: "user", Summary: "ghost", ActorUserID: &gone})), nil)
}

// Migration 9008 can run again over its own result and leaves the same references.
func TestPrivateChatsMigrationIsIdempotent(t *testing.T) {
	d := openTargetDB(t)
	sqlText, err := fs.ReadFile(migrationsFS(), "9008_private_chats.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(string(sqlText)); err != nil {
		t.Fatalf("9008 rerun: %v", err)
	}
	for name, want := range map[string]string{
		"conversations_created_by_user_id_fkey":       "FOREIGN KEY (created_by_user_id) REFERENCES users(id) ON DELETE SET NULL",
		"conversation_activities_sender_user_id_fkey": "FOREIGN KEY (sender_user_id) REFERENCES users(id) ON DELETE SET NULL",
		"chat_view_marks_session_id_fkey":             "FOREIGN KEY (session_id) REFERENCES user_sessions(id) ON DELETE CASCADE",
		"chat_view_marks_conversation_id_fkey":        "FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE",
	} {
		var got string
		if err := d.QueryRow(`SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname=$1`, name).Scan(&got); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}
