package db

import "testing"

// A single-user install behaves as it did before accounts: its chats are that user's, including
// the ones made before chats had owners. With two or more users nothing is assigned: a chat
// without an owner is then unowned on purpose.
func TestAdoptOrphanChatsOnlyForTheSoleUser(t *testing.T) {
	d, err := openWithMigrations(scratchDSN(t, "sole_user_chats"), migrationsFS())
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	if _, err := d.Exec(`DELETE FROM users`); err != nil {
		t.Fatal(err)
	}
	if id, err := d.SoleUserID(); err != nil || id != nil {
		t.Fatalf("SoleUserID with no user = %v, %v; want nil", id, err)
	}
	only := attributionUser(t, d, "only")
	if id, err := d.SoleUserID(); err != nil || id == nil || *id != only {
		t.Fatalf("SoleUserID = %v, %v; want %d", id, err, only)
	}
	legacy, err := d.CreateConversation("mainagent", "from before accounts", nil)
	if err != nil {
		t.Fatal(err)
	}
	mine, err := d.CreateConversationOwned(&only, "mainagent", "already owned", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := d.AdoptOrphanChats(); err != nil || n != 1 {
		t.Fatalf("AdoptOrphanChats = %d, %v; want 1", n, err)
	}
	for _, c := range []*Conversation{legacy, mine} {
		got, err := d.GetConversation(c.ID)
		if err != nil || got == nil {
			t.Fatalf("GetConversation(%d): %v %v", c.ID, got, err)
		}
		wantUser(t, "owner of "+c.Title, got.CreatedByUserID, &only)
	}

	// A second user: later unowned chats stay that way, and running it again changes nothing.
	attributionUser(t, d, "second")
	if id, err := d.SoleUserID(); err != nil || id != nil {
		t.Fatalf("SoleUserID with two users = %v, %v; want nil", id, err)
	}
	trigger, err := d.CreateConversation("mainagent", "made by a trigger", nil)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := d.AdoptOrphanChats(); err != nil || n != 0 {
		t.Fatalf("AdoptOrphanChats with two users = %d, %v; want 0", n, err)
	}
	got, err := d.GetConversation(trigger.ID)
	if err != nil || got == nil {
		t.Fatalf("GetConversation: %v %v", got, err)
	}
	wantUser(t, "owner of the trigger chat with two users", got.CreatedByUserID, nil)
}

// An approval request keeps that it came from a chat after the chat is deleted, which is when
// its conversation_id goes NULL: the server uses it to keep the chat's transcript from people
// who never had access to it.
func TestInterceptRowRemembersItCameFromAChat(t *testing.T) {
	d := openTargetDB(t)
	c, err := d.CreateConversation("mainagent", "a chat with a request", nil)
	if err != nil {
		t.Fatal(err)
	}
	fromChat := func(id int64) bool {
		t.Helper()
		var v bool
		if err := d.QueryRow(`SELECT from_chat FROM intercept_pending WHERE id=$1`, id).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	inChat, err := d.CreateInterceptPending(0, c.ID, "", "mainagent", "Bash", []byte(`{}`), "")
	if err != nil {
		t.Fatal(err)
	}
	decided, err := d.CreateDecidedIntercept(0, c.ID, "", "mainagent", "Bash", []byte(`{}`), "allowed", "")
	if err != nil {
		t.Fatal(err)
	}
	inTask, err := d.CreateInterceptPending(0, 0, "42", "worker", "Bash", []byte(`{}`), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE id IN ($1,$2,$3)`, inChat, decided, inTask)
	})
	if !fromChat(inChat) || !fromChat(decided) || fromChat(inTask) {
		t.Fatalf("from_chat = %v %v %v; want true true false", fromChat(inChat), fromChat(decided), fromChat(inTask))
	}
	if err := d.DeleteConversation(c.ID); err != nil {
		t.Fatal(err)
	}
	if !fromChat(inChat) || !fromChat(decided) {
		t.Errorf("the requests of a deleted chat no longer say they came from a chat")
	}
}
