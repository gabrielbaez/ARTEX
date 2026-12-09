package server

import (
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// A chat an agent trigger starts has no person behind it. This server's database holds several
// users, so the chat is unowned and for admins only; with a single user it would be theirs (see
// db.TestAdoptOrphanChatsOnlyForTheSoleUser, which covers the one-user rule on its own database).
func TestTriggerChatOnAMultiUserInstallIsUnowned(t *testing.T) {
	g := newGateServer(t)
	g.s.cfgMu.Lock()
	g.s.chatAgent = agent.NewChatAgent(newScopeProbeProvider(), "test-model", g.m.dir, nil, 10000)
	g.s.cfgMu.Unlock()
	pg := g.m.pg
	u, err := pg.CreateUser(db.NewUser{Username: fmt.Sprintf("trigger-owner-%d", time.Now().UnixNano())})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM users WHERE id=$1`, u.ID) })
	if sole, err := pg.SoleUserID(); err != nil || sole != nil {
		t.Fatalf("SoleUserID = %v, %v; this test needs a database with several users", sole, err)
	}

	key := fmt.Sprintf("owner-trigger-%d", time.Now().UnixNano())
	g.s.StartTriggeredRun(key, "trigger", "event body", 0, false, "desc", "goal")
	g.s.queueMu.Lock()
	item := g.s.nextTriggerRun(key, triggerBehavior{runMode: "serial", mergeMode: "none"})
	delete(g.s.triggerQ, key)
	delete(g.s.triggerCfg, key)
	g.s.queueMu.Unlock()
	item.title = key
	g.s.runTriggeredRun(item)

	convs, err := pg.ListConversations()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range convs {
		if c.Title == key {
			t.Cleanup(func() { _ = pg.DeleteConversation(c.ID) })
			if c.CreatedByUserID != nil {
				t.Errorf("the trigger chat is owned by user %d; want unowned", *c.CreatedByUserID)
			}
			return
		}
	}
	t.Fatal("the trigger created no conversation")
}
