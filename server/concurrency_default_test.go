package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// clearConcurrencySetting removes the saved switch and limit, so the install
// is in the state of one that never touched the setting, and puts back what
// was there.
func clearConcurrencySetting(t *testing.T, m *Manager) {
	t.Helper()
	saved := map[string]string{}
	for _, k := range []string{settingConcurrencyOn, settingConcurrencyLimit} {
		if v, ok, _ := m.pg.GetSetting(k); ok {
			saved[k] = v
		}
	}
	del := func() {
		if _, err := m.pg.Exec(`DELETE FROM settings WHERE key IN ($1, $2)`, settingConcurrencyOn, settingConcurrencyLimit); err != nil {
			t.Fatal(err)
		}
	}
	del()
	t.Cleanup(func() {
		del()
		for k, v := range saved {
			_ = m.pg.SetSetting(k, v)
		}
	})
}

// With one enabled user nothing changes (no cap). With more than one the cap is
// on at 3, unless an admin saved a switch (which always wins) or a limit.
func TestConcurrencyDefaultFollowsEnabledUsers(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	clearConcurrencySetting(t, m)

	n, err := m.pg.CountEnabledUsers()
	if err != nil {
		t.Fatal(err)
	}
	if n < 2 {
		if on, limit := m.ConcurrencyLimit(); on || limit != 0 {
			t.Fatalf("one enabled user: cap = %v/%d, want off", on, limit)
		}
	}
	extra := roleUser(t, m.pg, "second-user", db.RoleOperator)
	if on, limit := m.ConcurrencyLimit(); !on || limit != multiUserConcurrencyLimit {
		t.Fatalf("%d enabled users, nothing saved: cap = %v/%d, want on/%d", n+1, on, limit, multiUserConcurrencyLimit)
	}

	// A saved limit alone changes the number, not the default switch.
	if err := m.pg.SetSetting(settingConcurrencyLimit, "7"); err != nil {
		t.Fatal(err)
	}
	if on, limit := m.ConcurrencyLimit(); !on || limit != 7 {
		t.Fatalf("saved limit 7: cap = %v/%d, want on/7", on, limit)
	}

	// An explicit off wins over the user count.
	if err := m.SetConcurrency(false, 7); err != nil {
		t.Fatal(err)
	}
	if on, limit := m.ConcurrencyLimit(); on || limit != 0 {
		t.Fatalf("explicit off: cap = %v/%d, want off", on, limit)
	}
	if err := m.SetConcurrency(true, 2); err != nil {
		t.Fatal(err)
	}
	if on, limit := m.ConcurrencyLimit(); !on || limit != 2 {
		t.Fatalf("explicit on/2: cap = %v/%d", on, limit)
	}

	// Back to unsaved: a disabled user no longer counts, and with one enabled
	// user left the cap is off again.
	clearConcurrencySetting(t, m)
	if n < 2 {
		if _, err := m.pg.Exec(`UPDATE users SET disabled_at=now() WHERE id=$1`, extra.ID); err != nil {
			t.Fatal(err)
		}
		if on, _ := m.ConcurrencyLimit(); on {
			t.Fatal("the disabled user still switched the cap on")
		}
	}
}

// With the default cap of 3, the fourth admitted task waits in the queue and
// never reaches Engine.Run (the call at goals.go startTaskEngine and
// startAdmittedTask are the only ones, both behind admitTaskFor under concMu).
func TestMultiUserDefaultCapQueuesTheFourthTask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	clearConcurrencySetting(t, m)
	roleUser(t, m.pg, "second-user", db.RoleOperator)
	if on, limit := m.ConcurrencyLimit(); !on || limit != multiUserConcurrencyLimit {
		t.Fatalf("setup: cap = %v/%d", on, limit)
	}

	s := newAdmissionTestServer(m, nil)
	// A created task counts as running at once, so each is created just before
	// its admission: the fourth finds three others.
	var tasks []*Task
	for i := 0; i <= multiUserConcurrencyLimit; i++ {
		task, err := m.CreateTask("cap task", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		tasks = append(tasks, task)
		t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
		mode := "resume"
		if i == multiUserConcurrencyLimit {
			mode = "bootstrap" // the path that ends in startTaskEngine -> Engine.Run
		}
		queued, err := s.admitTask(task, mode)
		if err != nil {
			t.Fatalf("task %d: %v", i, err)
		}
		if want := i == multiUserConcurrencyLimit; queued != want {
			t.Fatalf("task %d queued=%v, want %v", i, queued, want)
		}
	}
	last := tasks[len(tasks)-1]
	if s.engine.Started(last.ID) {
		t.Fatal("the queued task's engine loops started")
	}
	if st := last.lifecycleSnapshot(); !st.Queued || st.QueueMode != "bootstrap" || !s.engine.IsPaused(last.ID) {
		t.Fatalf("queued task state: %+v enginePaused=%v", st, s.engine.IsPaused(last.ID))
	}
	if got := s.runningTaskCount(""); got != multiUserConcurrencyLimit {
		t.Fatalf("running tasks = %d, want %d", got, multiUserConcurrencyLimit)
	}

	// An explicit off lifts the cap: the next admission starts at once.
	if err := m.SetConcurrency(false, 3); err != nil {
		t.Fatal(err)
	}
	extra, err := m.CreateTask("uncapped", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(extra.ID, DeleteTaskOptions{}) })
	if queued, err := s.admitTask(extra, "resume"); err != nil || queued {
		t.Fatalf("explicit off, admission queued=%v err=%v", queued, err)
	}
}
