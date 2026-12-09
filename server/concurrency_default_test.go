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

// onlyPeopleIn disables every enabled user that is not break-glass, so the
// test starts from a known count (the shared database keeps users other tests
// made), and enables them again when the test ends.
func onlyPeopleIn(t *testing.T, m *Manager) {
	t.Helper()
	rows, err := m.pg.Query(`UPDATE users SET disabled_at=now() WHERE disabled_at IS NULL AND NOT is_break_glass RETURNING id`)
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	t.Cleanup(func() {
		for _, id := range ids {
			_, _ = m.pg.EnableUser(id)
		}
	})
	if n, err := m.pg.CountEnabledUsers(); err != nil || n != 0 {
		t.Fatalf("setup: %d enabled people, %v; want 0", n, err)
	}
}

// With one enabled person nothing changes (no cap), however many break-glass
// accounts there are. With two the cap is on at 3, unless an admin saved a
// switch (which always wins) or a limit. The count is of a known set, so each
// step is checked on every run.
func TestConcurrencyDefaultFollowsEnabledUsers(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	clearConcurrencySetting(t, m)
	onlyPeopleIn(t, m)

	if on, limit := m.ConcurrencyLimit(); on || limit != 0 {
		t.Fatalf("nobody but ARTEX: cap = %v/%d, want off", on, limit)
	}
	roleUser(t, m.pg, "first-user", db.RoleOperator)
	if on, limit := m.ConcurrencyLimit(); on || limit != 0 {
		t.Fatalf("one person and ARTEX: cap = %v/%d, want off", on, limit)
	}
	extra := roleUser(t, m.pg, "second-user", db.RoleOperator)
	if on, limit := m.ConcurrencyLimit(); !on || limit != multiUserConcurrencyLimit {
		t.Fatalf("two people, nothing saved: cap = %v/%d, want on/%d", on, limit, multiUserConcurrencyLimit)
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
	// person left the cap is off again.
	clearConcurrencySetting(t, m)
	if ok, err := m.pg.DisableUser(extra.ID); !ok || err != nil {
		t.Fatalf("DisableUser = %v, %v", ok, err)
	}
	if on, _ := m.ConcurrencyLimit(); on {
		t.Fatal("the disabled user still switched the cap on")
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
	onlyPeopleIn(t, m)
	roleUser(t, m.pg, "first-user", db.RoleOperator)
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
