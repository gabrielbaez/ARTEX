package db

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// The report of a gate change comes from the row the update locked: a patch that leaves
// the gate as it was reports nothing, one that flips it reports it, and of several patches
// racing to the same value exactly one reports the change.
func TestTargetGateChangeIsReportedByTheUpdate(t *testing.T) {
	d := openTargetDB(t)
	task := targetTask(t, d, TaskCreateOptions{})
	on, off := true, false

	if _, changed, err := d.UpdateTaskReport(task.ID, TaskPatch{TargetGate: &on}); err != nil || changed {
		t.Fatalf("switching on a gate that is on: changed=%v err=%v, want unchanged", changed, err)
	}
	name := "renamed"
	if _, changed, err := d.UpdateTaskReport(task.ID, TaskPatch{Name: &name}); err != nil || changed {
		t.Fatalf("a rename: changed=%v err=%v, want unchanged", changed, err)
	}
	// The gate changed behind the caller's back, as another request would: the report is
	// about the row, whatever the caller held.
	if _, err := d.Exec(`UPDATE tasks SET target_gate=false WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, changed, err := d.UpdateTaskReport(task.ID, TaskPatch{TargetGate: &off}); err != nil || changed {
		t.Fatalf("switching off a gate already off: changed=%v err=%v, want unchanged", changed, err)
	}
	if _, changed, err := d.UpdateTaskReport(task.ID, TaskPatch{TargetGate: &on}); err != nil || !changed {
		t.Fatalf("switching on: changed=%v err=%v, want changed", changed, err)
	}

	const racers = 8
	var wg sync.WaitGroup
	reports := make(chan bool, racers)
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, changed, err := d.UpdateTaskReport(task.ID, TaskPatch{TargetGate: &off})
			if err != nil {
				t.Error(err)
			}
			reports <- changed
		}()
	}
	wg.Wait()
	close(reports)
	n := 0
	for changed := range reports {
		if changed {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d of %d racing patches reported the change, want exactly 1", n, racers)
	}

	if _, changed, err := d.UpdateTaskReport(999999999, TaskPatch{TargetGate: &off}); err != nil || changed {
		t.Fatalf("a task that is not there: changed=%v err=%v", changed, err)
	}
}

func TestConversationGateChangeIsReportedByTheUpdate(t *testing.T) {
	d := openTargetDB(t)
	c, err := d.CreateConversationGated("assistant", fmt.Sprintf("gate report %d", time.Now().UnixNano()), nil, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteConversation(c.ID) })
	on, off := true, false

	if _, changed, err := d.UpdateConversationReport(c.ID, ConversationPatch{TargetGate: &on}); err != nil || changed {
		t.Fatalf("switching on a gate that is on: changed=%v err=%v, want unchanged", changed, err)
	}
	title := "renamed"
	if _, changed, err := d.UpdateConversationReport(c.ID, ConversationPatch{Title: &title}); err != nil || changed {
		t.Fatalf("a rename: changed=%v err=%v, want unchanged", changed, err)
	}

	const racers = 8
	var wg sync.WaitGroup
	reports := make(chan bool, racers)
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, changed, err := d.UpdateConversationReport(c.ID, ConversationPatch{TargetGate: &off})
			if err != nil {
				t.Error(err)
			}
			reports <- changed
		}()
	}
	wg.Wait()
	close(reports)
	n := 0
	for changed := range reports {
		if changed {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d of %d racing patches reported the change, want exactly 1", n, racers)
	}
	if got, changed, err := d.UpdateConversationReport(999999999, ConversationPatch{TargetGate: &off}); err != nil || changed || got != nil {
		t.Fatalf("a conversation that is not there: %+v changed=%v err=%v", got, changed, err)
	}
}
