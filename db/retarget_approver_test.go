package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Retargeting a task approves the new host as scope; the row names who did it, and a
// retarget with nobody signed in names nobody.
func TestRetargetRecordsTheApprover(t *testing.T) {
	d := openTargetDB(t)
	alice := attributionUser(t, d, "retarget-a")
	stamp := time.Now().UnixNano()
	oldHost, newHost := fmt.Sprintf("old-%d.example.test", stamp), fmt.Sprintf("new-%d.example.test", stamp)
	task := targetTask(t, d, TaskCreateOptions{})
	if _, err := d.Exec(`UPDATE tasks SET description=$2 WHERE id=$1`, task.ID, "Audit https://"+oldHost+"/"); err != nil {
		t.Fatal(err)
	}

	if _, err := d.RetargetTaskAs(context.Background(), task.ID, oldHost, "https://"+newHost, &alice); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := d.QueryRow(`SELECT id FROM task_scope WHERE task_id=$1 AND domain=$2`, task.ID, newHost).Scan(&id); err != nil {
		t.Fatalf("no scope row for the new host: %v", err)
	}
	wantUser(t, "approved_by_user_id of the retargeted host", userColumn(t, d, "task_scope", "approved_by_user_id", id), &alice)

	// Retargeting again with nobody signed in keeps the person who approved it first.
	if _, err := d.RetargetTask(context.Background(), task.ID, oldHost, "https://"+newHost); err != nil {
		t.Fatal(err)
	}
	wantUser(t, "approved_by_user_id after a retarget with no actor", userColumn(t, d, "task_scope", "approved_by_user_id", id), &alice)
}
