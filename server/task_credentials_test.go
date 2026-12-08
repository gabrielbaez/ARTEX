package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Task credentials (#3): declared at creation, listed/upserted/deleted via the
// API, and recorded by the agent path (ExplorationStore upsert, source=agent).
func TestTaskCredentialsFlow(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)

	// Create a task carrying two credentials: one complete, one "agent generates".
	var created struct {
		ID string `json:"id"`
	}
	resp := request("POST", "/api/tasks", `{
		"description": "credential flow test",
		"goal": "Verify credential handling against the lab target at http://127.0.0.1:9/v1 and record the outcome.",
		"credentials": [
			{"domain": "target.example.com", "username": "alias@test", "password": "s3cret!", "note": "program alias account"},
			{"domain": "target.example.com", "username": "", "password": ""}
		]
	}`)
	if resp.Code != http.StatusBadRequest {
		t.Fatalf("an entry without a username must be rejected, got HTTP %d: %s", resp.Code, resp.Body.String())
	}

	resp = request("POST", "/api/tasks", `{
		"description": "credential flow test",
		"goal": "Verify credential handling against the lab target at http://127.0.0.1:9/v1 and record the outcome.",
		"credentials": [
			{"domain": "target.example.com", "username": "alias@test", "password": "s3cret!", "note": "program alias account"},
			{"domain": "app.target.example.com", "username": "agent-account", "password": ""}
		]
	}`)
	if resp.Code != http.StatusCreated {
		t.Fatalf("create with credentials failed, HTTP %d: %s", resp.Code, resp.Body.String())
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &created); err != nil || created.ID == "" {
		t.Fatalf("bad create response: %s", resp.Body.String())
	}
	taskNum := json.Number(created.ID)
	id, err := taskNum.Int64()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = s.m.pg.DeleteTask(id)
		// Remove any remaining fixture rows.
		_, _ = s.m.PG().Exec(`DELETE FROM tasks WHERE description = 'credential flow test'`)
		_, _ = s.m.PG().Exec(`DELETE FROM explorations WHERE description = 'credential flow test'`)
		_, _ = s.m.PG().Exec(`DELETE FROM assets WHERE type = 'ip' AND ip = '127.0.0.1'`)
	})

	// List: both rows, user source, order stable.
	resp = request("GET", fmt.Sprintf("/api/tasks/%s/credentials", created.ID), "")
	if resp.Code != http.StatusOK {
		t.Fatalf("list failed, HTTP %d: %s", resp.Code, resp.Body.String())
	}
	var list []db.TaskCredential
	if err := json.Unmarshal(resp.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("want 2 credentials, got %d: %s", len(list), resp.Body.String())
	}
	if list[0].Domain != "target.example.com" || list[0].Username != "alias@test" || list[0].Password != "__masked__" || list[0].Note != "program alias account" {
		t.Fatalf("declared credential mismatch: %+v", list[0])
	}
	if list[1].Password != "" {
		t.Fatalf("agent-generates entry must keep an empty password until recorded, got %q", list[1].Password)
	}

	// The agent path records the generated password onto the empty entry.
	if _, err := s.m.PG().UpsertTaskCredential(id, db.TaskCredentialInput{
		Domain: "app.target.example.com", Username: "agent-account", Password: "generated-strong-pass",
		Source: "agent",
	}); err != nil {
		t.Fatal(err)
	}
	list, err = s.m.PG().TaskCredentials(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[1].Password != "generated-strong-pass" || list[1].Source != "agent" {
		t.Fatalf("agent record must update in place, got %+v", list[1])
	}

	// Manual add + delete through the API.
	resp = request("POST", fmt.Sprintf("/api/tasks/%s/credentials", created.ID),
		`{"domain":"other.example.com","username":"relay","password":"otp-verified"}`)
	if resp.Code != http.StatusCreated {
		t.Fatalf("manual add failed, HTTP %d: %s", resp.Code, resp.Body.String())
	}
	var added db.TaskCredential
	if err := json.Unmarshal(resp.Body.Bytes(), &added); err != nil {
		t.Fatal(err)
	}
	resp = request("DELETE", fmt.Sprintf("/api/tasks/%s/credentials/%d", created.ID, added.ID), "")
	if resp.Code != http.StatusOK {
		t.Fatalf("delete failed, HTTP %d: %s", resp.Code, resp.Body.String())
	}
	list, _ = s.m.PG().TaskCredentials(id)
	if len(list) != 2 {
		t.Fatalf("after delete want 2 credentials, got %d", len(list))
	}

	// A delete from another task must not cross tasks.
	resp = request("DELETE", fmt.Sprintf("/api/tasks/%s/credentials/999999", created.ID), "")
	if resp.Code != http.StatusNotFound {
		t.Fatalf("foreign credential delete must 404, got HTTP %d", resp.Code)
	}
}

// createTaskLeavesNothing posts a task-creation body that must fail and checks
// that no task row, live task or active-task change is left behind.
func createTaskLeavesNothing(t *testing.T, s *Server, request func(string, string, string) *httptest.ResponseRecorder, desc, credentials string) *httptest.ResponseRecorder {
	t.Helper()
	pg := s.m.PG()
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM tasks WHERE description = $1`, desc)
		_, _ = pg.Exec(`DELETE FROM explorations WHERE description = $1`, desc)
	})
	liveBefore, activeBefore := len(s.m.List()), s.m.ActiveTask()
	resp := request("POST", "/api/tasks", `{
		"description": "`+desc+`",
		"goal": "Verify credential handling against the lab target at http://127.0.0.1:9/v1 and record the outcome.",
		"credentials": `+credentials+`
	}`)
	var rows int
	if err := pg.QueryRow(`SELECT count(*) FROM tasks WHERE description = $1`, desc).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Fatalf("failed request persisted %d task row(s)", rows)
	}
	if n := len(s.m.List()); n != liveBefore {
		t.Fatalf("live task count changed from %d to %d", liveBefore, n)
	}
	if after := s.m.ActiveTask(); after != activeBefore {
		t.Fatalf("active task changed by a failed create: %v -> %v", activeBefore, after)
	}
	return resp
}

// An invalid credential (including input PostgreSQL would reject) is a 400 and
// is rejected before anything is created.
func TestCreateTaskInvalidCredentialLeavesNoTask(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	for name, creds := range map[string]string{
		"missing username": `[{"domain": "target.example.com", "username": "", "password": ""}]`,
		"NUL in password":  `[{"domain": "target.example.com", "username": "u", "password": "a\u0000b"}]`,
		"NUL in note":      `[{"domain": "target.example.com", "username": "u", "password": "p", "note": "a\u0000b"}]`,
		"oversized domain": `[{"domain": "` + strings.Repeat("a", 5000) + `", "username": "u", "password": "p"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			resp := createTaskLeavesNothing(t, s, request, "invalid credential orphan check", creds)
			if resp.Code != http.StatusBadRequest {
				t.Fatalf("want HTTP 400, got %d: %s", resp.Code, resp.Body.String())
			}
		})
	}
}

// A storage failure while saving a validated credential creates nothing (the
// credentials share the task's transaction) and the client gets a fixed message
// instead of the database error. The injected failure fires only for a sentinel
// domain, so it cannot affect other tests sharing the table.
func TestCreateTaskCredentialStorageFailureCreatesNothing(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()
	const sentinel = "fail-injection.invalid"
	if _, err := pg.Exec(`CREATE OR REPLACE FUNCTION test_server_fail_task_credentials() RETURNS trigger AS
		$$ BEGIN IF NEW.domain = '` + sentinel + `' THEN RAISE EXCEPTION 'storage-detail-leak-canary'; END IF; RETURN NEW; END $$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DROP TRIGGER IF EXISTS test_server_fail_task_credentials ON task_credentials`)
		_, _ = pg.Exec(`DROP FUNCTION IF EXISTS test_server_fail_task_credentials()`)
	})
	if _, err := pg.Exec(`CREATE TRIGGER test_server_fail_task_credentials BEFORE INSERT ON task_credentials
		FOR EACH ROW EXECUTE FUNCTION test_server_fail_task_credentials()`); err != nil {
		t.Fatal(err)
	}

	resp := createTaskLeavesNothing(t, s, request, "credential storage failure", `[
		{"domain": "target.example.com", "username": "alias@test", "password": "s3cret!"},
		{"domain": "`+sentinel+`", "username": "u", "password": "p"}]`)
	if resp.Code != http.StatusInternalServerError {
		t.Fatalf("storage failure must answer 500, got HTTP %d: %s", resp.Code, resp.Body.String())
	}
	if body := resp.Body.String(); strings.Contains(body, "canary") || strings.Contains(body, sentinel) || strings.Contains(body, "target.example.com") {
		t.Fatalf("response leaks storage detail: %s", body)
	}
}
