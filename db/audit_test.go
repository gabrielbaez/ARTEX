package db

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func auditMustAppend(t *testing.T, d *DB, e AuditEvent) {
	t.Helper()
	if err := d.AppendAudit(e); err != nil {
		t.Fatalf("AppendAudit(%s): %v", e.Event, err)
	}
}

// auditIDs lists the ids of events, in the order given.
func auditIDs(events []AuditEvent) []int64 {
	out := []int64{}
	for _, e := range events {
		out = append(out, e.ID)
	}
	return out
}

func auditRestrictViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23001"
}

// Events are listed newest first, with the time the database gave them, the
// fields as written and the detail back; a page is cut by the keyset cursor,
// the limit is clamped to 1..AuditListMax, and an event name filters exactly.
func TestAuditAppendAndList(t *testing.T) {
	_, d := openScratch(t, "audit_list")
	artex := mustBreakGlass(t, d)
	before := time.Now().Add(-time.Minute)

	auditMustAppend(t, d, AuditEvent{Event: "auth.login", Outcome: AuditSuccess, ActorUserID: &artex.ID, SubjectUserID: &artex.ID,
		ClientIP: "203.0.113.9", Detail: map[string]any{"n": 1, "ok": true}})
	for i := range 5 {
		auditMustAppend(t, d, AuditEvent{Event: "user.disabled", Outcome: AuditFailure, Reason: "self", Detail: map[string]any{"i": i}})
	}
	all, err := d.ListAudit(0, 100, "")
	if err != nil || len(all) != 6 {
		t.Fatalf("ListAudit = %d events, %v; want 6", len(all), err)
	}
	for i := 1; i < len(all); i++ {
		if all[i].ID >= all[i-1].ID {
			t.Fatalf("ids %v are not newest first", auditIDs(all))
		}
	}
	oldest := all[5]
	if oldest.Event != "auth.login" || oldest.Outcome != AuditSuccess || oldest.ClientIP != "203.0.113.9" || oldest.Reason != "" ||
		oldest.ActorUserID == nil || *oldest.ActorUserID != artex.ID || oldest.ActorUsername != "ARTEX" ||
		oldest.SubjectUserID == nil || oldest.SubjectUsername != "ARTEX" {
		t.Errorf("first event = %+v", oldest)
	}
	if oldest.Detail["ok"] != true || oldest.Detail["n"] != float64(1) {
		t.Errorf("detail = %v, want what was written", oldest.Detail)
	}
	if oldest.At.Before(before) || oldest.At.After(time.Now().Add(time.Minute)) || oldest.At.Location() != time.UTC {
		t.Errorf("at = %v (%v), want the database's time in UTC", oldest.At, oldest.At.Location())
	}

	// Pages of two, following the cursor, end after the last event.
	var paged []int64
	cursor := int64(0)
	for range 5 {
		page, err := d.ListAudit(cursor, 2, "")
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		paged = append(paged, auditIDs(page)...)
		cursor = page[len(page)-1].ID
	}
	if !slices.Equal(paged, auditIDs(all)) {
		t.Errorf("pages gave %v, want %v", paged, auditIDs(all))
	}

	// The limit is clamped, never an error.
	if got, err := d.ListAudit(0, 0, ""); err != nil || len(got) != 1 {
		t.Errorf("limit 0 = %d events, %v; want 1", len(got), err)
	}
	if got, err := d.ListAudit(0, -5, ""); err != nil || len(got) != 1 {
		t.Errorf("limit -5 = %d events, %v; want 1", len(got), err)
	}
	for range AuditListMax + 10 {
		auditMustAppend(t, d, AuditEvent{Event: "bulk", Outcome: AuditSuccess})
	}
	if got, err := d.ListAudit(0, 100000, ""); err != nil || len(got) != AuditListMax {
		t.Errorf("limit 100000 = %d events, %v; want %d", len(got), err, AuditListMax)
	}

	// An event filter is exact: a prefix or another case matches nothing.
	if got, err := d.ListAudit(0, 100, "user.disabled"); err != nil || len(got) != 5 {
		t.Errorf("filter user.disabled = %d events, %v; want 5", len(got), err)
	}
	for _, name := range []string{"user", "USER.DISABLED", "user.disabled%"} {
		if got, err := d.ListAudit(0, 100, name); err != nil || len(got) != 0 {
			t.Errorf("filter %q = %d events, %v; want none", name, len(got), err)
		}
	}
}

// Text that came from a client is cleaned and cut, an oversized detail never
// loses the event, and an event without a name or with an unknown outcome is
// refused.
func TestAuditSanitisesAndCaps(t *testing.T) {
	_, d := openScratch(t, "audit_clean")
	typed := "ad‮min\x00\n" + strings.Repeat("x", 200)
	auditMustAppend(t, d, AuditEvent{Event: "auth.login", Outcome: AuditFailure, SubjectUsername: typed,
		ClientIP: "198.51.100.1\r\nX-Evil: 1", Reason: "bad_credentials"})
	big := map[string]any{} // text values are cut to 256 characters, so it takes many of them
	for i := range 40 {
		big[fmt.Sprintf("k%d", i)] = strings.Repeat("y", 256)
	}
	auditMustAppend(t, d, AuditEvent{Event: "big", Outcome: AuditSuccess, Detail: big})
	auditMustAppend(t, d, AuditEvent{Event: "nodetail", Outcome: AuditSuccess})

	got, err := d.ListAudit(0, 10, "")
	if err != nil || len(got) != 3 {
		t.Fatalf("ListAudit = %d, %v", len(got), err)
	}
	login, noDetail, bigEv := got[2], got[0], got[1]
	if want := "admin" + strings.Repeat("x", 59); login.SubjectUsername != want {
		t.Errorf("typed username = %q, want it cleaned and cut to 64 characters (%q)", login.SubjectUsername, want)
	}
	if login.SubjectUserID != nil || login.ActorUserID != nil {
		t.Errorf("a typed name of no user got user ids %v %v", login.SubjectUserID, login.ActorUserID)
	}
	if login.ClientIP != "198.51.100.1X-Evil: 1" {
		t.Errorf("client ip = %q, want one plain line without control characters", login.ClientIP)
	}
	if len(bigEv.Detail) != 1 || bigEv.Detail["truncated"] != true {
		t.Errorf("oversized detail = %v, want {truncated: true}", bigEv.Detail)
	}
	if noDetail.Detail == nil || len(noDetail.Detail) != 0 {
		t.Errorf("no detail = %#v, want an empty object", noDetail.Detail)
	}

	if err := d.AppendAudit(AuditEvent{Event: " \t", Outcome: AuditSuccess}); err == nil {
		t.Error("an event without a name was written")
	}
	if err := d.AppendAudit(AuditEvent{Event: "x", Outcome: "maybe"}); err == nil {
		t.Error("an unknown outcome was written")
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM identity_audit_log`).Scan(&n); err != nil || n != 3 {
		t.Errorf("%d rows after two refused events, want 3 (%v)", n, err)
	}
}

// The text in the detail is cleaned as one plain line and cut, as the
// usernames are: an IdP supplies it (a name, an email), so it is not trusted.
// Values that are not text are stored as given.
func TestAuditCleansDetailText(t *testing.T) {
	_, d := openScratch(t, "audit_detail")
	auditMustAppend(t, d, AuditEvent{Event: "detail", Outcome: AuditSuccess, Detail: map[string]any{
		"idp_name":  "Eve\r\n\x1b[31mred‮",
		"idp_email": strings.Repeat("e", 300),
		"bad\nkey":  "v",
		"count":     float64(3),
		"ok":        true,
	}})
	got, err := d.ListAudit(0, 1, "detail")
	if err != nil || len(got) != 1 {
		t.Fatalf("ListAudit = %d, %v", len(got), err)
	}
	dt := got[0].Detail
	if dt["idp_name"] != "Eve[31mred" {
		t.Errorf("idp_name = %q, want the control characters removed", dt["idp_name"])
	}
	if email, _ := dt["idp_email"].(string); len([]rune(email)) != 256 {
		t.Errorf("idp_email has %d characters, want 256", len([]rune(email)))
	}
	if dt["badkey"] != "v" || dt["count"] != float64(3) || dt["ok"] != true || len(dt) != 5 {
		t.Errorf("detail = %v, want the key cleaned and other values as given", dt)
	}
}

// A user id without a name takes the user's current name as the snapshot, and
// an id of no user is stored as NULL instead of failing the event.
func TestAuditSnapshotsFromUserIDs(t *testing.T) {
	_, d := openScratch(t, "audit_snap")
	u, err := d.CreateUser(NewUser{Username: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	ghost := int64(987654321)
	auditMustAppend(t, d, AuditEvent{Event: "e", Outcome: AuditSuccess, ActorUserID: &u.ID, SubjectUserID: &ghost, SubjectUsername: "kept"})
	got, err := d.ListAudit(0, 1, "")
	if err != nil || len(got) != 1 {
		t.Fatal(got, err)
	}
	e := got[0]
	if e.ActorUsername != "alice" || e.ActorUserID == nil || *e.ActorUserID != u.ID {
		t.Errorf("actor = %v %q, want alice", e.ActorUserID, e.ActorUsername)
	}
	if e.SubjectUserID != nil || e.SubjectUsername != "kept" {
		t.Errorf("subject = %v %q, want no id and the name given", e.SubjectUserID, e.SubjectUsername)
	}
}

// The table is append-only in the database: DELETE and every UPDATE fail,
// except the one a deleted user causes, which only nulls the user ids.
func TestAuditLogIsAppendOnly(t *testing.T) {
	_, d := openScratch(t, "audit_trigger")
	a, err := d.CreateUser(NewUser{Username: "actor"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.CreateUser(NewUser{Username: "subject"})
	if err != nil {
		t.Fatal(err)
	}
	auditMustAppend(t, d, AuditEvent{Event: "user.disabled", Outcome: AuditSuccess, ActorUserID: &a.ID, SubjectUserID: &b.ID,
		Reason: "r", Detail: map[string]any{"k": "v"}})
	var id int64
	if err := d.QueryRow(`SELECT id FROM identity_audit_log`).Scan(&id); err != nil {
		t.Fatal(err)
	}

	for name, query := range map[string]string{
		"delete":                       `DELETE FROM identity_audit_log WHERE id=$1`,
		"update the event":             `UPDATE identity_audit_log SET event='other' WHERE id=$1`,
		"update the outcome":           `UPDATE identity_audit_log SET outcome='failure' WHERE id=$1`,
		"update the time":              `UPDATE identity_audit_log SET at=now() WHERE id=$1`,
		"update a snapshot":            `UPDATE identity_audit_log SET actor_username='someone else' WHERE id=$1`,
		"update the detail":            `UPDATE identity_audit_log SET detail='{}' WHERE id=$1`,
		"update the reason":            `UPDATE identity_audit_log SET reason='' WHERE id=$1`,
		"swap the actor":               `UPDATE identity_audit_log SET actor_user_id=subject_user_id WHERE id=$1`,
		"null the actor and edit":      `UPDATE identity_audit_log SET actor_user_id=NULL, event='x' WHERE id=$1`,
		"a no-op update":               `UPDATE identity_audit_log SET event=event WHERE id=$1`,
		"null a user that exists":      `UPDATE identity_audit_log SET actor_user_id=NULL WHERE id=$1`,
		"null the subject that exists": `UPDATE identity_audit_log SET subject_user_id=NULL WHERE id=$1`,
		"truncate":                     `TRUNCATE identity_audit_log`,
	} {
		args := []any{id}
		if strings.HasPrefix(query, "TRUNCATE") {
			args = nil
		}
		if _, err := d.Exec(query, args...); !auditRestrictViolation(err) {
			t.Errorf("%s: err = %v, want the append-only refusal", name, err)
		}
	}
	var event, actor string
	var actorID *int64
	if err := d.QueryRow(`SELECT event, actor_username, actor_user_id FROM identity_audit_log WHERE id=$1`, id).Scan(&event, &actor, &actorID); err != nil {
		t.Fatal(err)
	}
	if event != "user.disabled" || actor != "actor" || actorID == nil || *actorID != a.ID {
		t.Fatalf("row after the refused statements = %q %q %v, want it unchanged", event, actor, actorID)
	}

	// Deleting a user is an UPDATE of the row (ON DELETE SET NULL) that passes,
	// and the snapshots keep the row readable.
	if _, err := d.Exec(`DELETE FROM users WHERE id=$1`, a.ID); err != nil {
		t.Fatalf("deleting the actor: %v", err)
	}
	if _, err := d.Exec(`DELETE FROM users WHERE id=$1`, b.ID); err != nil {
		t.Fatalf("deleting the subject: %v", err)
	}
	got, err := d.ListAudit(0, 10, "")
	if err != nil || len(got) != 1 {
		t.Fatalf("ListAudit after deleting both users = %d, %v; want the row kept", len(got), err)
	}
	e := got[0]
	if e.ActorUserID != nil || e.SubjectUserID != nil || e.ActorUsername != "actor" || e.SubjectUsername != "subject" ||
		e.Event != "user.disabled" || e.Reason != "r" || e.Detail["k"] != "v" {
		t.Errorf("row after its users were deleted = %+v, want ids NULL and everything else as written", e)
	}
	if _, err := d.Exec(`DELETE FROM identity_audit_log`); !auditRestrictViolation(err) {
		t.Errorf("deleting the rows: err = %v, want the append-only refusal", err)
	}

	// A user who is both actor and subject (a sign-in) can be deleted too.
	c, err := d.CreateUser(NewUser{Username: "both"})
	if err != nil {
		t.Fatal(err)
	}
	auditMustAppend(t, d, AuditEvent{Event: "auth.login", Outcome: AuditSuccess, ActorUserID: &c.ID, SubjectUserID: &c.ID})
	if _, err := d.Exec(`DELETE FROM users WHERE id=$1`, c.ID); err != nil {
		t.Fatalf("deleting a user who is actor and subject: %v", err)
	}
	if n := countAudit(t, d, "auth.login"); n != 1 {
		t.Errorf("%d auth.login rows after deleting its user, want 1", n)
	}
}

func countAudit(t *testing.T, d *DB, event string) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM identity_audit_log WHERE event=$1 AND actor_user_id IS NULL AND subject_user_id IS NULL`, event).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Running 9003 again over its tables keeps the rows and the trigger.
func TestAuditMigrationRunsAgain(t *testing.T) {
	dsn, d := openScratch(t, "audit_rerun")
	auditMustAppend(t, d, AuditEvent{Event: "kept", Outcome: AuditSuccess})
	d = rerunUsersMigration(t, d, dsn)
	if got, err := d.ListAudit(0, 10, ""); err != nil || len(got) != 1 || got[0].Event != "kept" {
		t.Fatalf("ListAudit after the rerun = %+v, %v; want the row", got, err)
	}
	if _, err := d.Exec(`UPDATE identity_audit_log SET event='x'`); !auditRestrictViolation(err) {
		t.Errorf("update after the rerun: err = %v, want the append-only refusal", err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM pg_trigger WHERE tgrelid='identity_audit_log'::regclass AND NOT tgisinternal`).Scan(&n); err != nil || n != 2 {
		t.Errorf("%d triggers on the table, %v; want 2 (rows, truncate)", n, err)
	}
}

// AppendAuditTx commits and rolls back with its transaction.
func TestAppendAuditTx(t *testing.T) {
	_, d := openScratch(t, "audit_tx")
	count := func() int {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM identity_audit_log`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, commit := range []bool{false, true} {
		tx, err := d.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if err := d.AppendAuditTx(tx, AuditEvent{Event: "tx", Outcome: AuditSuccess}); err != nil {
			t.Fatal(err)
		}
		if commit {
			err = tx.Commit()
		} else {
			err = tx.Rollback()
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := count(); n != 1 {
		t.Errorf("%d rows after one rollback and one commit, want 1", n)
	}
}

// The admin list reads users, roles, status and live sessions in one query;
// EnableUser undoes DisableUser without bringing the sessions back.
func TestListUsersAdminAndEnable(t *testing.T) {
	_, d := openScratch(t, "audit_users")
	artex := mustBreakGlass(t, d)
	alice, err := d.CreateUser(NewUser{Username: "alice", DisplayName: "Alice A", Email: new("alice@example.com")})
	if err != nil {
		t.Fatal(err)
	}
	bob := idProvision(t, d, "sub-bob", OIDCClaims{PreferredUsername: "bob"}, RoleOperator, RoleApprover)
	exp := time.Now().Add(time.Hour)
	for i := range 2 {
		if _, err := d.CreateSession(fmt.Sprintf("alice-%d", i), alice.ID, exp, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.CreateSession("alice-old", alice.ID, exp, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RevokeSession("alice-old"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO user_sessions (id, user_id, expires_at) VALUES ('alice-expired', $1, now() - interval '1 minute')`, alice.ID); err != nil {
		t.Fatal(err)
	}

	list := func() map[string]AdminUser {
		t.Helper()
		users, err := d.ListUsersAdmin()
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]AdminUser{}
		for _, u := range users {
			out[u.Username] = u
		}
		return out
	}
	got := list()
	if len(got) != 3 {
		t.Fatalf("%d users, want 3: %+v", len(got), got)
	}
	if a := got["ARTEX"]; a.ID != artex.ID || a.Source != "local" || !a.BreakGlass || a.Disabled || a.ActiveSessions != 0 ||
		!slices.Equal(a.Roles, []string{"admin", "operator", "approver"}) {
		t.Errorf("ARTEX = %+v", a)
	}
	if a := got["alice"]; a.Source != "local" || a.DisplayName != "Alice A" || a.Email == nil || *a.Email != "alice@example.com" ||
		a.BreakGlass || a.Disabled || a.ActiveSessions != 2 || a.Roles == nil || len(a.Roles) != 0 {
		t.Errorf("alice = %+v, want a local user with no role and 2 live sessions", a)
	}
	if b := got["bob"]; b.Source != "oidc" || b.ID != bob.ID || b.LastLoginAt == nil || !slices.Equal(b.Roles, []string{"operator", "approver"}) {
		t.Errorf("bob = %+v", b)
	}

	if ok, err := d.DisableUser(alice.ID); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if a := list()["alice"]; !a.Disabled || a.ActiveSessions != 0 {
		t.Errorf("disabled alice = %+v, want disabled with no live session", a)
	}
	if ok, err := d.EnableUser(alice.ID); !ok || err != nil {
		t.Fatalf("EnableUser = %v, %v", ok, err)
	}
	if a := list()["alice"]; a.Disabled || a.ActiveSessions != 0 {
		t.Errorf("enabled alice = %+v, want enabled and still without sessions", a)
	}
	if ok, err := d.EnableUser(alice.ID); !ok || err != nil {
		t.Errorf("enabling an enabled user = %v, %v; want ok", ok, err)
	}
	if ok, err := d.EnableUser(987654321); ok || err != nil {
		t.Errorf("EnableUser(unknown) = %v, %v; want false, nil", ok, err)
	}
}

// DisableUser keeps one enabled admin: the last enabled user with the global
// admin role (from any source) is refused, other users are not, and two admins
// disabling each other at the same moment cannot both succeed.
func TestDisableUserKeepsAnAdmin(t *testing.T) {
	_, d := openScratch(t, "disable_last_admin")
	artex, err := d.GetUserByUsername("ARTEX")
	if err != nil || artex == nil {
		t.Fatalf("ARTEX: %+v, %v", artex, err)
	}
	mk := func(name, source, role, bindingSource string) *User {
		t.Helper()
		u, err := d.CreateUser(NewUser{Username: name, Source: source})
		if err != nil {
			t.Fatal(err)
		}
		if role != "" {
			if _, err := d.Exec(`INSERT INTO role_bindings (user_id, role, source) VALUES ($1, $2, $3)`, u.ID, role, bindingSource); err != nil {
				t.Fatal(err)
			}
		}
		return u
	}
	a, b := mk("admin-a", UserSourceLocal, RoleAdmin, "local"), mk("admin-b", "oidc", RoleAdmin, "oidc")
	op := mk("operator", UserSourceLocal, RoleOperator, "local")
	disable := func(u *User) error {
		t.Helper()
		_, err := d.DisableUser(u.ID)
		return err
	}
	if err := disable(op); err != nil {
		t.Fatalf("disabling an operator: %v", err)
	}
	if err := disable(a); err != nil {
		t.Fatalf("disabling an admin of three: %v", err)
	}
	// ARTEX is the last break-glass account and, with admin-b, one of two admins.
	if err := disable(artex); !errors.Is(err, ErrLastBreakGlass) {
		t.Fatalf("disabling the last break-glass admin: %v, want ErrLastBreakGlass", err)
	}
	if _, err := d.Exec(`UPDATE users SET is_break_glass=FALSE WHERE id=$1`, artex.ID); err != nil {
		t.Fatal(err)
	}
	if err := disable(b); err != nil {
		t.Fatalf("disabling an admin of two: %v", err)
	}
	if err := disable(artex); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("disabling the last admin: %v, want ErrLastAdmin", err)
	}
	if u, err := d.GetUserByID(artex.ID); err != nil || u == nil || u.DisabledAt != nil {
		t.Errorf("the last admin after the refusal = %+v, %v; want it enabled", u, err)
	}
	// A user that is no admin is disabled whoever is left; a missing one is not found.
	if ok, err := d.DisableUser(987654321); ok || err != nil {
		t.Errorf("DisableUser of a missing user = %v, %v", ok, err)
	}

	// Two admins race to disable each other: one wins, the other is refused.
	if ok, err := d.EnableUser(a.ID); !ok || err != nil {
		t.Fatal(ok, err)
	}
	for round := range 10 {
		errs := make([]error, 2)
		var wg sync.WaitGroup
		for i, u := range []*User{a, artex} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, errs[i] = d.DisableUser(u.ID)
			}()
		}
		wg.Wait()
		if (errs[0] == nil) == (errs[1] == nil) || (errs[0] != nil && !errors.Is(errs[0], ErrLastAdmin)) || (errs[1] != nil && !errors.Is(errs[1], ErrLastAdmin)) {
			t.Fatalf("round %d: errors %v and %v, want one success and one ErrLastAdmin", round, errs[0], errs[1])
		}
		var enabled int
		if err := d.QueryRow(`SELECT count(*) FROM users WHERE id IN ($1, $2) AND disabled_at IS NULL`, a.ID, artex.ID).Scan(&enabled); err != nil || enabled != 1 {
			t.Fatalf("round %d: %d of the two admins enabled (%v), want 1", round, enabled, err)
		}
		if _, err := d.Exec(`UPDATE users SET disabled_at=NULL WHERE id IN ($1, $2)`, a.ID, artex.ID); err != nil {
			t.Fatal(err)
		}
	}
}
