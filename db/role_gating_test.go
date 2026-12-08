package db

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// The session check and the legacy-token check read the same roles: global
// bindings of any source, once each, the most privileged first. A role bound to
// one company is not a global role, and a user without any, or without a row,
// has none.
func TestGlobalRoles(t *testing.T) {
	_, d := openScratch(t, "identity_global_roles")
	u := idProvision(t, d, "00u-ivy", OIDCClaims{PreferredUsername: "ivy"}, RoleApprover, RoleAdmin)
	var companyID int64
	if err := d.QueryRow(`INSERT INTO companies (name, nkey) VALUES ('Acme', 'acme-global-roles') RETURNING id`).Scan(&companyID); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO role_bindings (user_id, role, company_id, source) VALUES ($1, 'admin', NULL, 'local')`, // same role, second source
		`INSERT INTO role_bindings (user_id, role, company_id, source) VALUES ($1, 'operator', ` + fmt.Sprint(companyID) + `, 'local')`,
	} {
		if _, err := d.Exec(q, u.ID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.CreateSession("sess-ivy", u.ID, time.Now().Add(time.Hour), "ua", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	want := []string{RoleAdmin, RoleApprover}
	if got, err := d.GlobalRoles(u.ID); err != nil || !slices.Equal(got, want) {
		t.Errorf("GlobalRoles = %v, %v; want %v", got, err, want)
	}
	if s, err := d.GetSession("sess-ivy"); err != nil || s == nil || !slices.Equal(s.Roles, want) {
		t.Errorf("GetSession roles = %+v, %v; want %v", s, err, want)
	}

	// A change of bindings shows at the next read.
	if _, err := d.DropOIDCRoles(idIssuer, "00u-ivy"); err != nil {
		t.Fatal(err)
	}
	want = []string{RoleAdmin}
	if got, err := d.GlobalRoles(u.ID); err != nil || !slices.Equal(got, want) {
		t.Errorf("GlobalRoles after the provider roles went = %v, %v; want %v", got, err, want)
	}
	if _, err := d.Exec(`DELETE FROM role_bindings WHERE user_id=$1`, u.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := d.GlobalRoles(u.ID); err != nil || len(got) != 0 {
		t.Errorf("GlobalRoles without bindings = %v, %v; want none", got, err)
	}
	if got, err := d.GlobalRoles(u.ID + 1000); err != nil || len(got) != 0 {
		t.Errorf("GlobalRoles of no user = %v, %v; want none", got, err)
	}
}

// The role-gating migration gives only the ARTEX account the operator and
// approver roles, keeps what is already bound, and fills in what is missing
// when it runs again.
func TestLocalAccountRolesMigration(t *testing.T) {
	dsn, d := openScratch(t, "identity_local_roles")
	other := idProvision(t, d, "00u-jo", OIDCClaims{PreferredUsername: "jo"}, RoleApprover)
	artex := mustBreakGlass(t, d)
	idWantRoles(t, d, artex.ID, "admin/local", "operator/local", "approver/local")
	idWantRoles(t, d, other.ID, "approver/oidc")

	if _, err := d.Exec(`DELETE FROM role_bindings WHERE user_id=$1 AND role IN ('operator', 'approver')`, artex.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE role_bindings SET created_at = '2001-01-01' WHERE user_id=$1 AND role='admin'`, artex.ID); err != nil {
		t.Fatal(err)
	}
	d = rerunUsersMigration(t, d, dsn)
	idWantRoles(t, d, artex.ID, "admin/local", "operator/local", "approver/local")
	idWantRoles(t, d, other.ID, "approver/oidc")
	var kept int
	if err := d.QueryRow(`SELECT count(*) FROM role_bindings WHERE user_id=$1 AND role='admin' AND created_at = '2001-01-01'`, artex.ID).Scan(&kept); err != nil || kept != 1 {
		t.Errorf("the admin binding that was there = %d, %v; want it kept", kept, err)
	}
}
