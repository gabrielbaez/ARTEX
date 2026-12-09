package server

import (
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/server/perm"
)

// The routes a session needs and no role: a user the provider gave no role can
// still see who they are and sign out.
var wantSessionRoutes = []string{
	"POST /api/auth/logout",
	"GET /api/auth/me",
}

// The routes that record a human decision on something an agent waits for, or
// grant egress. They need the approver role, which admin does not imply.
// Moving a route out of this list is a downgrade: review it.
var wantApproverRoutes = []string{
	"POST /api/companies",
	"DELETE /api/companies/{id}",
	"POST /api/companies/{id}/scope",
	"POST /api/intercept/pending/batch-decide",
	"POST /api/intercept/pending/{id}/decide",
	"POST /api/tasks/{id}/retarget",
	"POST /api/tasks/{id}/scope",
}

// The routes that change global configuration or shared secrets, or read them.
// They need the admin role. Moving a route out of this list is a downgrade:
// review it.
var wantAdminRoutes = []string{
	"GET /api/admin/identity",
	"GET /api/admin/identity/audit",
	"PUT /api/admin/identity/draft",
	"DELETE /api/admin/identity/draft",
	"POST /api/admin/identity/draft/test",
	"POST /api/admin/identity/draft/test-login",
	"POST /api/admin/identity/activate",
	"GET /api/admin/users",
	"PATCH /api/admin/users/{id}",
	"POST /api/admin/users/{id}/revoke-sessions",
	"POST /api/agents",
	"DELETE /api/agents/{key}",
	"PATCH /api/agents/{key}",
	"PUT /api/agents/{key}/config",
	"PUT /api/agents/{key}/prompt",
	"POST /api/agents/{key}/prompt/reset",
	"POST /api/agents/{key}/triggers",
	"PUT /api/agents/{key}/visibility",
	"PUT /api/agents/{key}/wrapup",
	"POST /api/agents/{key}/wrapup/reset",
	"PUT /api/agents/{key}/wrapup/task-timeout",
	"POST /api/agents/{key}/wrapup/task-timeout/reset",
	"POST /api/asset-intercept/rules",
	"DELETE /api/asset-intercept/rules/{id}",
	"PUT /api/asset-intercept/rules/{id}",
	"POST /api/asset-intercept/rules/{id}/toggle",
	"GET /api/chat-bridges",
	"PUT /api/chat-bridges/{kind}",
	"POST /api/chat-bridges/{kind}/test",
	"PUT /api/conversations/{id}/owner",
	"POST /api/gc",
	"PUT /api/intercept/judge",
	"POST /api/intercept/pending/{id}/always-allow",
	"POST /api/intercept/rules",
	"DELETE /api/intercept/rules/{id}",
	"PUT /api/intercept/rules/{id}",
	"POST /api/intercept/rules/{id}/toggle",
	"PUT /api/intercept/tool-config",
	"GET /api/llm",
	"POST /api/llm",
	"POST /api/llm/models",
	"POST /api/llm/policy",
	"GET /api/llm/pool",
	"POST /api/llm/pool/reset",
	"GET /api/llm/profiles",
	"POST /api/llm/profiles",
	"POST /api/llm/profiles/active",
	"DELETE /api/llm/profiles/{id}",
	"DELETE /api/llm/records",
	"GET /api/llm/records",
	"GET /api/llm/records/tasks",
	"GET /api/llm/records/{id}",
	"GET /api/llm/retry-policy",
	"POST /api/llm/retry-policy",
	"POST /api/llm/test",
	"GET /api/logs",
	"GET /api/logs/history",
	"GET /api/logs/stream",
	"GET /api/mcp",
	"POST /api/mcp",
	"DELETE /api/mcp/{id}",
	"POST /api/mcp/{id}/refresh",
	"GET /api/mcp/{id}/tools",
	"GET /api/notify/channels",
	"POST /api/notify/channels",
	"DELETE /api/notify/channels/{id}",
	"PATCH /api/notify/channels/{id}",
	"POST /api/notify/channels/{id}/test",
	"GET /api/notify/deliveries",
	"POST /api/notify/deliveries/{id}/retry",
	"GET /api/notify/meta",
	"GET /api/proxy-pool",
	"POST /api/proxy-pool",
	"DELETE /api/proxy-pool/{id}",
	"PATCH /api/proxy-pool/{id}",
	"POST /api/proxy-pool/{id}/activate",
	"GET /api/settings",
	"PUT /api/settings",
	"POST /api/settings/global-proxy/test",
	"GET /api/settings/noise",
	"POST /api/settings/python/detect",
	"POST /api/settings/web-search/test",
	"POST /api/skills",
	"POST /api/skills/upload",
	"DELETE /api/skills/{name}",
	"POST /api/skills/{name}/dirs",
	"DELETE /api/skills/{name}/files/{file...}",
	"PUT /api/skills/{name}/files/{file...}",
	"PUT /api/skills/{name}/meta",
	"POST /api/sync/scopesentry/datasource",
	"GET /api/sync/scopesentry/projects",
	"GET /api/sync/scopesentry/status",
	"POST /api/sync/scopesentry/sync",
	"GET /api/sync/scopesentry/tasks",
	"PUT /api/target-gate/exemptions",
	"GET /api/tools",
	"POST /api/tools/custom",
	"POST /api/tools/custom/test",
	"DELETE /api/tools/custom/{key}",
	"PUT /api/tools/custom/{key}",
	"PUT /api/tools/{key}",
	"POST /api/tools/{key}/reset",
	"DELETE /api/traffic/all",
	"GET /api/traffic/hooks",
	"POST /api/traffic/hooks",
	"POST /api/traffic/hooks/dry-run",
	"DELETE /api/traffic/hooks/{id}",
	"PUT /api/traffic/hooks/{id}",
	"POST /api/traffic/hooks/{id}/rollback",
	"POST /api/traffic/hooks/{id}/toggle",
	"GET /api/traffic/hooks/{id}/versions",
	"POST /api/traffic/ingest",
	"GET /api/traffic/rewrite-rules",
	"POST /api/traffic/rewrite-rules",
	"DELETE /api/traffic/rewrite-rules/{id}",
	"PUT /api/traffic/rewrite-rules/{id}",
	"POST /api/traffic/rewrite-rules/{id}/toggle",
	"DELETE /api/triggers/{id}",
	"PATCH /api/triggers/{id}",
	"POST /api/visibility/skill/toggle",
	"POST /api/visibility/toggle",
}

// The permission of every route is what the reviewed lists above say: each
// route of a list has that permission and no other route does, so a route that
// gets a weaker permission, or a new route that gets a stronger one nobody
// listed, fails here and shows up in review. Every other route is
// Authenticated or Public (wantPublicRoutes); no route has a permission the
// registry does not know, and anything under /api/admin/ needs the admin role.
func TestRoutePermissionsMatchReviewedLists(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	got := map[perm.Perm][]string{}
	for pattern, p := range s.apiRoutes().perms {
		got[p] = append(got[p], pattern)
		if strings.HasSuffix(pattern, " /api/active") {
			t.Errorf("%s is registered: there is no server-side active task any more", pattern)
		}
		if _, path, _ := strings.Cut(pattern, " "); strings.HasPrefix(path, "/api/admin/") && p != perm.Admin {
			t.Errorf("%s is under /api/admin/ and has permission %v, want admin", pattern, p)
		}
	}
	for _, c := range []struct {
		p    perm.Perm
		want []string
	}{
		{perm.Public, wantPublicRoutes},
		{perm.Session, wantSessionRoutes},
		{perm.Approver, wantApproverRoutes},
		{perm.Admin, wantAdminRoutes},
	} {
		have, want := slices.Clone(got[c.p]), slices.Clone(c.want)
		slices.Sort(have)
		slices.Sort(want)
		if !slices.Equal(have, want) {
			t.Errorf("%v routes differ from the reviewed list: unlisted %v, missing %v", c.p, diff(have, want), diff(want, have))
		}
		delete(got, c.p)
	}
	for p, patterns := range got {
		if p != perm.Authenticated {
			t.Errorf("routes %v have permission %v, which no test knows", patterns, p)
		}
	}
	if n := len(got[perm.Authenticated]); n < 100 {
		t.Errorf("only %d authenticated routes; the route table looks incomplete", n)
	}
}

// diff returns the elements of a that are not in b.
func diff(a, b []string) []string {
	var out []string
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}
