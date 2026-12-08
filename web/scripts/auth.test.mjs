import ts from "typescript";

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { sep } from "node:path";
import { test } from "node:test";
import vm from "node:vm";

const output = ts.transpileModule(readFileSync(new URL("../src/lib/auth.ts", import.meta.url), "utf8"), {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText;

test("HTTPS marks the session cookie Secure while local HTTP remains usable", () => {
  for (const protocol of ["https:", "http:"]) {
    const storage = new Map();
    const document = { cookie: "" };
    const exports = {};
    vm.runInNewContext(output, {
      exports,
      document,
      window: { location: { protocol } },
      localStorage: { setItem: (k, v) => storage.set(k, v) },
    });
    exports.auth.setToken("synthetic-session");
    assert.equal(storage.get("artex_token"), "synthetic-session");
    assert.equal(document.cookie.includes("; Secure"), protocol === "https:");
    assert.ok(document.cookie.includes("SameSite=Lax"));
  }
});

test("the route-guard cookie is a marker and never carries the session token", () => {
  const storage = new Map();
  const document = { cookie: "" };
  const exports = {};
  vm.runInNewContext(output, {
    exports,
    document,
    window: { location: { protocol: "https:" } },
    localStorage: { setItem: (k, v) => storage.set(k, v) },
  });
  exports.auth.setToken("synthetic.session.token");
  assert.equal(storage.get("artex_token"), "synthetic.session.token");
  assert.ok(document.cookie.startsWith("artex_token=1;"), document.cookie);
  assert.ok(!document.cookie.includes("synthetic"), document.cookie);
});

// --- one 401 / 403 handler for every API call (src/lib/api-fetch.ts) ---

const transpile = (file) =>
  ts.transpileModule(readFileSync(new URL(file, import.meta.url), "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
const sources = {
  "@/lib/auth": output,
  sidebar: transpile("../src/navigation/sidebar/sidebar-items.ts"),
  "@/lib/api-fetch": transpile("../src/lib/api-fetch.ts"),
  "@/lib/api": transpile("../src/lib/api.ts"),
};

// browser loads the API client against a fake browser with a stored session.
// respond(url, init) returns { status, body } for each request.
function browser(respond, protocol = "https:", hash = "") {
  const storage = new Map([["artex_token", "synthetic-session"]]);
  const replaced = [];
  const window = {
    location: { protocol, href: "/tasks", hash, pathname: "/login/", search: "" },
    history: { replaceState: (...args) => replaced.push(args) },
  };
  const document = { cookie: "artex_token=1" };
  const requests = [];
  const sseCalls = [];
  const loaded = {};
  const load = (name) => {
    if (!loaded[name]) {
      loaded[name] = {};
      vm.runInNewContext(sources[name], {
        exports: loaded[name],
        require,
        window,
        // Empty base keeps sseUrl same-origin; the test checks the constructor arguments.
        process: { env: { NEXT_PUBLIC_SSE_BASE: "" } },
        document,
        FormData,
        URLSearchParams,
        localStorage: {
          getItem: (k) => storage.get(k) ?? null,
          setItem: (k, v) => storage.set(k, v),
          removeItem: (k) => storage.delete(k),
        },
        fetch: async (url, init) => {
          requests.push({ url, init });
          const { status, body = "" } = respond(url, init);
          return {
            status,
            ok: status >= 200 && status < 300,
            json: async () => JSON.parse(body),
            text: async () => body,
            blob: async () => body,
            headers: { get: () => null },
          };
        },
      });
    }
    return loaded[name];
  };
  function require(name) {
    if (name in sources) return load(name);
    if (name === "@/i18n") return { t: (key, vars) => key.replace(/\{(\w+)\}/g, (_, k) => String(vars?.[k])) };
    if (name === "lucide-react") return new Proxy({}, { get: (_t, icon) => String(icon) });
    if (name === "@/lib/mock/enabled") return { MOCK: false };
    if (name === "@/lib/mock/handler") return { mockHandle: () => assert.fail("unexpected mock request") };
    if (name === "@/lib/sse")
      return {
        SSEStream: class {
          constructor(...args) {
            sseCalls.push(args);
          }
        },
      };
    throw new Error(`Unexpected import: ${name}`);
  }
  return {
    ...load("@/lib/auth"),
    ...load("@/lib/api-fetch"),
    ...load("@/lib/api"),
    ...load("sidebar"),
    sseCalls,
    storage,
    window,
    document,
    requests,
    replaced,
  };
}

test("clearSession drops the token and the cookie and goes to /login", () => {
  for (const protocol of ["https:", "http:"]) {
    const b = browser(() => assert.fail("no request expected"), protocol);
    b.clearSession();
    assert.equal(b.storage.has("artex_token"), false);
    assert.ok(b.document.cookie.startsWith("artex_token=;"), b.document.cookie);
    assert.ok(b.document.cookie.includes("max-age=0"));
    assert.ok(b.document.cookie.includes("SameSite=Lax"));
    assert.equal(b.document.cookie.includes("; Secure"), protocol === "https:");
    assert.equal(b.window.location.href, "/login");
  }
});

test("apiFetch sends the bearer token and keeps the caller's headers", async () => {
  const b = browser(() => ({ status: 200, body: "{}" }));
  const r = await b.apiFetch("/intercept/tool-config", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
  });
  assert.equal(r.status, 200);
  assert.equal(b.requests[0].url, "/api/intercept/tool-config");
  assert.equal(b.requests[0].init.method, "PUT");
  assert.equal(b.requests[0].init.headers.Authorization, "Bearer synthetic-session");
  assert.equal(b.requests[0].init.headers["Content-Type"], "application/json");
  assert.equal(b.window.location.href, "/tasks");
});

test("apiFetch keeps credentials same-origin and refuses redirects, even if the caller asks otherwise", async () => {
  const b = browser(() => ({ status: 200, body: "{}" }));
  await b.apiFetch("/tasks", { credentials: "include", redirect: "follow" });
  assert.equal(b.requests[0].init.credentials, "same-origin");
  assert.equal(b.requests[0].init.redirect, "error");
});

test("clearToken expires the cookie with the attributes setToken writes", () => {
  for (const protocol of ["https:", "http:"]) {
    const b = browser(() => assert.fail("no request expected"), protocol);
    b.auth.clearToken();
    assert.equal(b.storage.has("artex_token"), false);
    assert.ok(b.document.cookie.startsWith("artex_token=;"), b.document.cookie);
    assert.ok(b.document.cookie.includes("max-age=0"));
    assert.ok(b.document.cookie.includes("path=/"));
    assert.ok(b.document.cookie.includes("SameSite=Lax"));
    assert.equal(b.document.cookie.includes("; Secure"), protocol === "https:");
    assert.equal(b.window.location.href, "/tasks");
  }
});

test("the current user comes from GET /api/auth/me with the bearer token, not from the token", async () => {
  const me = {
    id: 7,
    username: "alice",
    display_name: "Alice A.",
    email: null,
    source: "local",
    is_break_glass: false,
    roles: [{ role: "operator", company_id: null, source: "oidc" }],
  };
  const b = browser(() => ({ status: 200, body: JSON.stringify(me) }));
  // The stored token says nothing a client could read as a name, and auth no longer decodes it.
  assert.equal(b.auth.getCurrentUser, undefined);
  assert.deepEqual(await b.api.me(), me);
  assert.equal(b.requests.length, 1);
  assert.equal(b.requests[0].url, "/api/auth/me");
  assert.equal((b.requests[0].init?.method ?? "GET").toUpperCase(), "GET");
  assert.equal(b.requests[0].init.headers.Authorization, "Bearer synthetic-session");
  assert.equal(b.requests[0].init.credentials, "same-origin");
  assert.equal(b.requests[0].init.redirect, "error");
});

// http() and every API call that used to call fetch itself.
const callers = {
  "http()": (b) => b.http("/tasks"),
  workspaceUpload: (b) => b.api.workspaceUpload("dir", []),
  workspaceDownload: (b) => b.api.workspaceDownload("a.txt"),
  exportFindings: (b) => b.api.exportFindings({ format: "csv", scope: "all" }),
  downloadFindingTrafficBody: (b) => b.api.downloadFindingTrafficBody("1", "2", "request"),
  trafficBlob: (b) => b.api.trafficBlob("abc"),
  trafficExportHAR: (b) => b.api.trafficExportHAR(),
  report: (b) => b.api.report(),
  chatUpload: (b) => b.api.chatUpload("task", "1", []),
  uploadSkill: (b) => b.api.uploadSkill({ name: "s.zip" }),
  changePassword: (b) => b.api.changePassword("old", "new"),
  me: (b) => b.api.me(),
  interceptGetToolConfig: (b) => b.api.interceptGetToolConfig(),
  interceptSetToolConfig: (b) => b.api.interceptSetToolConfig([]),
};

for (const [name, call] of Object.entries(callers)) {
  test(`${name}: a 401 clears the session and redirects to /login`, async () => {
    const b = browser(() => ({ status: 401, body: '{"error":"token is invalid or expired"}' }));
    await assert.rejects(call(b), /^Error: Unauthorized$/);
    assert.equal(b.requests.length, 1);
    assert.ok(b.requests[0].url.startsWith("/api/"), b.requests[0].url);
    assert.equal(b.requests[0].init.headers.Authorization, "Bearer synthetic-session");
    assert.equal(b.storage.has("artex_token"), false);
    assert.ok(b.document.cookie.includes("max-age=0"), b.document.cookie);
    assert.equal(b.window.location.href, "/login");
  });

  test(`${name}: a 403 throws ForbiddenError and keeps the session`, async () => {
    const b = browser(() => ({ status: 403, body: '{"error":"Forbidden"}' }));
    const err = await call(b).then(
      () => assert.fail("expected a rejection"),
      (e) => e,
    );
    assert.ok(err instanceof b.ForbiddenError, String(err));
    assert.ok(err instanceof b.ApiError);
    assert.equal(err.status, 403);
    // The server's fixed refusal reads the same on every screen.
    assert.equal(err.message, "You don't have permission");
    assert.equal(b.storage.get("artex_token"), "synthetic-session");
    assert.equal(b.window.location.href, "/tasks");
  });
}

test("orIfForbidden answers a refused read with the fallback and passes every other failure on", async () => {
  const forbidden = browser(() => ({ status: 403, body: '{"error":"Forbidden"}' }));
  assert.deepEqual(await forbidden.orIfForbidden(forbidden.api.settings(), null), null);
  assert.equal(forbidden.storage.get("artex_token"), "synthetic-session");
  assert.equal(forbidden.window.location.href, "/tasks");

  const broken = browser(() => ({ status: 500, body: '{"error":"boom"}' }));
  await assert.rejects(broken.orIfForbidden(broken.api.settings(), null), /boom/);

  // A 401 is not a refusal: the session ends as it always does.
  const expired = browser(() => ({ status: 401, body: "" }));
  await assert.rejects(expired.orIfForbidden(expired.api.settings(), null), /^Error: Unauthorized$/);
  assert.equal(expired.window.location.href, "/login");
});

test("hasRole reads only global bindings and never lets admin stand in for approver", () => {
  const b = browser(() => ({ status: 200, body: "{}" }));
  const user = (...roles) => ({ roles: roles.map(([role, company_id]) => ({ role, company_id, source: "oidc" })) });
  assert.equal(b.hasRole(null, "admin"), false);
  assert.equal(b.hasRole({}, "admin"), false);
  assert.equal(b.hasRole(user(), "operator"), false);
  assert.equal(b.hasRole(user(["admin", null]), "admin"), true);
  assert.equal(b.hasRole(user(["admin", null]), "approver"), false);
  assert.equal(b.hasRole(user(["admin", null], ["approver", null]), "approver"), true);
  // A company-scoped binding grants nothing yet, as on the server.
  assert.equal(b.hasRole(user(["admin", 3]), "admin"), false);
});

test("the sidebar offers admin-only entries to admins and to nobody else", () => {
  const b = browser(() => ({ status: 200, body: "{}" }));
  const ids = (groups) => groups.flatMap((g) => g.items.map((i) => i.id));
  const all = ids(b.sidebarItems);
  const shown = ids(b.visibleSidebarItems(b.sidebarItems, false));
  assert.deepEqual(Array.from(ids(b.visibleSidebarItems(b.sidebarItems, true))), Array.from(all));
  const hidden = all.filter((id) => !shown.includes(id));
  assert.deepEqual(Array.from(hidden).sort(), [
    "chat-bridge",
    "identity",
    "llm",
    "llm-records",
    "logs",
    "mcp",
    "notify",
    "settings",
    "sync",
    "tools",
  ]);
  // What an operator works with stays.
  for (const id of ["dashboard", "chat", "tasks", "findings", "traffic", "approvals", "intercept", "agents", "skills"])
    assert.ok(shown.includes(id), id);
  // A group left with nothing is dropped, so no empty heading remains.
  assert.ok(b.visibleSidebarItems(b.sidebarItems, false).every((g) => g.items.length > 0));
});

test("a 403 without a JSON body keeps the status-based message http() used", async () => {
  const b = browser(() => ({ status: 403, body: "" }));
  await assert.rejects(b.http("/tasks", { method: "POST", body: "{}" }), (e) => {
    assert.ok(e instanceof b.ForbiddenError);
    assert.equal(e.message, "POST /tasks: 403");
    return true;
  });
});

test("other errors from http() are unchanged", async () => {
  const b = browser(() => ({ status: 409, body: '{"error":"already running"}' }));
  await assert.rejects(b.http("/tasks"), (e) => {
    assert.ok(e instanceof b.ApiError);
    assert.ok(!(e instanceof b.ForbiddenError));
    assert.equal(e.status, 409);
    assert.equal(e.message, "already running");
    return true;
  });
  assert.equal(b.window.location.href, "/tasks");
});

test("an error from http() carries the field, reason and detail of the body when it has them", async () => {
  const b = browser(() => ({
    status: 400,
    body: '{"error":"The client secret is required","field":"client_secret","reason":" stale ","detail":"Enter it again","extra":1}',
  }));
  await assert.rejects(b.http("/admin/identity/draft", { method: "PUT", body: "{}" }), (e) => {
    assert.ok(e instanceof b.ApiError);
    assert.equal(e.status, 400);
    assert.equal(e.message, "The client secret is required");
    assert.deepEqual([e.field, e.reason, e.detail], ["client_secret", "stale", "Enter it again"]);
    return true;
  });
  // A body with none of them leaves them undefined, and a non-string value is ignored.
  const plain = browser(() => ({ status: 409, body: '{"error":"busy","field":3}' }));
  await assert.rejects(plain.http("/tasks"), (e) => {
    assert.deepEqual([e.message, e.field, e.reason, e.detail], ["busy", undefined, undefined, undefined]);
    return true;
  });
});

test("openSSE wires the token getter and clearSession into SSEStream", () => {
  const b = browser(() => assert.fail("no request expected"));
  b.openSSE("/events");
  assert.equal(b.sseCalls.length, 1);
  const [url, getToken, unauthorized] = b.sseCalls[0];
  assert.equal(url, "/events");
  assert.equal(getToken, b.getToken);
  assert.equal(unauthorized, b.clearSession);
});

test("a 401 from /auth/login keeps the session and reports the server message", async () => {
  const b = browser(() => ({ status: 401, body: '{"error":"Incorrect username or password"}' }));
  const err = await b.api.login("ARTEX", "wrong").then(
    () => assert.fail("login should fail"),
    (e) => e,
  );
  assert.ok(err instanceof b.ApiError, String(err));
  assert.equal(err.status, 401);
  assert.equal(err.message, "Incorrect username or password");
  assert.equal(b.storage.get("artex_token"), "synthetic-session");
  assert.equal(b.window.location.href, "/tasks");
  assert.ok(!b.document.cookie.includes("max-age=0"), b.document.cookie);
});

test("a 401 from /auth/login without a JSON body falls back to Unauthorized", async () => {
  const b = browser(() => ({ status: 401, body: "<html>401</html>" }));
  const err = await b.api.login("ARTEX", "wrong").then(
    () => assert.fail("login should fail"),
    (e) => e,
  );
  assert.ok(err instanceof b.ApiError && err.status === 401 && err.message === "Unauthorized", String(err));
  assert.equal(b.storage.get("artex_token"), "synthetic-session");
  assert.equal(b.window.location.href, "/tasks");
});

test("changePassword keeps the session on a wrong current password", async () => {
  const b = browser(() => ({ status: 403, body: '{"error":"Current password is wrong"}' }));
  const err = await b.api.changePassword("old", "new").then(
    () => assert.fail("change-password should fail"),
    (e) => e,
  );
  assert.ok(err instanceof b.ForbiddenError, String(err));
  assert.equal(err.status, 403);
  assert.equal(err.message, "Current password is wrong");
  assert.equal(b.storage.get("artex_token"), "synthetic-session");
  assert.equal(b.window.location.href, "/tasks");
});

test("FormData uploads leave Content-Type to the browser", async () => {
  for (const call of [
    (b) => b.api.workspaceUpload("dir", []),
    (b) => b.api.chatUpload("task", "1", []),
    (b) => b.api.uploadSkill({ name: "s.zip" }),
  ]) {
    const b = browser(() => ({ status: 200, body: "{}" }));
    await call(b);
    assert.equal(b.requests.length, 1);
    assert.equal(new Headers(b.requests[0].init.headers).get("Content-Type"), null);
  }
});

// Only the shared helper and the SSE client touch the network directly. Everything
// else goes through apiFetch, so 401 and 403 are handled in one place. The parse
// ignores comments and string literals; aliases of fetch cannot be detected.
test("no other source file calls the network directly", () => {
  const src = new URL("../src/", import.meta.url);
  const allowed = new Set(["lib/api-fetch.ts", "lib/sse.ts"]);
  const direct = (file, text) => {
    const kinds = {
      tsx: ts.ScriptKind.TSX,
      jsx: ts.ScriptKind.JSX,
      js: ts.ScriptKind.JS,
      mjs: ts.ScriptKind.JS,
      cjs: ts.ScriptKind.JS,
    };
    const kind = kinds[file.slice(file.lastIndexOf(".") + 1)] ?? ts.ScriptKind.TS;
    const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
    let found = false;
    const visit = (node) => {
      if (found) return;
      if (ts.isCallExpression(node)) {
        const callee = node.expression;
        if (ts.isIdentifier(callee)) {
          if (callee.text === "fetch" || callee.text === "sendBeacon") found = true;
        } else if (ts.isPropertyAccessExpression(callee)) {
          const name = callee.name.text;
          const base = callee.expression;
          if (name === "fetch" && ts.isIdentifier(base) && ["window", "globalThis", "self"].includes(base.text))
            found = true;
          if (name === "sendBeacon") found = true;
        }
      } else if (ts.isNewExpression(node)) {
        const callee = node.expression;
        if (ts.isIdentifier(callee) && ["XMLHttpRequest", "EventSource"].includes(callee.text)) found = true;
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
    return found;
  };
  const offenders = [];
  for (const entry of readdirSync(src, { recursive: true })) {
    const file = String(entry).split(sep).join("/");
    if (!/\.(ts|tsx|js|mjs|cjs|jsx)$/.test(file) || allowed.has(file)) continue;
    if (/\.(test|spec)\.[cm]?[jt]sx?$/.test(file)) continue;
    if (direct(file, readFileSync(new URL(file, src), "utf8"))) offenders.push(file);
  }
  assert.deepEqual(offenders, []);
});

// --- single sign-on: the fragment of /login/ and the handoff exchange ---

const handoffCode = "k3J9x-Qe7Zs_0aBcDeFgHiJkLmNoPqRsTuVwXyZ1234";

test("takeSsoResult reads a handoff code and removes the fragment from the address bar", () => {
  const b = browser(() => assert.fail("no request expected"), "https:", `#handoff=${handoffCode}`);
  assert.deepEqual({ ...b.auth.takeSsoResult() }, { handoff: handoffCode });
  assert.deepEqual(b.replaced, [[null, "", "/login/"]]);
});

test("takeSsoResult reads the server's error codes and nothing else", () => {
  for (const code of ["state", "provider", "token", "groups", "disabled", "rate_limited", "unavailable"]) {
    const b = browser(() => assert.fail("no request expected"), "https:", `#sso_error=${code}`);
    assert.deepEqual({ ...b.auth.takeSsoResult() }, { error: code });
    assert.equal(b.replaced.length, 1);
  }
  for (const hash of [
    "#sso_error=<script>alert(1)</script>",
    "#sso_error=access_denied",
    "#handoff=short",
    `#handoff=${handoffCode}<b>`,
    "#handoff=",
    "#unrelated=1",
  ]) {
    const b = browser(() => assert.fail("no request expected"), "https:", hash);
    assert.equal(b.auth.takeSsoResult(), null, hash);
    assert.equal(b.replaced.length, 1, `${hash} stays in the address bar`);
  }
});

test("takeSsoResult leaves a page with no fragment alone", () => {
  const b = browser(() => assert.fail("no request expected"));
  assert.equal(b.auth.takeSsoResult(), null);
  assert.equal(b.replaced.length, 0);
});

test("oidcExchange posts the code and a 401 keeps the page and reports the server message", async () => {
  const ok = browser(() => ({ status: 200, body: '{"token":"synthetic-sso-session"}' }));
  assert.deepEqual({ ...(await ok.api.oidcExchange(handoffCode)) }, { token: "synthetic-sso-session" });
  assert.equal(ok.requests[0].url, "/api/auth/oidc/exchange");
  assert.equal(ok.requests[0].init.method, "POST");
  assert.equal(JSON.parse(ok.requests[0].init.body).handoff, handoffCode);

  const spent = browser(() => ({ status: 401, body: '{"error":"Invalid or expired sign-in"}' }));
  const err = await spent.api.oidcExchange(handoffCode).then(
    () => assert.fail("a spent code should fail"),
    (e) => e,
  );
  assert.ok(err instanceof spent.ApiError && err.status === 401, String(err));
  assert.equal(err.message, "Invalid or expired sign-in");
  assert.equal(spent.window.location.href, "/tasks", "the exchange 401 must not redirect to /login");
  assert.equal(spent.storage.get("artex_token"), "synthetic-session");
});

test("authStatus passes the sign-in mode through", async () => {
  const b = browser(() => ({ status: 200, body: '{"initialized":false,"mode":"oidc"}' }));
  assert.deepEqual({ ...(await b.api.authStatus()) }, { initialized: false, mode: "oidc" });
});
