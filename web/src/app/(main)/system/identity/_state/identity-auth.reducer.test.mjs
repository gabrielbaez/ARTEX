import {
  activationBlockText,
  activationConflictText,
  CONNECTION_REASONS,
  connectionTitle,
  redirectTarget,
  testLoginBlockText,
  testLoginOutcome,
} from "../_components/identity-text.ts";
import {
  activationBlock,
  activationConflict,
  buildDraftInput,
  currentConnection,
  FORM_FIELDS,
  fieldForServer,
  identityAuthReducer,
  initIdentityAuthState,
  isDirty,
  secretRequired,
  shownProvider,
  shownTestOutcome,
  TEST_LOGIN_CODES,
  testLoginBlock,
} from "./identity-auth.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const ME = 7;

const provider = (over = {}) => ({
  id: "idp-1",
  state: "draft",
  issuer: "https://dev.okta.com/oauth2/default",
  client_id: "0oaabc",
  client_secret_set: true,
  redirect_url: "https://artex.example.com/api/auth/oidc/callback",
  scopes: "openid profile email",
  groups_claim: "groups",
  admin_group: "admins",
  operator_group: "",
  approver_group: "",
  session_ttl_seconds: 28800,
  idle_ttl_seconds: 3600,
  revision: 10,
  tested_revision: null,
  tested_by_user_id: null,
  tested: false,
  tested_by: null,
  created_at: "2026-12-01T00:00:00Z",
  updated_at: "2026-12-01T00:00:00Z",
  ...over,
});
const config = (over = {}) => ({
  mode: "local",
  active: null,
  draft: null,
  callback_url: "https://artex.example.com/api/auth/oidc/callback",
  ...over,
});
const reduce = (actions, state = initIdentityAuthState()) => actions.reduce(identityAuthReducer, state);
const loaded = (cfg, keepTyped = false) => ({ type: "configLoaded", config: cfg, keepTyped });
const edit = (field, value) => ({ type: "fieldChanged", field, value });
const tested = (over = {}) =>
  provider({ tested: true, tested_revision: 10, tested_by_user_id: ME, tested_by: "me", ...over });

test("local mode with no provider loads a blank form with the server defaults and the callback URL", () => {
  const s = reduce([loaded(config())]);
  assert.equal(s.form.issuer, "");
  assert.equal(s.form.redirectUrl, "https://artex.example.com/api/auth/oidc/callback");
  assert.equal(s.form.scopes, "openid profile email");
  assert.equal(s.form.groupsClaim, "groups");
  assert.equal(s.form.sessionHours, "8");
  assert.equal(s.form.idleMinutes, "60");
  assert.equal(isDirty(s), false);
});

test("a draft fills the form, with the limits in hours and minutes and no secret", () => {
  const s = reduce([loaded(config({ draft: provider({ session_ttl_seconds: 900, idle_ttl_seconds: 5400 }) }))]);
  assert.equal(s.form.issuer, "https://dev.okta.com/oauth2/default");
  assert.equal(s.form.sessionHours, "0.25");
  assert.equal(s.form.idleMinutes, "90");
  assert.equal(s.form.clientSecret, "");
});

test("with no draft the active provider is what a new draft starts from", () => {
  const active = provider({ state: "active", client_id: "0oaactive" });
  const s = reduce([loaded(config({ mode: "oidc", active }))]);
  assert.equal(s.form.clientId, "0oaactive");
  assert.equal(isDirty(s), false);
});

test("editing marks the form dirty and putting the value back clears it", () => {
  let s = reduce([loaded(config({ draft: provider() }))]);
  s = reduce([edit("adminGroup", "ops")], s);
  assert.equal(isDirty(s), true);
  s = reduce([edit("adminGroup", "admins")], s);
  assert.equal(isDirty(s), false);
  // A typed secret alone is a change.
  assert.equal(isDirty(reduce([edit("clientSecret", "x")], s)), true);
});

test("editing a field clears that field's server message only", () => {
  const s = reduce([
    loaded(config({ draft: provider() })),
    { type: "fieldsRejected", errors: { issuer: "bad issuer", scopes: "bad scopes" } },
    edit("issuer", "https://x"),
  ]);
  assert.deepEqual(s.errors, { scopes: "bad scopes" });
});

test("the form ignores edits while a save is in flight, so the save's answer cannot silently drop them", () => {
  let s = reduce([loaded(config()), edit("clientId", "client-1"), { type: "request/started", key: "save" }]);
  s = reduce([edit("clientId", "client-2"), edit("clientSecret", "typed-during-save")], s);
  assert.equal(s.form.clientId, "client-1");
  assert.equal(s.form.clientSecret, "");
  s = reduce([{ type: "request/finished", key: "save" }, edit("clientId", "client-3")], s);
  assert.equal(s.form.clientId, "client-3");
});

test("a save makes the saved draft the new base and drops the typed secret", () => {
  const secret = "s3cr3t-value-typed";
  let s = reduce([
    loaded(config()),
    edit("issuer", "https://dev.okta.com/oauth2/default"),
    edit("clientSecret", secret),
  ]);
  assert.equal(s.form.clientSecret, secret);
  const saved = provider({ revision: 11, redirect_url: "https://artex.example.com/api/auth/oidc/callback" });
  s = reduce([{ type: "draftSaved", draft: saved }], s);
  assert.equal(s.form.clientSecret, "");
  assert.equal(isDirty(s), false);
  assert.equal(s.config.draft.revision, 11);
  // Nowhere in the state, however nested.
  assert.equal(JSON.stringify(s).includes(secret), false);
});

test("a normal reload drops what was typed, the secret included", () => {
  let s = reduce([loaded(config({ draft: provider() })), edit("issuer", "https://typed"), edit("clientSecret", "pw")]);
  s = reduce([loaded(config({ draft: provider({ revision: 12 }) }))], s);
  assert.equal(s.form.issuer, "https://dev.okta.com/oauth2/default");
  assert.equal(s.form.clientSecret, "");
  assert.equal(isDirty(s), false);
});

test("a reload after a 409 keeps the typed values and takes the rest from the new draft", () => {
  let s = reduce([
    loaded(config({ draft: provider() })),
    edit("adminGroup", "typed-admins"),
    edit("clientSecret", "pw"),
  ]);
  const theirs = provider({
    revision: 11,
    operator_group: "ops",
    admin_group: "their-admins",
    scopes: "openid groups",
  });
  s = reduce([loaded(config({ draft: theirs }), true)], s);
  assert.equal(s.form.adminGroup, "typed-admins"); // typed, kept
  assert.equal(s.form.clientSecret, "pw"); // typed and not saved, kept
  assert.equal(s.form.operatorGroup, "ops"); // untouched, takes the new value
  assert.equal(s.form.scopes, "openid groups");
  assert.equal(s.config.draft.revision, 11);
  assert.equal(buildDraftInput(s).revision, 11); // the next save carries the revision just loaded
  assert.equal(isDirty(s), true);
});

test("the client secret is required when none is stored or the issuer or client ID changed", () => {
  const stored = reduce([loaded(config({ draft: provider() }))]);
  assert.equal(secretRequired(stored), false);
  assert.equal(secretRequired(reduce([edit("issuer", "https://other.okta.com")], stored)), true);
  assert.equal(secretRequired(reduce([edit("clientId", "0oaother")], stored)), true);
  // White space around the issuer is not a change: the server trims it.
  assert.equal(secretRequired(reduce([edit("issuer", " https://dev.okta.com/oauth2/default ")], stored)), false);
  // Other fields never need it.
  assert.equal(secretRequired(reduce([edit("adminGroup", "x")], stored)), false);
  // Nothing stored (local mode, first draft): always.
  assert.equal(secretRequired(reduce([loaded(config())])), true);
  // No draft yet, the active provider's secret is what a copy keeps, for the same issuer and client ID only.
  const active = reduce([loaded(config({ mode: "oidc", active: provider({ state: "active" }) }))]);
  assert.equal(secretRequired(active), false);
  assert.equal(secretRequired(reduce([edit("clientId", "0oaother")], active)), true);
});

test("the save body carries the draft revision, trimmed text and the limits in seconds", () => {
  let s = reduce([loaded(config())]);
  assert.equal(buildDraftInput(s).revision, 0);
  s = reduce(
    [
      loaded(config({ draft: provider() })),
      edit("issuer", "  https://dev.okta.com/oauth2/default  "),
      edit("clientSecret", "pw"),
      edit("sessionHours", "0.5"),
      edit("idleMinutes", "10"),
    ],
    s,
  );
  assert.deepEqual(buildDraftInput(s), {
    revision: 10,
    issuer: "https://dev.okta.com/oauth2/default",
    client_id: "0oaabc",
    client_secret: "pw",
    redirect_url: "https://artex.example.com/api/auth/oidc/callback",
    scopes: "openid profile email",
    groups_claim: "groups",
    admin_group: "admins",
    operator_group: "",
    approver_group: "",
    session_ttl_seconds: 1800,
    idle_ttl_seconds: 600,
  });
});

test("a limit nobody edited keeps its exact seconds, a bad one is sent as 0 for the server to refuse", () => {
  let s = reduce([loaded(config({ draft: provider({ session_ttl_seconds: 12345, idle_ttl_seconds: 1000 }) }))]);
  const body = buildDraftInput(s);
  assert.equal(body.session_ttl_seconds, 12345);
  assert.equal(body.idle_ttl_seconds, 1000);
  s = reduce([edit("sessionHours", "abc"), edit("idleMinutes", "")], s);
  assert.equal(buildDraftInput(s).session_ttl_seconds, 0);
  assert.equal(buildDraftInput(s).idle_ttl_seconds, 0);
});

test("creating a draft from the active provider sends the active settings and no secret", () => {
  const active = provider({ state: "active", client_id: "0oaactive" });
  const s = reduce([loaded(config({ mode: "oidc", active })), edit("clientId", "typed-but-not-shown")]);
  const body = buildDraftInput({ ...s, form: s.base });
  assert.equal(body.revision, 0);
  assert.equal(body.client_id, "0oaactive");
  assert.equal(body.client_secret, "");
  assert.equal(body.session_ttl_seconds, 28800);
});

test("every field name the server can put in a 400 maps to a form field", () => {
  const serverFields = [
    "issuer",
    "client_id",
    "client_secret",
    "redirect_url",
    "scopes",
    "groups_claim",
    "admin_group",
    "operator_group",
    "approver_group",
    "session_ttl_seconds",
    "idle_ttl_seconds",
  ];
  const mapped = serverFields.map(fieldForServer);
  assert.ok(mapped.every((f) => FORM_FIELDS.includes(f)));
  assert.equal(new Set(mapped).size, FORM_FIELDS.length);
  assert.equal(fieldForServer("revision"), null);
  assert.equal(fieldForServer(undefined), null);
  assert.equal(fieldForServer("constructor"), null);
});

test("activation needs a saved draft, tested at its revision by the signed-in admin", () => {
  const withDraft = (draft, edits = []) => reduce([loaded(config({ draft })), ...edits]);
  assert.equal(activationBlock(reduce([loaded(config())]), ME), "no_draft");
  assert.equal(activationBlock(withDraft(provider()), ME), "not_tested");
  assert.equal(
    activationBlock(withDraft(tested({ tested_by_user_id: ME + 1, tested_by: "other" })), ME),
    "other_admin",
  );
  assert.equal(activationBlock(withDraft(tested({ tested_by_user_id: null, tested_by: null })), ME), "other_admin");
  assert.equal(activationBlock(withDraft(tested()), null), "other_admin"); // who I am is not known yet
  assert.equal(activationBlock(withDraft(tested(), [edit("adminGroup", "x")]), ME), "unsaved");
  assert.equal(activationBlock(withDraft(tested()), ME), null);
  // An older test is not a test of this revision.
  assert.equal(activationBlock(withDraft(tested({ tested: false, tested_revision: 9 })), ME), "not_tested");
});

test("a test sign-in needs a saved draft and a clean form", () => {
  assert.equal(testLoginBlock(reduce([loaded(config())])), "no_draft");
  const s = reduce([loaded(config({ draft: provider() }))]);
  assert.equal(testLoginBlock(s), null);
  assert.equal(testLoginBlock(reduce([edit("clientId", "x")], s)), "unsaved");
});

test("a refused activation is explained from the draft as reloaded", () => {
  assert.equal(activationConflict(10, null, ME), "gone");
  assert.equal(activationConflict(10, provider({ revision: 11 }), ME), "changed");
  assert.equal(activationConflict(10, provider(), ME), "not_tested");
  assert.equal(activationConflict(10, tested({ tested_by_user_id: ME + 1 }), ME), "other_admin");
  assert.equal(activationConflict(10, tested(), ME), "unknown");
});

test("a connection check only counts for the revision it was run for", () => {
  const result = { ok: true, reason: "ok", detail: "fine" };
  let s = reduce([loaded(config({ draft: provider() })), { type: "connectionChecked", revision: 10, result }]);
  assert.equal(currentConnection(s), result);
  s = reduce([{ type: "draftSaved", draft: provider({ revision: 11 }) }], s);
  assert.equal(currentConnection(s), null);
});

test("a test sign-in's code is kept until it is dismissed", () => {
  let s = reduce([{ type: "testOutcomeReceived", code: "not_admin" }]);
  assert.equal(s.testOutcome, "not_admin");
  s = reduce([{ type: "testOutcomeDismissed" }], s);
  assert.equal(s.testOutcome, null);
  // A save makes the last test's outcome moot.
  s = reduce([loaded(config({ draft: provider() })), { type: "testOutcomeReceived", code: "ok" }]);
  assert.equal(reduce([{ type: "draftSaved", draft: provider({ revision: 11 }) }], s).testOutcome, null);
});

test("every code of a test sign-in has its own message, and only ok is a success", () => {
  // The codes of server/oidc_draft.go: ok, the sign-in error codes of a test, and the ones only a test has.
  assert.deepEqual([...TEST_LOGIN_CODES].sort(), [
    "groups",
    "not_admin",
    "ok",
    "provider",
    "rate_limited",
    "session",
    "stale",
    "state",
    "token",
    "unavailable",
  ]);
  const titles = new Set();
  for (const code of TEST_LOGIN_CODES) {
    const o = testLoginOutcome(code);
    assert.ok(o.title && o.next, code);
    assert.equal(o.tone, code === "ok" ? "success" : "error", code);
    titles.add(o.title);
  }
  assert.equal(titles.size, TEST_LOGIN_CODES.length);
  assert.match(testLoginOutcome("not_admin").next, /not in the admin group the draft maps/);
});

test("an unknown test code gets a generic message that never echoes it", () => {
  const o = testLoginOutcome("<b>surprise</b>");
  assert.equal(o.tone, "error");
  assert.ok(!o.title.includes("surprise") && !o.next.includes("surprise"));
  assert.equal(o.title, testLoginOutcome("unreadable").title);
});

test("a returned code is shown only when it is a known one, and a pass only when the draft says so", () => {
  const withCode = (code, draft) => reduce([loaded(config({ draft })), { type: "testOutcomeReceived", code }]);
  assert.equal(shownTestOutcome(reduce([loaded(config())]), ME), null);
  // An unknown value is "unreadable".
  assert.equal(shownTestOutcome(withCode("surprise", provider()), ME), "unreadable");
  // A pass link followed with no pass on record, or a pass by another admin, is "unreadable" too.
  assert.equal(shownTestOutcome(withCode("ok", provider()), ME), "unreadable");
  assert.equal(shownTestOutcome(withCode("ok", null), ME), "unreadable");
  assert.equal(shownTestOutcome(withCode("ok", tested({ tested_by_user_id: 99 })), ME), "unreadable");
  assert.equal(shownTestOutcome(withCode("ok", tested()), null), "unreadable");
  assert.equal(shownTestOutcome(withCode("ok", tested()), ME), "ok");
  // A failure code is believed: it only explains.
  assert.equal(shownTestOutcome(withCode("not_admin", provider()), ME), "not_admin");
});

test("every connection reason, activation block and conflict has a message", () => {
  for (const reason of CONNECTION_REASONS) assert.ok(connectionTitle(reason), reason);
  assert.ok(connectionTitle("brand_new").includes("brand_new"));
  for (const b of ["no_draft", "unsaved", "not_tested", "other_admin"]) assert.ok(activationBlockText(b), b);
  for (const b of ["no_draft", "unsaved"]) assert.ok(testLoginBlockText(b), b);
  for (const c of ["gone", "changed", "not_tested", "other_admin", "unknown"]) assert.ok(activationConflictText(c), c);
});

test("a reload after a 409 drops a typed secret when the issuer or client ID moved under it, and asks for it again", () => {
  const draft = provider();
  const typed = [loaded(config({ draft })), edit("clientSecret", "secret-for-old-issuer")];
  for (const moved of [{ issuer: "https://other.okta.com/oauth2/default" }, { client_id: "0oaother" }]) {
    const s = reduce([...typed, loaded(config({ draft: provider({ ...moved, revision: 11 }) }), true)]);
    assert.equal(s.form.clientSecret, "");
    assert.equal(secretRequired(s), true);
    // The new draft has a stored secret, yet the typed one is still asked for; typing a new one satisfies it.
    assert.equal(s.config.draft.client_secret_set, true);
    assert.equal(secretRequired(reduce([edit("clientSecret", "fresh")], s)), false);
  }
});

test("a reload after a 409 keeps a typed secret when the issuer and client ID did not move", () => {
  const s = reduce([
    loaded(config({ draft: provider() })),
    edit("clientSecret", "typed"),
    loaded(config({ draft: provider({ admin_group: "ops", revision: 11 }) }), true),
  ]);
  assert.equal(s.form.clientSecret, "typed");
  assert.equal(s.secretReentry, false);
  assert.equal(secretRequired(s), false);
});

test("the reentry flag clears with a save or a plain reload", () => {
  const moved = loaded(config({ draft: provider({ issuer: "https://other.okta.com", revision: 11 }) }), true);
  const s = reduce([loaded(config({ draft: provider() })), edit("clientSecret", "x"), moved]);
  assert.equal(s.secretReentry, true);
  assert.equal(reduce([{ type: "draftSaved", draft: provider({ revision: 12 }) }], s).secretReentry, false);
  assert.equal(reduce([loaded(config({ draft: provider({ revision: 12 }) }))], s).secretReentry, false);
});

test("shownProvider is the draft, else the active provider, else none", () => {
  const draft = provider();
  const active = provider({ state: "active" });
  assert.equal(shownProvider(config({ draft, active })), draft);
  assert.equal(shownProvider(config({ active })), active);
  assert.equal(shownProvider(config()), null);
  assert.equal(shownProvider(null), null);
});

test("the activation block and the conflict read the test the same way, including with no signed-in id", () => {
  const draft = tested({ tested_by_user_id: null });
  const s = reduce([loaded(config({ draft }))]);
  assert.equal(activationBlock(s, null), "other_admin");
  assert.equal(activationConflict(10, draft, null), "other_admin");
  assert.equal(activationConflict(10, tested(), ME), "unknown");
  assert.equal(activationBlock(reduce([loaded(config({ draft: tested() }))]), ME), null);
});

test("a test sign-in only navigates to https (http only for the mock), never to another scheme", () => {
  const base = "https://artex.example.com";
  assert.equal(redirectTarget("https://dev.okta.com/authorize?x=1", base, false), "https://dev.okta.com/authorize?x=1");
  assert.equal(redirectTarget("http://dev.okta.com/authorize", base, false), null);
  assert.equal(redirectTarget("http://localhost:3111/a/?test=ok", base, true), "http://localhost:3111/a/?test=ok");
  assert.equal(redirectTarget("/a/?test=ok", base, false), "https://artex.example.com/a/?test=ok");
  for (const raw of ["javascript:alert(1)", "data:text/html,x", "file:///etc/passwd", "ftp://x/y"]) {
    assert.equal(redirectTarget(raw, base, true), null, raw);
  }
});
