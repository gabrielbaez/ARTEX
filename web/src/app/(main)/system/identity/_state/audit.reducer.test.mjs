import { AUDIT_EVENTS, AUDIT_REASONS, detailRows, eventLabel, reasonLabel } from "../_components/audit-format.ts";
import { utcTime } from "../_components/time-format.ts";
import { ALL_EVENTS, auditReducer, initAuditState } from "./audit.reducer.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// The events the server writes (server/audit.go, server/admin_identity.go, db/identity_admin.go,
// db/identity_recover.go). Listed here on purpose, apart from AUDIT_EVENTS: adding an event to the server means adding
// it here, and then this test fails until the page has a label for it.
const SERVER_EVENTS = [
  "auth.login",
  "auth.oidc_login",
  "auth.logout",
  "session.revoked",
  "user.disabled",
  "user.enabled",
  "identity.draft_saved",
  "identity.draft_discarded",
  "identity.test_connection",
  "identity.test_login",
  "identity.activated",
  "identity.recovered",
  // server/decision_audit.go: decisions on egress and the deletion of a task.
  "decision.intercept",
  "decision.scope_approved",
  "decision.scope_revoked",
  "decision.pin_revoked",
  "decision.rule_added",
  "decision.rule_removed",
  "decision.rule_changed",
  "decision.target_gate",
  "task.deleted",
  // server/conversation_access.go: private chats.
  "chat.viewed",
  "chat.stopped",
  "chat.deleted",
  "chat.files_deleted",
  "chat.owner_assigned",
];

// The reason codes the server writes: password sign-in (server/audit.go), single sign-on (server/oidc.go, the test
// sign-in adds stale/not_admin/session), disabling a user (server/admin_users.go), activating, connection checks.
const SERVER_REASONS = [
  "bad_credentials",
  "disabled",
  "sso_active",
  "rate_limited",
  "state",
  "provider",
  "token",
  "groups",
  "unavailable",
  "stale",
  "not_admin",
  "session",
  "self",
  "last_break_glass",
  "last_admin",
  "not_tested",
  "refused",
  "endpoint",
  "issuer_mismatch",
  "unreachable",
  "discovery_failed",
  // server/decision_audit.go
  "allow",
  "deny",
  "always_allow",
  "tool_rule",
  "asset_rule",
  "task_rule",
  "task",
  "company",
  "conversation",
  "on",
  "off",
  "exemptions",
  "deleted",
  "archive_delete_queued",
  // server/conversation_access.go
  "chat_owner",
  "chat_admin",
];

const event = (id, extra = {}) => ({
  id,
  at: "2026-01-10T12:00:00Z",
  event: "auth.login",
  outcome: "success",
  actor_user_id: null,
  actor_username: "",
  subject_user_id: null,
  subject_username: "",
  client_ip: "",
  reason: "",
  detail: {},
  ...extra,
});
const page = (ids, next) => ({ events: ids.map((id) => event(id)), next_before: next });

// The decision events are read from the Go source, so a code the server adds without a label here fails this test
// instead of showing as a raw code on the page.
test("every decision and chat event and reason in server/decision_audit.go, conversation_access.go and workspace_chat.go has a label", () => {
  const source = ["decision_audit.go", "conversation_access.go", "workspace_chat.go"]
    .map((f) => readFileSync(new URL(`../../../../../../../server/${f}`, import.meta.url), "utf8"))
    .join("\n");
  const values = (prefix) =>
    [...source.matchAll(new RegExp(`^\\s*${prefix}\\w+\\s*=\\s*"([^"]+)"`, "gm"))].map((m) => m[1]);
  const events = values("auditEvent");
  const reasons = values("auditReason");
  assert.ok(events.length >= 12 && reasons.length >= 16, `found ${events.length} events and ${reasons.length} reasons`);
  for (const e of events) {
    assert.ok(AUDIT_EVENTS.includes(e), `${e} is not in the event filter`);
    assert.notEqual(eventLabel(e), e, `${e} has no label`);
  }
  for (const r of reasons) {
    assert.ok(AUDIT_REASONS.includes(r), `${r} is not a known reason`);
    assert.notEqual(reasonLabel(events[0], r), r, `${r} has no label`);
  }
});

test("every event the server writes is in the filter and has a label of its own", () => {
  assert.deepEqual([...AUDIT_EVENTS], SERVER_EVENTS);
  const labels = SERVER_EVENTS.map(eventLabel);
  for (const [i, label] of labels.entries())
    assert.notEqual(label, SERVER_EVENTS[i], `${SERVER_EVENTS[i]} has no label`);
  assert.equal(new Set(labels).size, SERVER_EVENTS.length, "two events share a label");
});

test("every reason code the server writes has a label of its own", () => {
  assert.deepEqual([...AUDIT_REASONS], SERVER_REASONS);
  for (const event of SERVER_EVENTS) {
    for (const r of SERVER_REASONS) assert.notEqual(reasonLabel(event, r), r, `${event}: ${r} has no label`);
  }
  assert.notEqual(reasonLabel("user.disabled", "self"), reasonLabel("user.disabled", "last_admin"));
});

test("groups and session mean something else in a test sign-in than in a real one", () => {
  const real = reasonLabel("auth.oidc_login", "groups");
  const test_ = reasonLabel("identity.test_login", "groups");
  assert.notEqual(real, test_);
  assert.match(real, /grants no role/);
  assert.match(test_, /not a list of names/);
  assert.match(reasonLabel("identity.test_login", "session"), /no longer has an admin session/);
  // A code with one meaning reads the same under every event.
  assert.equal(reasonLabel("auth.oidc_login", "token"), reasonLabel("identity.test_login", "token"));
  assert.equal(reasonLabel("auth.oidc_login", "disabled"), reasonLabel("auth.login", "disabled"));
});

test("a name or code this page does not know is shown as the server wrote it", () => {
  assert.equal(eventLabel("billing.refunded"), "billing.refunded");
  assert.equal(reasonLabel("auth.login", "new_reason"), "new_reason");
  assert.equal(reasonLabel("identity.test_login", "new_reason"), "new_reason");
  assert.equal(reasonLabel("auth.login", ""), "");
});

test("detail is text: values keep their markup characters and nothing is parsed", () => {
  const rows = detailRows({
    idp_name: "<img src=x onerror=alert(1)>",
    revision: 3,
    changed: true,
    extra: { a: 1 },
    none: null,
  });
  assert.deepEqual(rows, [
    ["changed", "true"],
    ["extra", '{"a":1}'],
    ["idp_name", "<img src=x onerror=alert(1)>"],
    ["none", ""],
    ["revision", "3"],
  ]);
  assert.deepEqual(detailRows({}), []);
  assert.deepEqual(detailRows(null), []);
});

test("the exact time is UTC", () => {
  assert.equal(utcTime("2026-01-10T12:00:00Z"), "2026-01-10 12:00:00 UTC");
  assert.equal(utcTime("nonsense"), "nonsense");
});

test("the first page replaces the list and sets the cursor", () => {
  let s = initAuditState();
  assert.equal(s.events, null);
  s = auditReducer(s, { type: "firstPageLoaded", filter: ALL_EVENTS, page: page([9, 8], 8) });
  assert.deepEqual(
    s.events.map((e) => e.id),
    [9, 8],
  );
  assert.equal(s.nextBefore, 8);
  s = auditReducer(s, { type: "firstPageLoaded", filter: ALL_EVENTS, page: page([10, 9], 9) });
  assert.deepEqual(
    s.events.map((e) => e.id),
    [10, 9],
  );
});

test("load more appends, skips events already listed, and ends with a null cursor", () => {
  let s = auditReducer(initAuditState(), { type: "firstPageLoaded", filter: ALL_EVENTS, page: page([9, 8], 8) });
  s = auditReducer(s, { type: "pageAppended", filter: ALL_EVENTS, after: 8, page: page([8, 7, 6], null) });
  assert.deepEqual(
    s.events.map((e) => e.id),
    [9, 8, 7, 6],
  );
  assert.equal(s.nextBefore, null);
});

test("a page requested before a newer first page loaded is dropped, so no events are skipped", () => {
  // Load more is pending for ids below 51 when the filter changes away and back and a refreshed first page
  // (110..61) arrives: appending the old page would list 50.. after 61 and lose 60..51.
  let s = auditReducer(initAuditState(), { type: "firstPageLoaded", filter: ALL_EVENTS, page: page([60, 51], 51) });
  s = auditReducer(s, { type: "filterChanged", filter: "user.disabled" });
  s = auditReducer(s, { type: "filterChanged", filter: ALL_EVENTS });
  s = auditReducer(s, { type: "firstPageLoaded", filter: ALL_EVENTS, page: page([110, 61], 61) });
  const before = s;
  s = auditReducer(s, { type: "pageAppended", filter: ALL_EVENTS, after: 51, page: page([50, 49], 49) });
  assert.equal(s, before);
  assert.equal(s.nextBefore, 61);
});

test("changing the filter starts over; changing it to the same value does nothing", () => {
  let s = auditReducer(initAuditState(), { type: "firstPageLoaded", filter: ALL_EVENTS, page: page([9, 8], 8) });
  const same = auditReducer(s, { type: "filterChanged", filter: ALL_EVENTS });
  assert.equal(same, s);
  s = auditReducer(s, { type: "filterChanged", filter: "user.disabled" });
  assert.equal(s.filter, "user.disabled");
  assert.equal(s.events, null);
  assert.equal(s.nextBefore, null);
});

test("a page that answers an older filter is dropped", () => {
  let s = auditReducer(initAuditState(), { type: "filterChanged", filter: "user.disabled" });
  s = auditReducer(s, { type: "firstPageLoaded", filter: ALL_EVENTS, page: page([9], null) });
  assert.equal(s.events, null);
  s = auditReducer(s, { type: "firstPageLoaded", filter: "user.disabled", page: page([5], null) });
  assert.deepEqual(
    s.events.map((e) => e.id),
    [5],
  );
  const before = s;
  s = auditReducer(s, { type: "pageAppended", filter: ALL_EVENTS, after: 5, page: page([4], null) });
  assert.equal(s, before);
});

test("a page appended before any first page is dropped", () => {
  const s = initAuditState();
  assert.equal(auditReducer(s, { type: "pageAppended", filter: ALL_EVENTS, after: 2, page: page([1], null) }), s);
});

test("load and more are tracked as separate requests", () => {
  let s = auditReducer(initAuditState(), { type: "request/started", key: "more" });
  assert.equal(s.requests.more.pending, true);
  assert.equal(s.requests.load.pending, false);
  s = auditReducer(s, { type: "request/failed", key: "more", error: "boom" });
  assert.equal(s.requests.more.error, "boom");
});
