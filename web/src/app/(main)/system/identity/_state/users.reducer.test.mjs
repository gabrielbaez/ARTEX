import {
  relativeTime,
  roleLabel,
  sourceLabel,
  userConflictText,
  userName,
  userSubline,
} from "../_components/users-format.ts";
import { confirmTarget, initUsersState, isActionBlocked, revokesOwnSession, usersReducer } from "./users.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const user = (id, extra = {}) => ({
  id,
  username: `u${id}`,
  display_name: `User ${id}`,
  email: null,
  source: "oidc",
  roles: [],
  disabled: false,
  is_break_glass: false,
  last_login_at: null,
  active_sessions: 0,
  ...extra,
});

test("a load replaces the list whole and starts from null", () => {
  let s = initUsersState();
  assert.equal(s.users, null);
  s = usersReducer(s, { type: "usersLoaded", users: [user(1), user(2)] });
  assert.deepEqual(
    s.users.map((u) => u.id),
    [1, 2],
  );
  s = usersReducer(s, { type: "usersLoaded", users: [user(2)] });
  assert.deepEqual(
    s.users.map((u) => u.id),
    [2],
  );
});

test("requests track load and action separately; starting clears the old error", () => {
  let s = initUsersState();
  s = usersReducer(s, { type: "request/started", key: "action" });
  assert.equal(s.requests.action.pending, true);
  assert.equal(s.requests.load.pending, false);
  s = usersReducer(s, { type: "request/failed", key: "action", error: "boom" });
  s = usersReducer(s, { type: "request/finished", key: "action" });
  assert.equal(s.requests.action.error, "boom");
  s = usersReducer(s, { type: "request/started", key: "action" });
  assert.equal(s.requests.action.error, "");
});

test("a confirm names the action and the user, and closing it clears it", () => {
  let s = usersReducer(initUsersState(), { type: "usersLoaded", users: [user(1), user(2)] });
  s = usersReducer(s, { type: "confirmOpened", action: "revoke", userId: 2 });
  assert.equal(confirmTarget(s).action, "revoke");
  assert.equal(confirmTarget(s).user.id, 2);
  s = usersReducer(s, { type: "confirmClosed" });
  assert.equal(confirmTarget(s), null);
  assert.equal(usersReducer(s, { type: "confirmClosed" }), s);
});

test("a confirm for a user a reload removed shows nothing", () => {
  let s = usersReducer(initUsersState(), { type: "usersLoaded", users: [user(1), user(2)] });
  s = usersReducer(s, { type: "confirmOpened", action: "disable", userId: 2 });
  s = usersReducer(s, { type: "usersLoaded", users: [user(1)] });
  assert.equal(confirmTarget(s), null);
});

test("only disabling your own account is blocked", () => {
  const me = user(7);
  assert.equal(isActionBlocked("disable", me, 7), true);
  assert.equal(isActionBlocked("enable", me, 7), false);
  assert.equal(isActionBlocked("revoke", me, 7), false);
  assert.equal(isActionBlocked("disable", user(8), 7), false);
  assert.equal(isActionBlocked("disable", me, null), false);
});

test("revoking your own sessions is flagged as signing you out", () => {
  assert.equal(revokesOwnSession(user(7), 7), true);
  assert.equal(revokesOwnSession(user(8), 7), false);
  assert.equal(revokesOwnSession(user(7), null), false);
});

test("the server's three refusals are explained by their reason code, and anything else passes through", () => {
  const refusals = [
    ["self", "You cannot disable your own account"],
    ["last_break_glass", "The last enabled break-glass account cannot be disabled"],
    ["last_admin", "The last enabled admin cannot be disabled"],
  ];
  const texts = refusals.map(([reason, sentence]) => userConflictText(reason, sentence));
  for (const [i, text] of texts.entries()) assert.notEqual(text, refusals[i][1]);
  assert.equal(new Set(texts).size, 3);
  // The reason decides, not the sentence: a reworded sentence is still explained.
  assert.equal(userConflictText("self", "Reworded"), texts[0]);
  // No reason or an unknown one shows the server's sentence, even when it is one of the old three.
  assert.equal(userConflictText(undefined, "Something else"), "Something else");
  assert.equal(userConflictText("new_reason", "Something else"), "Something else");
  assert.equal(userConflictText(undefined, refusals[0][1]), refusals[0][1]);
});

test("names, sources and roles fall back to what the server sent", () => {
  assert.equal(userName({ display_name: "", username: "bob" }), "bob");
  assert.equal(userName({ display_name: "Bob B", username: "bob" }), "Bob B");
  assert.equal(sourceLabel("oidc"), "Okta");
  assert.equal(sourceLabel("local"), "Local");
  assert.equal(sourceLabel("saml"), "saml");
  assert.equal(roleLabel("admin"), "Admin");
  assert.equal(roleLabel("auditor"), "auditor");
});

test("the line under a name drops what repeats the name or each other", () => {
  assert.equal(userSubline({ display_name: "Bob B", username: "bob", email: "bob@x.io" }), "bob · bob@x.io");
  assert.equal(userSubline({ display_name: "", username: "bob@x.io", email: "bob@x.io" }), "");
  assert.equal(userSubline({ display_name: "Bob B", username: "bob@x.io", email: "bob@x.io" }), "bob@x.io");
  assert.equal(userSubline({ display_name: "ARTEX", username: "ARTEX", email: null }), "");
});

test("relative time is empty for no value or a bad date", () => {
  const now = Date.parse("2026-01-10T12:00:00Z");
  assert.equal(relativeTime(null, now), "");
  assert.equal(relativeTime("not a date", now), "");
  assert.match(relativeTime("2026-01-10T09:00:00Z", now), /3/);
  assert.notEqual(relativeTime("2026-01-10T11:59:50Z", now), "");
});
