import {
  activityActorLabel,
  attributionText,
  canDeleteTask,
  createdByLabel,
  deleteDeniedTitle,
  isMine,
  splitDeletable,
  startedByLabel,
} from "@/lib/task-attribution";

import assert from "node:assert/strict";
import test from "node:test";

const alice = { id: 1, username: "alice", display_name: "Alice A" };
const bob = { id: 2, username: "bob", display_name: "" };
const user = (id, ...roles) => ({
  id,
  username: `u${id}`,
  display_name: "",
  email: null,
  source: "local",
  is_break_glass: false,
  roles: roles.map((role) => ({ role, company_id: null })),
});

test("created by names the person, an automated source, or unknown, never a guess", () => {
  assert.equal(attributionText(createdByLabel({ created_by: alice, created_via: "user" })), "Alice A");
  assert.equal(attributionText(createdByLabel({ created_by: bob, created_via: "user" })), "bob");
  assert.equal(attributionText(createdByLabel({ created_by: null, created_via: "agent" })), "Automated (agent)");
  assert.equal(attributionText(createdByLabel({ created_by: null, created_via: "trigger" })), "Automated (trigger)");
  assert.equal(attributionText(createdByLabel({ created_by: null, created_via: "legacy" })), "Unknown");
  // A deleted account leaves no creator on a task a person made: unknown, not automated.
  assert.equal(attributionText(createdByLabel({ created_by: null, created_via: "user" })), "Unknown");
  assert.equal(attributionText(createdByLabel({})), "Unknown");
});

test("started by tells a task nobody started from an automated or legacy start", () => {
  const at = "2026-01-10T12:00:00Z";
  assert.equal(
    attributionText(
      startedByLabel({ last_started_by: alice, last_started_at: at, created_via: "user", status: "running" }),
    ),
    "Alice A",
  );
  assert.equal(
    startedByLabel({ last_started_by: null, last_started_at: null, created_via: "user", status: "created" }).kind,
    "none",
  );
  assert.equal(
    startedByLabel({ last_started_by: null, last_started_at: null, created_via: "agent", status: "queued" }).kind,
    "none",
  );
  // An agent's or a trigger's task that only ever ran automatically has no start time.
  assert.equal(
    attributionText(
      startedByLabel({ last_started_by: null, last_started_at: null, created_via: "agent", status: "running" }),
    ),
    "Automated (agent)",
  );
  assert.equal(
    attributionText(
      startedByLabel({ last_started_by: null, last_started_at: null, created_via: "trigger", status: "done" }),
    ),
    "Automated (trigger)",
  );
  assert.equal(
    attributionText(
      startedByLabel({ last_started_by: null, last_started_at: at, created_via: "agent", status: "running" }),
    ),
    "Automated (agent)",
  );
  assert.equal(
    attributionText(
      startedByLabel({ last_started_by: null, last_started_at: at, created_via: "trigger", status: "running" }),
    ),
    "Automated (trigger)",
  );
  assert.equal(
    attributionText(
      startedByLabel({ last_started_by: null, last_started_at: null, created_via: "legacy", status: "created" }),
    ),
    "Unknown",
  );
});

test("my tasks keeps what the user created or last started, and nothing without a user", () => {
  assert.equal(isMine({ created_by: alice, last_started_by: null }, user(1)), true);
  assert.equal(isMine({ created_by: bob, last_started_by: alice }, user(1)), true);
  assert.equal(isMine({ created_by: bob, last_started_by: null }, user(1)), false);
  assert.equal(isMine({ created_by: null, last_started_by: null }, user(1)), false);
  assert.equal(isMine({ created_by: alice, last_started_by: alice }, null), false);
});

test("delete is for the creator or an admin; an unowned task is the admin's", () => {
  const own = { created_by: alice };
  assert.equal(canDeleteTask(own, user(1, "operator")), true);
  assert.equal(canDeleteTask(own, user(2, "operator")), false);
  assert.equal(canDeleteTask(own, user(2, "operator", "approver")), false);
  assert.equal(canDeleteTask(own, user(2, "admin")), true);
  assert.equal(canDeleteTask({ created_by: null }, user(2, "operator")), false);
  assert.equal(canDeleteTask({ created_by: null }, user(2, "admin")), true);
  assert.equal(canDeleteTask(own, null), false, "nobody is allowed until /me has answered");
  assert.equal(deleteDeniedTitle(own, user(1)), undefined);
  assert.notEqual(deleteDeniedTitle(own, user(2)), undefined);
});

test("a bulk delete skips what the user may not delete and keeps the order of the rest", () => {
  const tasks = [
    { id: "1", created_by: alice },
    { id: "2", created_by: bob },
    { id: "3", created_by: null },
    { id: "4", created_by: alice },
  ];
  const mine = splitDeletable(tasks, user(1, "operator"));
  assert.deepEqual(
    mine.deletable.map((t) => t.id),
    ["1", "4"],
  );
  assert.deepEqual(
    mine.skipped.map((t) => t.id),
    ["2", "3"],
  );
  assert.equal(splitDeletable(tasks, user(9, "admin")).skipped.length, 0);
  assert.equal(splitDeletable(tasks, null).deletable.length, 0);
});

test("a timeline row names its person or says it was automated", () => {
  assert.equal(
    attributionText(activityActorLabel({ actor: alice, actor_name: "Alice", actor_kind: "human" })),
    "Alice A",
  );
  // The user is gone: the row keeps the name it was written with.
  assert.equal(attributionText(activityActorLabel({ actor: null, actor_name: "Carol", actor_kind: "human" })), "Carol");
  assert.equal(attributionText(activityActorLabel({ actor: null, actor_kind: "automated" })), "Automated");
  assert.equal(attributionText(activityActorLabel({ actor: null, actor_kind: "legacy" })), "Unknown");
  assert.equal(attributionText(activityActorLabel({})), "Automated");
});
