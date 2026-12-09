import {
  assignableUsers,
  canWriteChat,
  chatFilesPath,
  chatRole,
  ownerId,
  ownerLabel,
  readOnlyBanner,
} from "@/lib/chat-owner";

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

test("the owner writes; an admin who is not the owner only reads; anyone else has nothing", () => {
  const chat = { owner: alice };
  assert.equal(chatRole(chat, user(1, "operator")), "owner");
  assert.equal(chatRole(chat, user(1, "admin")), "owner");
  assert.equal(chatRole(chat, user(2, "admin")), "admin-read");
  assert.equal(chatRole(chat, user(2, "operator", "approver")), "none");
  assert.equal(chatRole(chat, null), "none");
  assert.equal(canWriteChat(chat, user(1)), true);
  assert.equal(canWriteChat(chat, user(2, "admin")), false);
});

test("an unowned chat is read-only for an admin and nobody's to write", () => {
  const chat = { owner: null };
  assert.equal(chatRole(chat, user(2, "admin")), "admin-read");
  assert.equal(canWriteChat(chat, user(2, "admin")), false);
  assert.equal(canWriteChat(chat, user(1, "operator")), false);
  // A chat reported without an owner field (an older server) is unowned, never the user's.
  assert.equal(chatRole({}, user(1, "operator")), "none");
});

test("the owner is shown by name, or as unowned", () => {
  assert.equal(ownerLabel({ owner: alice }), "Alice A");
  assert.equal(ownerLabel({ owner: bob }), "bob");
  assert.equal(ownerLabel({ owner: null }), "Unowned");
  assert.equal(ownerId({ owner: alice }), 1);
  assert.equal(ownerId({ owner: null }), null);
});

test("the banner names the owner, or says the chat has none", () => {
  assert.equal(readOnlyBanner({ owner: alice }), "Viewing Alice A's chat (read-only)");
  assert.equal(readOnlyBanner({ owner: null }), "Viewing an unowned chat (read-only)");
});

test("only enabled users can be assigned a chat", () => {
  const users = [
    { id: 1, disabled: false },
    { id: 2, disabled: true },
  ];
  assert.deepEqual(assignableUsers(users), [{ id: 1, disabled: false }]);
});

test("a chat's files are at its session directory", () => {
  assert.equal(chatFilesPath(42), "sessions/conv-42");
});
