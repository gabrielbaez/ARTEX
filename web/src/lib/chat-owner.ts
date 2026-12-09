import { t } from "@/i18n";
import { type CurrentUser, hasRole } from "@/lib/auth";
import { personName } from "@/lib/task-attribution";
import type { Conversation, UserRef } from "@/lib/types";

// Chats are private to their owner (server/conversation_access.go). The server decides every
// request; this only says what the page shows and offers. An admin who is not the owner reads a
// chat and may stop it, delete it or hand it to someone, and nothing else. A chat nobody owns (made
// before private chats, started by a trigger, or whose owner was deleted) is shown as unowned.

/** What the signed-in user is to a chat: its owner, or an admin reading someone else's, or neither. */
export type ChatRole = "owner" | "admin-read" | "none";

export function chatRole(chat: Pick<Conversation, "owner">, me: Pick<CurrentUser, "id" | "roles"> | null): ChatRole {
  if (!me) return "none";
  if (chat.owner && chat.owner.id === me.id) return "owner";
  return hasRole(me as CurrentUser, "admin") ? "admin-read" : "none";
}

/** Whether the user speaks in the chat and changes it: send, upload, rename, pin, profile. Only its owner. */
export function canWriteChat(chat: Pick<Conversation, "owner">, me: Pick<CurrentUser, "id" | "roles"> | null): boolean {
  return chatRole(chat, me) === "owner";
}

/** The owner as the list shows it: a name, or "Unowned". */
export function ownerLabel(chat: Pick<Conversation, "owner">): string {
  return chat.owner ? personName(chat.owner) : t("Unowned");
}

/** The banner over a chat the user reads but does not own. */
export function readOnlyBanner(chat: Pick<Conversation, "owner">): string {
  return chat.owner
    ? t("Viewing {owner}'s chat (read-only)", { owner: personName(chat.owner) })
    : t("Viewing an unowned chat (read-only)");
}

/** A user the "Assign to" action offers: enabled accounts only (the server refuses a disabled one). */
export function assignableUsers<T extends { disabled: boolean }>(users: readonly T[]): T[] {
  return users.filter((u) => !u.disabled);
}

/** The id of the chat's owner, or null. */
export function ownerId(chat: Pick<Conversation, "owner">): UserRef["id"] | null {
  return chat.owner?.id ?? null;
}

/** The workspace path of a chat's files: the page for anyone but an admin cannot browse the root, so it links here. */
export function chatFilesPath(id: number): string {
  return `sessions/conv-${id}`;
}
