import { t } from "@/i18n";
import { type CurrentUser, hasRole } from "@/lib/auth";
import type { Activity, Task, UserRef } from "@/lib/types";

// Who created and who started a task, as the list and the detail page say it. The server
// never guesses a person: a task made by an agent or a trigger names nobody, a task from
// before attribution reads as legacy, and a deleted account leaves the field empty. The
// page shows each of those as what it is, never as a user.

/** A person's name as the page shows it: the display name, else the username. */
export function personName(person: UserRef): string {
  return person.display_name || person.username;
}

export type Attribution = { kind: "person"; name: string } | { kind: "automated" | "unknown" | "none"; label: string };

function automatedLabel(via: Task["created_via"]): Attribution | null {
  if (via === "agent") return { kind: "automated", label: t("Automated (agent)") };
  if (via === "trigger") return { kind: "automated", label: t("Automated (trigger)") };
  return null;
}

/** Who created the task: a person, an automated source, or unknown (a legacy row or a deleted account). */
export function createdByLabel(task: Pick<Task, "created_by" | "created_via">): Attribution {
  if (task.created_by) return { kind: "person", name: personName(task.created_by) };
  return automatedLabel(task.created_via) ?? { kind: "unknown", label: t("Unknown") };
}

/**
 * Who last started the task. A task nobody has started yet (still created or queued, with
 * no human start) says so ("none"). Otherwise a start with no person was automated (queue,
 * reconcile, trigger): the server leaves last_started_at empty for those, so the status is
 * what tells a started task from one that never ran. It reads like the creator's kind:
 * automated for an agent's or a trigger's task, unknown otherwise.
 */
export function startedByLabel(
  task: Pick<Task, "last_started_by" | "last_started_at" | "created_via" | "status">,
): Attribution {
  if (task.last_started_by) return { kind: "person", name: personName(task.last_started_by) };
  const neverRan = task.status === "created" || task.status === "queued";
  if (!task.last_started_at && neverRan && task.created_via !== "legacy") return { kind: "none", label: "—" };
  return automatedLabel(task.created_via) ?? { kind: "unknown", label: t("Unknown") };
}

/** The text of an attribution, for a title or a plain cell. */
export function attributionText(a: Attribution): string {
  return a.kind === "person" ? a.name : a.label;
}

/** The "My tasks" filter: the tasks the user created or last started (the server's ?mine=1 rule). */
export function isMine(
  task: Pick<Task, "created_by" | "last_started_by">,
  user: Pick<CurrentUser, "id"> | null,
): boolean {
  if (!user) return false;
  return task.created_by?.id === user.id || task.last_started_by?.id === user.id;
}

/**
 * Whether the user may delete the task: its creator or an admin. A task with no recorded
 * creator is the admin's to delete. Only decides what the page enables: the server checks
 * again on every delete, so a stale answer costs a refused click.
 */
export function canDeleteTask(task: Pick<Task, "created_by">, user: CurrentUser | null): boolean {
  if (!user) return false;
  if (hasRole(user, "admin")) return true;
  return task.created_by?.id === user.id;
}

/** What a delete button disabled for the user says; undefined when the delete is allowed. */
export function deleteDeniedTitle(task: Pick<Task, "created_by">, user: CurrentUser | null): string | undefined {
  return canDeleteTask(task, user) ? undefined : t("Only the task's creator or an admin can delete it");
}

/** The selected tasks split into those the user may delete and those a bulk delete skips. */
export function splitDeletable<T extends Pick<Task, "created_by">>(
  tasks: readonly T[],
  user: CurrentUser | null,
): { deletable: T[]; skipped: T[] } {
  const deletable: T[] = [];
  const skipped: T[] = [];
  for (const task of tasks) (canDeleteTask(task, user) ? deletable : skipped).push(task);
  return { deletable, skipped };
}

/** An activity row's actor: a person's name, an automated source, or a row from before actors. */
export function activityActorLabel(a: Pick<Activity, "actor" | "actor_name" | "actor_kind">): Attribution {
  if (a.actor) return { kind: "person", name: personName(a.actor) };
  // A human row whose user is gone keeps the name it was written with.
  if (a.actor_kind === "human" && a.actor_name) return { kind: "person", name: a.actor_name };
  if (a.actor_kind === "legacy") return { kind: "unknown", label: t("Unknown") };
  return { kind: "automated", label: t("Automated") };
}
