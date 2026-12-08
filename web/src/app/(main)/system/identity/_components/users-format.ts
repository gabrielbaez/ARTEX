import { intlLocale, t } from "@/i18n";
import type { AdminUser } from "@/lib/types";

// Text and formats of the Users tab, here so a test can check them.

const UNITS: [Intl.RelativeTimeFormatUnit, number][] = [
  ["year", 365 * 86400],
  ["month", 30 * 86400],
  ["week", 7 * 86400],
  ["day", 86400],
  ["hour", 3600],
  ["minute", 60],
];

/** "3 hours ago", "yesterday", "now" in the UI language; "" for no value or one that is not a date. */
export function relativeTime(value: string | null, now = Date.now()): string {
  const diff = value ? Math.round((new Date(value).getTime() - now) / 1000) : Number.NaN;
  if (Number.isNaN(diff)) return "";
  const rtf = new Intl.RelativeTimeFormat(intlLocale, { numeric: "auto" });
  for (const [unit, seconds] of UNITS) {
    if (Math.abs(diff) >= seconds) return rtf.format(Math.round(diff / seconds), unit);
  }
  return rtf.format(0, "second");
}

/** The exact local time, for a tooltip. */
export function exactTime(value: string): string {
  return new Date(value).toLocaleString(intlLocale, { dateStyle: "medium", timeStyle: "medium" });
}

/** What to call a user: the display name, else the username. */
export function userName(u: Pick<AdminUser, "display_name" | "username">): string {
  return u.display_name || u.username;
}

/** The line under the name: the username and the email, each only when it adds something (an Okta username is often the email). */
export function userSubline(u: Pick<AdminUser, "display_name" | "username" | "email">): string {
  const parts = [u.username, u.email].filter((p): p is string => !!p && p !== userName(u));
  return [...new Set(parts)].join(" · ");
}

/** Where the account comes from: "oidc" is the identity provider, which this product names Okta. */
export function sourceLabel(source: string): string {
  if (source === "oidc") return t("Okta");
  return source === "local" ? t("Local") : source;
}

/** A role's name; a role this page does not know is shown as the server spells it. */
export function roleLabel(role: string): string {
  switch (role) {
    case "admin":
      return t("Admin");
    case "operator":
      return t("Operator");
    case "approver":
      return t("Approver");
  }
  return role;
}

// The sentences the server answers a refused disable with (409, server/admin_users.go). It sends no code, only the
// sentence, so these are matched whole; anything else is shown as the server wrote it.
const SELF = "You cannot disable your own account";
const LAST_BREAK_GLASS = "The last enabled break-glass account cannot be disabled";
const LAST_ADMIN = "The last enabled admin cannot be disabled";

/** The server's refusal of a user change, explained: what it means and what to do. */
export function userConflictText(serverMessage: string): string {
  switch (serverMessage) {
    case SELF:
      return t("You cannot disable your own account. Ask another admin to do it.");
    case LAST_BREAK_GLASS:
      return t(
        "This is the last enabled break-glass account, the way back in if single sign-on fails. It cannot be disabled.",
      );
    case LAST_ADMIN:
      return t("This is the last enabled admin. Make another user an admin in Okta first, then try again.");
  }
  return serverMessage;
}
