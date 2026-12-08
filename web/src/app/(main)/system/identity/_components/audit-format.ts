import { t } from "@/i18n";

// Labels of the audit log. The server writes a fixed set of event names and reason codes (server/audit.go,
// server/admin_identity.go, server/oidc.go, db/identity_*.go); a name this page does not know is shown as the server
// wrote it, so a new event is never hidden. A test fails when one of the names below has no label.

/** Every event name the server writes, in the order the filter lists them. */
export const AUDIT_EVENTS = [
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
] as const;

/** An event's name as people say it. */
export function eventLabel(event: string): string {
  switch (event) {
    case "auth.login":
      return t("Password sign-in");
    case "auth.oidc_login":
      return t("Okta sign-in");
    case "auth.logout":
      return t("Sign-out");
    case "session.revoked":
      return t("Sessions revoked");
    case "user.disabled":
      return t("User disabled");
    case "user.enabled":
      return t("User enabled");
    case "identity.draft_saved":
      return t("Draft saved");
    case "identity.draft_discarded":
      return t("Draft discarded");
    case "identity.test_connection":
      return t("Connection test");
    case "identity.test_login":
      return t("Test sign-in");
    case "identity.activated":
      return t("Single sign-on activated");
    case "identity.recovered":
      return t("Recovered from the host");
  }
  return event;
}

/** Every reason code an event can carry, from all the places that write one. */
export const AUDIT_REASONS = [
  // Password sign-in
  "bad_credentials",
  "disabled",
  "sso_active",
  "rate_limited",
  // Single sign-on sign-in and test sign-in
  "state",
  "provider",
  "token",
  "groups",
  "unavailable",
  "stale",
  "not_admin",
  "session",
  // Disabling a user
  "self",
  "last_break_glass",
  "last_admin",
  // Activating
  "not_tested",
  // Connection test
  "refused",
  "endpoint",
  "issuer_mismatch",
  "unreachable",
  "discovery_failed",
] as const;

/**
 * Why an event failed, in words, by the event it belongs to; empty for no reason. One code reads differently by event:
 * "groups" of a real sign-in is a claim that grants no role, of a test sign-in a claim that is not a list of names
 * (server/oidc.go, server/oidc_draft.go). "session" and "not_admin" are written by the test only.
 */
export function reasonLabel(event: string, reason: string): string {
  if (event === "identity.test_login" && reason === "groups") return t("The groups claim is not a list of names");
  switch (reason) {
    case "":
      return "";
    case "bad_credentials":
      return t("Wrong username or password");
    case "disabled":
      return t("Account is disabled");
    case "sso_active":
      return t("Password sign-in is off while single sign-on is active");
    case "rate_limited":
      return t("Too many attempts");
    case "state":
      return t("No valid sign-in attempt");
    case "provider":
      return t("The provider refused or could not be used");
    case "token":
      return t("The ID token did not verify");
    case "groups":
      return t("The groups claim grants no role");
    case "unavailable":
      return t("A store of this server failed");
    case "stale":
      return t("The draft changed during the test");
    case "not_admin":
      return t("The Okta account does not map to the admin role");
    case "session":
      return t("The admin who started the test no longer has an admin session");
    case "self":
      return t("Cannot act on your own account");
    case "last_break_glass":
      return t("Last enabled break-glass account");
    case "last_admin":
      return t("Last enabled admin");
    case "not_tested":
      return t("The draft was not tested at this revision");
    case "refused":
      return t("The issuer was refused");
    case "endpoint":
      return t("Endpoints missing or not https");
    case "issuer_mismatch":
      return t("The issuer does not match");
    case "unreachable":
      return t("The provider could not be reached");
    case "discovery_failed":
      return t("Discovery failed");
  }
  return reason;
}

/** One value of an event's detail as plain text. Never markup: the page renders it as a text node. */
function detailText(value: unknown): string {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (value === null || value === undefined) return "";
  return JSON.stringify(value);
}

/** The key/value lines of an event's detail, by key; none for an empty detail. */
export function detailRows(detail: Record<string, unknown> | null | undefined): [string, string][] {
  if (!detail) return [];
  return Object.keys(detail)
    .sort()
    .map((k) => [k, detailText(detail[k])]);
}
