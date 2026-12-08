import { t } from "@/i18n";

import type { ActivationBlock, ActivationConflict, TestLoginBlock } from "../_state/identity-auth.reducer";

// Every sentence the Authentication tab shows about a test, an activation and why a button is off lives here, so
// each code the server can answer with has one message and a test can check that none is missing.

export type OutcomeTone = "success" | "error";
export type Outcome = { tone: OutcomeTone; title: string; next: string };

/** What a test sign-in's return code means, and what to do next. An unknown code shows a generic message, never the code. */
export function testLoginOutcome(code: string): Outcome {
  switch (code) {
    case "ok":
      return {
        tone: "success",
        title: t("Test sign-in passed"),
        next: t(
          "The draft is tested at this revision by you. You can activate it, as long as you do not change it first.",
        ),
      };
    case "state":
      return {
        tone: "error",
        title: t("The test sign-in did not start in this browser"),
        next: t(
          "Start the test sign-in again and finish it in the same browser within a few minutes. Do not reload the Okta page or open its link elsewhere.",
        ),
      };
    case "provider":
      return {
        tone: "error",
        title: t("Okta refused the sign-in or could not be used"),
        next: t(
          "Check the client ID and the client secret, that the redirect URL is registered in the Okta application, and that your Okta user is assigned to the application. Test the connection to check the issuer address.",
        ),
      };
    case "token":
      return {
        tone: "error",
        title: t("The ID token could not be verified"),
        next: t(
          "Check that the client ID belongs to this application and that the issuer is the authorization server that signs its tokens. Then try again.",
        ),
      };
    case "unavailable":
      return {
        tone: "error",
        title: t("ARTEX could not finish the test"),
        next: t("A store or the clock of this server failed. Try again; if it keeps failing, look at the server logs."),
      };
    case "rate_limited":
      return {
        tone: "error",
        title: t("Too many sign-in attempts"),
        next: t("Wait a minute, then start the test sign-in again."),
      };
    case "stale":
      return {
        tone: "error",
        title: t("The draft changed during the test"),
        next: t(
          "A test counts for the saved revision only. Do not edit the draft while a test runs; start the test sign-in again.",
        ),
      };
    case "groups":
      return {
        tone: "error",
        title: t("The groups claim is not a list of group names"),
        next: t(
          "In Okta, make sure the ID token has a claim with the name entered as the groups claim, holding an array of group names (a Groups claim on the authorization server).",
        ),
      };
    case "not_admin":
      return {
        tone: "error",
        title: t("Your Okta account does not map to the admin role"),
        next: t(
          "Your account is not in the admin group the draft maps. Check the admin group name and that your Okta user is assigned to it.",
        ),
      };
    case "session":
      return {
        tone: "error",
        title: t("Your ARTEX session ended during the test"),
        next: t("Sign in to ARTEX again as an admin, then start the test sign-in again."),
      };
  }
  // Also "unreadable" (shownTestOutcome): the code is not echoed, it came from the address bar.
  return {
    tone: "error",
    title: t("The test sign-in result could not be read"),
    next: t("Start the test sign-in again. If it keeps happening, look at the identity audit log."),
  };
}

/** The codes of POST .../draft/test: "ok" and the reasons the discovery can fail with (server/oidc_draft.go). */
export const CONNECTION_REASONS = [
  "ok",
  "refused",
  "endpoint",
  "issuer_mismatch",
  "unreachable",
  "discovery_failed",
] as const;

/** The heading of a connection check's result; the server's own sentence goes under it. */
export function connectionTitle(reason: string): string {
  switch (reason) {
    case "ok":
      return t("The provider answered");
    case "refused":
      return t("The issuer was refused");
    case "endpoint":
      return t("The provider's endpoints are missing or not https");
    case "issuer_mismatch":
      return t("The issuer does not match");
    case "unreachable":
      return t("The provider could not be reached");
    case "discovery_failed":
      return t("The provider's settings could not be read");
  }
  return t("The connection check failed ({reason})", { reason });
}

/** Why the Activate button is off. */
export function activationBlockText(block: ActivationBlock): string {
  switch (block) {
    case "no_draft":
      return t("There is no draft to activate.");
    case "unsaved":
      return t("Save the draft first: only a saved draft can be tested and activated.");
    case "not_tested":
      return t("Run a test sign-in on this revision first.");
    case "other_admin":
      return t("Another admin tested this revision. Activation needs your own passing test sign-in.");
  }
}

/** Why the test sign-in button is off. */
export function testLoginBlockText(block: TestLoginBlock): string {
  return block === "no_draft"
    ? t("Save a draft first.")
    : t("The test covers the saved draft only. Save your changes first.");
}

/** What to tell the admin when the server refused an activation. */
export function activationConflictText(conflict: ActivationConflict): string {
  switch (conflict) {
    case "gone":
      return t("There is no draft any more: someone discarded or activated it.");
    case "changed":
      return t("The draft changed since you loaded it. Review it and test it again.");
    case "not_tested":
      return t("The draft is not tested at its current revision. Run a test sign-in first.");
    case "other_admin":
      return t("The draft was tested by another admin. Run your own test sign-in.");
    case "unknown":
      return t("The draft could not be activated. Review it and try again.");
  }
}

/**
 * The address of a test sign-in as a full URL when it is https, else null: the server only accepts https endpoints, so
 * nothing else (javascript:, data:, http:) is ever navigated to. `base` resolves a relative address; `allowHttp` is
 * for the mock, which answers with a local address.
 */
export function redirectTarget(raw: string, base: string, allowHttp: boolean): string | null {
  try {
    const url = new URL(raw, base);
    return url.protocol === "https:" || (allowHttp && url.protocol === "http:") ? url.href : null;
  } catch {
    return null;
  }
}
