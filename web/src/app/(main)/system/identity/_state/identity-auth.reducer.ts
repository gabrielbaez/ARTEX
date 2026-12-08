import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";
import type { IdentityConfig, IdentityConnectionTest, IdentityDraftInput, IdentityProvider } from "@/lib/types";

// The form fields of the draft, as text. The two limits are shown in the units an admin thinks in
// (hours, minutes) and sent in seconds.
export const FORM_FIELDS = [
  "issuer",
  "clientId",
  "clientSecret",
  "redirectUrl",
  "scopes",
  "groupsClaim",
  "adminGroup",
  "operatorGroup",
  "approverGroup",
  "sessionHours",
  "idleMinutes",
] as const;
export type FormField = (typeof FORM_FIELDS)[number];
export type DraftForm = Record<FormField, string>;

// The names the server uses in a 400's `field`, and the form field each one belongs to.
const SERVER_FIELDS: Record<string, FormField> = {
  issuer: "issuer",
  client_id: "clientId",
  client_secret: "clientSecret",
  redirect_url: "redirectUrl",
  scopes: "scopes",
  groups_claim: "groupsClaim",
  admin_group: "adminGroup",
  operator_group: "operatorGroup",
  approver_group: "approverGroup",
  session_ttl_seconds: "sessionHours",
  idle_ttl_seconds: "idleMinutes",
};

/** The form field a server `field` name stands for; null for a name this page has no field for. */
export function fieldForServer(name: string | undefined): FormField | null {
  return name !== undefined && Object.hasOwn(SERVER_FIELDS, name) ? SERVER_FIELDS[name] : null;
}

/**
 * The codes the callback of a test sign-in puts in /system/identity/?test=<code> (server/oidc_draft.go): "ok",
 * the sign-in error codes, and the ones only a test has.
 */
export const TEST_LOGIN_CODES = [
  "ok",
  "state",
  "provider",
  "token",
  "unavailable",
  "rate_limited",
  "stale",
  "groups",
  "not_admin",
  "session",
] as const;

export type ConnectionCheck = { revision: number; result: IdentityConnectionTest };

export type IdentityRequestKey = "load" | "save" | "discard" | "connection" | "testLogin" | "activate";

export type IdentityAuthState = {
  config: IdentityConfig | null;
  /** What the saved draft shows, or the active provider's settings when no draft exists yet. Dirty = form differs. */
  base: DraftForm;
  form: DraftForm;
  /** Server messages of a rejected save, by field; an edit of the field clears its message. */
  errors: Partial<Record<FormField, string>>;
  /** The last connection check, and the draft revision it was run for. */
  connection: ConnectionCheck | null;
  /** The code of a test sign-in that just returned (?test=<code>); null once dismissed. Read it with shownTestOutcome. */
  testOutcome: string | null;
  /**
   * A typed client secret was dropped because the issuer or client ID moved under it (a reload after a 409): the
   * secret has to be typed again for the settings that are shown now.
   */
  secretReentry: boolean;
  requests: Requests<IdentityRequestKey>;
};

export type IdentityAuthAction =
  | RequestAction<IdentityRequestKey>
  // keepTyped: a reload after a 409 keeps the values the admin typed (fields that differ from the old base).
  | { type: "configLoaded"; config: IdentityConfig; keepTyped: boolean }
  | { type: "fieldChanged"; field: FormField; value: string }
  | { type: "draftSaved"; draft: IdentityProvider }
  | { type: "fieldsRejected"; errors: Partial<Record<FormField, string>> }
  | { type: "connectionChecked"; revision: number; result: IdentityConnectionTest }
  | { type: "testOutcomeReceived"; code: string }
  | { type: "testOutcomeDismissed" };

const SECONDS_PER_HOUR = 3600;
const SECONDS_PER_MINUTE = 60;

// text shows a number without trailing zeros: 8 not "8.0000", 0.25 not "0.2500".
function text(n: number, digits: number): string {
  return String(Number(n.toFixed(digits)));
}

/** The form a provider row shows. The client secret is never part of it: it is write-only. */
export function formFromProvider(p: IdentityProvider): DraftForm {
  return {
    issuer: p.issuer,
    clientId: p.client_id,
    clientSecret: "",
    redirectUrl: p.redirect_url,
    scopes: p.scopes,
    groupsClaim: p.groups_claim,
    adminGroup: p.admin_group,
    operatorGroup: p.operator_group,
    approverGroup: p.approver_group,
    sessionHours: text(p.session_ttl_seconds / SECONDS_PER_HOUR, 4),
    idleMinutes: text(p.idle_ttl_seconds / SECONDS_PER_MINUTE, 2),
  };
}

/** The form for a first draft: the server's defaults, and the callback address it knows. */
export function blankForm(callbackUrl: string): DraftForm {
  return {
    issuer: "",
    clientId: "",
    clientSecret: "",
    redirectUrl: callbackUrl,
    scopes: "openid profile email",
    groupsClaim: "groups",
    adminGroup: "",
    operatorGroup: "",
    approverGroup: "",
    sessionHours: "8",
    idleMinutes: "60",
  };
}

/** The provider row the form shows: the draft, else the active provider (a new draft starts from it), else none. */
export function shownProvider(config: IdentityConfig | null): IdentityProvider | null {
  return config?.draft ?? config?.active ?? null;
}

function baseForm(config: IdentityConfig): DraftForm {
  const row = shownProvider(config);
  return row ? formFromProvider(row) : blankForm(config.callback_url);
}

export function initIdentityAuthState(): IdentityAuthState {
  const blank = blankForm("");
  return {
    config: null,
    base: blank,
    form: blank,
    errors: {},
    connection: null,
    testOutcome: null,
    secretReentry: false,
    requests: createRequests(["load", "save", "discard", "connection", "testLogin", "activate"]),
  };
}

export function identityAuthReducer(state: IdentityAuthState, action: IdentityAuthAction): IdentityAuthState {
  if (isRequestAction<IdentityRequestKey>(action)) {
    return setSlice(state, "requests", requestReducer(state.requests, action));
  }
  switch (action.type) {
    case "configLoaded": {
      const base = baseForm(action.config);
      if (!action.keepTyped) {
        return { ...state, config: action.config, base, form: base, errors: {}, secretReentry: false };
      }
      // Keep what the admin typed (a field that differs from the base they were editing); everything else takes the new base.
      const form = { ...base };
      for (const f of FORM_FIELDS) if (state.form[f] !== state.base[f]) form[f] = state.form[f];
      // A secret typed for the issuer and client ID that were shown must not be saved against others: if another
      // admin moved either, drop it and ask for it again.
      const moved = base.issuer !== state.base.issuer || base.clientId !== state.base.clientId;
      const dropped = moved && state.form.clientSecret !== "";
      if (dropped) form.clientSecret = "";
      return {
        ...state,
        config: action.config,
        base,
        form,
        secretReentry: dropped || (state.secretReentry && form.clientSecret === ""),
      };
    }
    case "fieldChanged": {
      // The form is locked while a save is in flight: the save's answer replaces the form, so an edit made
      // meanwhile would be lost without having been sent.
      if (state.requests.save.pending) return state;
      const { [action.field]: _cleared, ...errors } = state.errors;
      return { ...state, form: { ...state.form, [action.field]: action.value }, errors };
    }
    case "draftSaved": {
      // The saved form is the new base and the secret is dropped: it was sent once and is never kept.
      const base = formFromProvider(action.draft);
      const config = state.config && {
        ...state.config,
        draft: action.draft,
        callback_url: action.draft.redirect_url || state.config.callback_url,
      };
      return { ...state, config, base, form: base, errors: {}, testOutcome: null, secretReentry: false };
    }
    case "fieldsRejected":
      return { ...state, errors: action.errors };
    case "connectionChecked":
      return { ...state, connection: { revision: action.revision, result: action.result } };
    case "testOutcomeReceived":
      return { ...state, testOutcome: action.code };
    case "testOutcomeDismissed":
      return { ...state, testOutcome: null };
  }
}

// ---- derived values ----

/** Whether the form differs from what is saved (a typed secret counts). */
export function isDirty(state: IdentityAuthState): boolean {
  return FORM_FIELDS.some((f) => state.form[f] !== state.base[f]);
}

/**
 * Whether the client secret has to be typed: no secret is stored, or the issuer or client ID differ from the row
 * the stored one belongs to (the server never sends a stored secret to another issuer). The row is the draft, else
 * the active provider a new draft starts from.
 */
export function secretRequired(state: IdentityAuthState): boolean {
  const row = shownProvider(state.config);
  if (state.secretReentry && state.form.clientSecret === "") return true;
  if (!row?.client_secret_set) return true;
  return state.form.issuer.trim() !== row.issuer || state.form.clientId.trim() !== row.client_id;
}

// seconds is a limit field's value in seconds. A value that was not touched keeps the exact seconds it came with, so
// saving never rounds a limit nobody edited. Anything that is not a number is 0, which the server refuses.
function seconds(value: string, baseValue: string, baseSeconds: number | undefined, unit: number): number {
  if (value === baseValue && baseSeconds !== undefined) return baseSeconds;
  const n = Number(value);
  return value.trim() !== "" && Number.isFinite(n) ? Math.round(n * unit) : 0;
}

/**
 * The body of the save: the form as sent to the server. The revision is the draft's from the last load (0 when
 * there is none yet).
 */
export function buildDraftInput(state: IdentityAuthState): IdentityDraftInput {
  const { form, base, config } = state;
  const row = shownProvider(config);
  return {
    revision: config?.draft?.revision ?? 0,
    issuer: form.issuer.trim(),
    client_id: form.clientId.trim(),
    client_secret: form.clientSecret,
    redirect_url: form.redirectUrl.trim(),
    scopes: form.scopes.trim(),
    groups_claim: form.groupsClaim.trim(),
    admin_group: form.adminGroup.trim(),
    operator_group: form.operatorGroup.trim(),
    approver_group: form.approverGroup.trim(),
    session_ttl_seconds: seconds(form.sessionHours, base.sessionHours, row?.session_ttl_seconds, SECONDS_PER_HOUR),
    idle_ttl_seconds: seconds(form.idleMinutes, base.idleMinutes, row?.idle_ttl_seconds, SECONDS_PER_MINUTE),
  };
}

/** The connection check that belongs to the draft as it is now; one run for another revision is out of date. */
export function currentConnection(state: IdentityAuthState): IdentityConnectionTest | null {
  const draft = state.config?.draft;
  return draft && state.connection?.revision === draft.revision ? state.connection.result : null;
}

/** Why a test sign-in cannot start now, or null when it can: it covers the saved revision only. */
export type TestLoginBlock = "no_draft" | "unsaved";
export function testLoginBlock(state: IdentityAuthState): TestLoginBlock | null {
  if (!state.config?.draft) return "no_draft";
  return isDirty(state) ? "unsaved" : null;
}

// Whether the draft passed a test sign-in by the signed-in admin (meId): the check both the button and the
// explanation of a refusal rest on. The server compares the user id, so this does too.
function testedBy(draft: IdentityProvider, meId: number | null): "ok" | "not_tested" | "other_admin" {
  if (!draft.tested) return "not_tested";
  return draft.tested_by_user_id !== null && draft.tested_by_user_id === meId ? "ok" : "other_admin";
}

/**
 * The test sign-in result to show for a returned code, or "unreadable" for a code this page does not know. "Passed"
 * is believed only when the draft as loaded says it is tested by the signed-in admin: a link someone sends cannot
 * make the page claim a pass.
 */
export function shownTestOutcome(state: IdentityAuthState, meId: number | null): string | null {
  const code = state.testOutcome;
  if (code === null) return null;
  if (!(TEST_LOGIN_CODES as readonly string[]).includes(code)) return "unreadable";
  const draft = state.config?.draft;
  if (code === "ok" && !(draft && testedBy(draft, meId) === "ok")) return "unreadable";
  return code;
}

/**
 * Why the draft cannot be activated now, or null when it can: it is saved, and the signed-in admin (meId) passed a
 * test sign-in for exactly this revision. The server decides again; this only spares the click.
 */
export type ActivationBlock = "no_draft" | "unsaved" | "not_tested" | "other_admin";
export function activationBlock(state: IdentityAuthState, meId: number | null): ActivationBlock | null {
  const draft = state.config?.draft;
  if (!draft) return "no_draft";
  if (isDirty(state)) return "unsaved";
  const status = testedBy(draft, meId);
  return status === "ok" ? null : status;
}

/**
 * Why the server refused an activation (409), read from the draft as reloaded after it: `sent` is the revision the
 * request carried. The server answers one fixed body for all of these.
 */
export type ActivationConflict = "gone" | "changed" | "not_tested" | "other_admin" | "unknown";
export function activationConflict(
  sent: number,
  fresh: IdentityProvider | null,
  meId: number | null,
): ActivationConflict {
  if (!fresh) return "gone";
  if (fresh.revision !== sent) return "changed";
  const status = testedBy(fresh, meId);
  return status === "ok" ? "unknown" : status;
}
