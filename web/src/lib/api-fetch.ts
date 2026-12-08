import { t } from "@/i18n";
import { clearSession } from "@/lib/auth";

export function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem("artex_token");
}

// ErrorBody is what an error response carries besides its {error}: the request field a 400 is about, a fixed
// reason code and a sentence on what to fix, as the identity admin API writes them.
export type ErrorBody = { field?: string; reason?: string; detail?: string };

// ApiError is what http() throws for a non-2xx response: the message is the
// server's {error} (or "METHOD path: status"), and status lets callers tell
// failures apart. field, reason and detail are the body's, when it has them.
export class ApiError extends Error {
  status: number;
  field?: string;
  reason?: string;
  detail?: string;
  constructor(message: string, status: number, body: ErrorBody = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.field = body.field;
    this.reason = body.reason;
    this.detail = body.detail;
  }
}

// ForbiddenError is thrown for a 403: the session is valid but may not do this.
// It is an ApiError with status 403, so existing status checks keep working,
// and its message is ready to show in a toast.
export class ForbiddenError extends ApiError {
  constructor(message: string) {
    super(message, 403);
    this.name = "ForbiddenError";
  }
}

// errorPayload reads a JSON error response: its {error} text, and the field, reason and detail it may carry.
// Anything that is not a non-blank string is left out, as is a body that is not JSON.
export async function errorPayload(r: Response): Promise<ErrorBody & { error?: string }> {
  try {
    const p = (await r.json()) as Record<string, unknown>;
    const text = (v: unknown) => (typeof v === "string" && v.trim() ? v.trim() : undefined);
    return { error: text(p.error), field: text(p.field), reason: text(p.reason), detail: text(p.detail) };
  } catch {
    return {};
  }
}

// errorMessage returns the server's {error} text, or fallback for an empty or
// non-JSON error response.
export async function errorMessage(r: Response, fallback: string): Promise<string> {
  return (await errorPayload(r)).error ?? fallback;
}

// apiFetch sends a request to /api<path> with the session token. Every API
// call goes through it, so a 401 and a 403 are handled in one place:
//   - 401: the session is gone. clearSession() sends the browser to /login
//     and the call throws. /auth/login is the exception: its 401 means bad
//     credentials, so the caller gets the server message and the session stays.
//     So is /auth/oidc/exchange: its 401 means the sign-in code is spent or
//     expired, and there is no session to lose.
//   - 403: throws ForbiddenError, never signs out. The server's fixed
//     "Forbidden" (a role the session lacks) becomes the same plain sentence
//     everywhere; any other 403 keeps its own message, such as the wrong
//     current password on change-password.
// Any other response is returned for the caller to read.
export async function apiFetch(path: string, init?: RequestInit): Promise<Response> {
  const token = getToken();
  const r = await fetch(`/api${path}`, {
    ...init,
    credentials: "same-origin",
    redirect: "error",
    headers: {
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  if (r.status === 401) {
    // /auth/login answers 401 for bad credentials and /auth/oidc/exchange for a
    // bad code; every other 401 is an expired session. A wrong current password
    // on change-password is a 403.
    if (path === "/auth/login" || path === "/auth/oidc/exchange") {
      throw new ApiError(await errorMessage(r, t("Unauthorized")), 401);
    }
    clearSession();
    throw new Error(t("Unauthorized"));
  }
  if (r.status === 403) {
    const message = await errorMessage(r, `${init?.method ?? "GET"} ${path}: ${r.status}`);
    throw new ForbiddenError(message === "Forbidden" ? t("You don't have permission") : message);
  }
  return r;
}

// orIfForbidden is the answer of a read the session may not make, for a screen
// that can do without it (the dashboard shows what it can): a 403 gives
// fallback, every other failure is still thrown.
export function orIfForbidden<T>(read: Promise<T>, fallback: T): Promise<T> {
  return read.catch((e: unknown) => {
    if (e instanceof ForbiddenError) return fallback;
    throw e;
  });
}

// signOut revokes the server session (POST /api/auth/logout), then drops the
// token and the route-guard cookie and goes to /login. A failed or slow logout
// (given up after SIGN_OUT_TIMEOUT_MS) still signs out here: the token leaves
// this browser either way.
const SIGN_OUT_TIMEOUT_MS = 5000;

export async function signOut(): Promise<void> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), SIGN_OUT_TIMEOUT_MS);
  try {
    await apiFetch("/auth/logout", { method: "POST", signal: ctl.signal });
  } catch {
    // Ignored, see above.
  } finally {
    clearTimeout(timer);
  }
  clearSession();
}
