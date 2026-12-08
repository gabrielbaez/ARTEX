const TOKEN_KEY = "artex_token";
const COOKIE_MAX_AGE = 7 * 24 * 60 * 60; // 7 days (seconds)

// CurrentUser is the signed-in user, exactly as GET /api/auth/me answers
// (api.me, use-current-user). Nothing here is read from the token.
//
// roles lists every binding of the user, as /me does; only a global one
// (company_id null) grants anything yet, so read them through hasRole.
// Role is a role name, as the server spells it (db.RoleAdmin and the like).
export type Role = "admin" | "operator" | "approver";

export interface RoleBinding {
  role: string;
  company_id: number | null;
  source: string;
}

export interface CurrentUser {
  id: number;
  username: string;
  display_name: string;
  email: string | null;
  source: string;
  is_break_glass: boolean;
  roles: RoleBinding[];
}

// hasRole is whether the user holds the role globally. It only decides what the
// console shows: the server checks the role again on every request, so a stale
// answer here costs a refused click, never access. Admin does not imply
// approver, exactly as on the server.
export function hasRole(user: CurrentUser | null, role: Role): boolean {
  return !!user?.roles?.some((b) => b.role === role && b.company_id == null);
}

// SsoResult is how a single sign-on attempt ended, as /login/ receives it: a
// one-time code to trade for the session, or one of the error codes the server
// uses (the same list as the sso* constants in server/oidc.go).
export type SsoResult = { handoff: string } | { error: string };

const SSO_ERRORS = ["state", "provider", "token", "groups", "disabled", "rate_limited", "unavailable"];

// clearTokenCookie expires the route-guard cookie with the same attributes
// setToken uses, so every path that ends a session leaves no cookie behind.
function clearTokenCookie(): void {
  const secure = window.location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `${TOKEN_KEY}=; path=/; max-age=0; SameSite=Lax${secure}`;
}

// clearSession ends the session after the API answered 401: it drops the
// stored token and the route-guard cookie and sends the browser to /login.
export function clearSession(): void {
  if (typeof window === "undefined") return;
  localStorage.removeItem(TOKEN_KEY);
  clearTokenCookie();
  window.location.href = "/login";
}

export const auth = {
  getToken(): string | null {
    if (typeof window === "undefined") return null;
    // Mock demo: no real login; return a fake token so the route guard allows going straight into the main UI.
    return localStorage.getItem(TOKEN_KEY) ?? (process.env.NEXT_PUBLIC_MOCK === "1" ? "mock-demo" : null);
  },

  setToken(token: string): void {
    localStorage.setItem(TOKEN_KEY, token);
    // Also write a cookie for the Next.js route guard (src/proxy.ts), which only
    // checks that it is present. It holds a marker, not the token: the API takes
    // the session from the Authorization header only, and a cookie the browser
    // sends on its own must not carry a credential.
    const secure = window.location.protocol === "https:" ? "; Secure" : "";
    document.cookie = `${TOKEN_KEY}=1; path=/; max-age=${COOKIE_MAX_AGE}; SameSite=Lax${secure}`;
  },

  clearToken(): void {
    localStorage.removeItem(TOKEN_KEY);
    clearTokenCookie();
  },

  // takeSsoResult reads what the single sign-on redirect left in the fragment of
  // /login/ and removes it from the address bar and the history entry at once.
  // A fragment is never sent to a server, which is why the handoff code travels
  // there. Anything that is not a well-formed handoff code or one of the
  // server's fixed error codes is ignored.
  takeSsoResult(): SsoResult | null {
    if (typeof window === "undefined" || !window.location.hash) return null;
    const params = new URLSearchParams(window.location.hash.slice(1));
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
    const handoff = params.get("handoff");
    if (handoff && /^[A-Za-z0-9_-]{20,128}$/.test(handoff)) return { handoff };
    const error = params.get("sso_error");
    if (error && SSO_ERRORS.includes(error)) return { error };
    return null;
  },
};
