"use client";

import { useEffect, useState } from "react";

import { t } from "@/i18n";
import { api } from "@/lib/api";
import { auth, type CurrentUser, hasRole, type Role } from "@/lib/auth";

// One /me request per token, shared by every component that asks: the sidebar,
// the approval buttons and the rest render many times a page. A failed request
// is forgotten so the next render asks again.
let shared: { token: string; user: Promise<CurrentUser> } | null = null;

function fetchCurrentUser(token: string): Promise<CurrentUser> {
  if (shared?.token !== token) {
    const user = api.me();
    shared = { token, user };
    user.catch(() => {
      if (shared?.user === user) shared = null;
    });
  }
  return shared.user;
}

// useCurrentUser returns the user of the session in this browser, as the server
// says (GET /api/auth/me), not as the token's payload says; null until the
// answer arrives, and when it cannot be read. It asks again when the stored
// token changes, so a different sign-in is never shown as the previous user.
export function useCurrentUser(): CurrentUser | null {
  const token = auth.getToken();
  const [loaded, setLoaded] = useState<{ token: string; user: CurrentUser } | null>(null);

  useEffect(() => {
    if (!token) return;
    let live = true;
    fetchCurrentUser(token)
      .then((user) => {
        if (live) setLoaded({ token, user });
      })
      .catch(() => {
        // A 401 already sent the browser to /login (apiFetch); any other
        // failure leaves the placeholder.
      });
    return () => {
      live = false;
    };
  }, [token]);

  return loaded && loaded.token === token ? loaded.user : null;
}

// useHasRole is whether the signed-in user holds the role; false until /me has
// answered, so a control that needs a role stays hidden or disabled rather than
// flashing on.
export function useHasRole(role: Role): boolean {
  return hasRole(useCurrentUser(), role);
}

// useAdminGate is the same for what only an admin may change: global
// configuration and shared secrets (agents, skills, interception rules).
export function useAdminGate(): { isAdmin: boolean; title: string | undefined } {
  const isAdmin = useHasRole("admin");
  return { isAdmin, title: isAdmin ? undefined : t("Only admins can change this") };
}

// useDecideGate is the gate on every control that grants a worker egress: the
// approve and deny buttons, and the edits that approve scope or switch the
// target gate off. canDecide is whether the user is an approver; title is what
// a control disabled for them says, and undefined when it is enabled. The
// server refuses everyone else, so this only spares the click.
export function useDecideGate(): { canDecide: boolean; title: string | undefined } {
  const canDecide = useHasRole("approver");
  return { canDecide, title: canDecide ? undefined : t("Only approvers can decide") };
}
