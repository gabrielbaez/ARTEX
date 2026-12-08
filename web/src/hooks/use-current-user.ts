"use client";

import { useEffect, useState } from "react";

import { api } from "@/lib/api";
import { auth, type CurrentUser } from "@/lib/auth";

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
    api
      .me()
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
