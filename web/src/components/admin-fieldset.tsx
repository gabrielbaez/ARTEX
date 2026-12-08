"use client";

import type * as React from "react";

import { useAdminGate } from "@/hooks/use-current-user";
import { t } from "@/i18n";

// AdminFieldset is a region of write controls only an admin may use. For anyone
// else the browser disables every input, switch and button inside it, and a line
// above says why. The region keeps its layout (display: contents), and what is
// outside it, such as the tabs that choose what to look at, still works. The
// server refuses the writes either way.
export function AdminFieldset({ children }: { children: React.ReactNode }) {
  const { isAdmin } = useAdminGate();
  return (
    <>
      {!isAdmin && <p className="text-muted-foreground mx-4 mt-2 text-xs">{t("Only admins can change this")}</p>}
      <fieldset disabled={!isAdmin} className="contents">
        {children}
      </fieldset>
    </>
  );
}
