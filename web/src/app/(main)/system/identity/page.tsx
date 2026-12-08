"use client";

import { ShieldAlertIcon } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useAdminGate, useCurrentUser } from "@/hooks/use-current-user";
import { useQueryState } from "@/hooks/use-query-state";
import { t } from "@/i18n";

import { AuditTab } from "./_components/audit-tab";
import { AuthTab } from "./_components/auth-tab";
import { UsersTab } from "./_components/users-tab";

// Stable reference: useQueryState lists it among its callback dependencies.
const TABS = ["auth", "users", "audit"] as const;

// System → Identity: how people sign in and who they are. Admins only. The server refuses everyone else
// on every route below, so the notice is a courtesy.
export default function IdentityPage() {
  // The user is only asked for to tell "not loaded yet" from "not an admin"; the gate answers the rest.
  const user = useCurrentUser();
  const { isAdmin } = useAdminGate();
  const [tab, setTab] = useQueryState("tab", "auth", TABS);

  // The tabs are only mounted for an admin, so a non-admin's page makes no request.
  function content() {
    if (user === null) return <p className="text-muted-foreground text-sm">{t("Loading…")}</p>;
    if (!isAdmin) {
      return (
        <Alert>
          <ShieldAlertIcon />
          <AlertTitle>{t("Only admins can manage identity")}</AlertTitle>
          <AlertDescription>
            {t("Ask an ARTEX admin to change how people sign in or to look at the users.")}
          </AlertDescription>
        </Alert>
      );
    }
    return (
      <Tabs value={tab} onValueChange={setTab} className="flex flex-col gap-4">
        <TabsList>
          <TabsTrigger value="auth">{t("Authentication")}</TabsTrigger>
          <TabsTrigger value="users">{t("Users")}</TabsTrigger>
          <TabsTrigger value="audit">{t("Audit log")}</TabsTrigger>
        </TabsList>
        <TabsContent value="auth">
          <AuthTab />
        </TabsContent>
        <TabsContent value="users">
          <UsersTab />
        </TabsContent>
        <TabsContent value="audit">
          <AuditTab />
        </TabsContent>
      </Tabs>
    );
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{t("Identity")}</h1>
        <p className="text-muted-foreground text-sm">
          {t("How people sign in to ARTEX, and who they are · single sign-on setup, users and the sign-in audit log")}
        </p>
      </div>
      {content()}
    </div>
  );
}
