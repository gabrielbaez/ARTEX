"use client";

import { CopyButton } from "@/components/copy-button";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import type { IdentityConfig, IdentityProvider } from "@/lib/types";

// formatLimit shows a session limit the way an admin thinks of it: whole hours, else whole minutes.
export function formatLimit(seconds: number): string {
  if (seconds % 3600 === 0) return t("{count} h", { count: seconds / 3600 });
  if (seconds % 60 === 0) return t("{count} min", { count: seconds / 60 });
  return t("{count} s", { count: seconds });
}

function Row({ label, value, mono = true }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="grid gap-0.5">
      <dt className="text-muted-foreground text-xs">{label}</dt>
      <dd className={`text-sm break-all ${mono ? "font-mono" : ""}`}>{value || "—"}</dd>
    </div>
  );
}

// StatusCard is the mode in use and where the draft stands.
export function StatusCard({ config }: { config: IdentityConfig }) {
  const { draft } = config;
  const sso = config.mode === "oidc";
  return (
    <Card className="gap-3">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2 text-base">
          {sso ? t("Single sign-on (Okta)") : t("Password sign-in")}
          <Badge variant={sso ? "default" : "secondary"}>{t("In use")}</Badge>
        </CardTitle>
        <CardDescription>
          {sso
            ? t("Everyone signs in through Okta. Password sign-in, first-time setup and password change are closed.")
            : t("Everyone signs in with the ARTEX account and its password. Single sign-on is not set up.")}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-wrap items-center gap-2 text-sm">
        {draft === null ? (
          <span className="text-muted-foreground">{t("No draft")}</span>
        ) : (
          <>
            <span>{t("Draft revision {revision}", { revision: draft.revision })}</span>
            {draft.tested ? (
              <Badge variant="secondary">
                {draft.tested_by ? t("Tested by {name}", { name: draft.tested_by }) : t("Tested")}
              </Badge>
            ) : (
              <Badge variant="outline">{t("Not tested")}</Badge>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}

// ActiveConfigCard is the provider sign-in uses now, read only. The client secret is never shown, only whether one is stored.
export function ActiveConfigCard({ active }: { active: IdentityProvider | null }) {
  return (
    <Card className="gap-3">
      <CardHeader>
        <CardTitle className="text-base">{t("Active configuration")}</CardTitle>
      </CardHeader>
      <CardContent>
        {active === null ? (
          <p className="text-muted-foreground text-sm">{t("No provider is active.")}</p>
        ) : (
          <dl className="grid gap-3 sm:grid-cols-2">
            <Row label={t("Issuer")} value={active.issuer} />
            <Row label={t("Client ID")} value={active.client_id} />
            <Row label={t("Client secret")} value={active.client_secret_set ? t("Set") : t("Not set")} mono={false} />
            <Row label={t("Redirect URL")} value={active.redirect_url} />
            <Row label={t("Scopes")} value={active.scopes} />
            <Row label={t("Groups claim")} value={active.groups_claim} />
            <Row
              label={t("Group mappings")}
              mono={false}
              value={[
                t("admin: {group}", { group: active.admin_group || t("none") }),
                t("operator: {group}", { group: active.operator_group || t("none") }),
                t("approver: {group}", { group: active.approver_group || t("none") }),
              ].join(" · ")}
            />
            <Row
              label={t("Session limits")}
              mono={false}
              value={t("{session} in total, {idle} idle", {
                session: formatLimit(active.session_ttl_seconds),
                idle: formatLimit(active.idle_ttl_seconds),
              })}
            />
          </dl>
        )}
      </CardContent>
    </Card>
  );
}

// CallbackCard is the address to register at the provider, built by the server (never from this page's address).
export function CallbackCard({ url }: { url: string }) {
  return (
    <Card className="gap-3">
      <CardHeader>
        <CardTitle className="text-base">{t("Callback URL")}</CardTitle>
        <CardDescription>
          {t(
            "Register exactly this address as the sign-in redirect URI of the Okta application (type Web, grant Authorization Code with PKCE).",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-wrap items-center gap-2">
        {url ? (
          <>
            <code className="bg-muted rounded px-2 py-1 font-mono text-sm break-all">{url}</code>
            <CopyButton text={url} />
          </>
        ) : (
          <p className="text-muted-foreground text-sm">
            {t("No address is known yet. Set the redirect URL in the draft, or the public base URL in Notifications.")}
          </p>
        )}
      </CardContent>
    </Card>
  );
}
