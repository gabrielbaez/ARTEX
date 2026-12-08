"use client";

import * as React from "react";

import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { IdentityConfig } from "@/lib/types";

import { ActiveConfigCard, CallbackCard, StatusCard } from "./status-cards";

// The Authentication tab: the sign-in mode, the provider in use and the address to register at it.
export function AuthTab() {
  const [config, setConfig] = React.useState<IdentityConfig | null>(null);
  const [error, setError] = React.useState("");

  const load = React.useCallback(() => {
    setError("");
    api
      .identity()
      .then(setConfig)
      .catch((e) => {
        setError((e as Error).message);
        toast.error(t("Failed to load identity settings: {error}", { error: (e as Error).message }));
      });
  }, []);
  React.useEffect(() => {
    load();
  }, [load]);

  if (config === null) {
    return error ? (
      <div className="flex items-center gap-3 text-sm">
        <span className="text-destructive">{error}</span>
        <Button size="sm" variant="outline" onClick={load}>
          {t("Retry")}
        </Button>
      </div>
    ) : (
      <p className="text-muted-foreground text-sm">{t("Loading…")}</p>
    );
  }

  return (
    <div className="grid gap-4">
      <StatusCard config={config} />
      <ActiveConfigCard active={config.active} />
      <CallbackCard url={config.callback_url} />
    </div>
  );
}
