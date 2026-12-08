"use client";

import * as React from "react";

import { Loader2Icon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Popover, PopoverContent, PopoverHeader, PopoverTitle, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { IdentityAuditEvent } from "@/lib/types";

import { ALL_EVENTS, AUDIT_PAGE_SIZE, auditReducer, initAuditState } from "../_state/audit.reducer";
import { AUDIT_EVENTS, detailRows, eventLabel, reasonLabel } from "./audit-format";
import { exactTime, utcTime } from "./time-format";

// The Audit tab: what happened to sign-in and accounts, newest first. The log is append-only on the server; this
// page only reads it.
export function AuditTab() {
  const [state, dispatch] = React.useReducer(auditReducer, undefined, initAuditState);
  const { events, nextBefore, filter, requests } = state;
  // Counts the first-page loads: an answer that is not the latest one (the filter changed meanwhile) is dropped.
  const latest = React.useRef(0);

  const load = React.useCallback(async (event: string) => {
    const id = ++latest.current;
    dispatch({ type: "request/started", key: "load" });
    try {
      const page = await api.identityAudit({ limit: AUDIT_PAGE_SIZE, event });
      if (id === latest.current) dispatch({ type: "firstPageLoaded", filter: event, page });
    } catch (e) {
      if (id !== latest.current) return;
      dispatch({ type: "request/failed", key: "load", error: (e as Error).message });
      toast.error(t("Failed to load the audit log: {error}", { error: (e as Error).message }));
    } finally {
      if (id === latest.current) dispatch({ type: "request/finished", key: "load" });
    }
  }, []);
  React.useEffect(() => {
    void load(filter);
  }, [load, filter]);

  async function loadMore() {
    if (nextBefore === null) return;
    dispatch({ type: "request/started", key: "more" });
    try {
      const page = await api.identityAudit({ before: nextBefore, limit: AUDIT_PAGE_SIZE, event: filter });
      dispatch({ type: "pageAppended", filter, after: nextBefore, page });
    } catch (e) {
      dispatch({ type: "request/failed", key: "more", error: (e as Error).message });
      toast.error(t("Failed to load the audit log: {error}", { error: (e as Error).message }));
    } finally {
      dispatch({ type: "request/finished", key: "more" });
    }
  }

  const busy = requests.load.pending || requests.more.pending;
  return (
    <div className="grid gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <Select
          value={filter === ALL_EVENTS ? "all" : filter}
          onValueChange={(v) => dispatch({ type: "filterChanged", filter: v === "all" ? ALL_EVENTS : v })}
        >
          <SelectTrigger size="sm" className="w-56" aria-label={t("Filter by event")}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t("All events")}</SelectItem>
            {AUDIT_EVENTS.map((e) => (
              <SelectItem key={e} value={e}>
                {eventLabel(e)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Button size="sm" variant="outline" disabled={busy} onClick={() => void load(filter)}>
          {requests.load.pending ? <Loader2Icon className="animate-spin" /> : <RefreshCwIcon />}
          {t("Refresh")}
        </Button>
      </div>

      {events === null && requests.load.error && (
        <div className="flex items-center gap-3 text-sm">
          <span className="text-destructive">{requests.load.error}</span>
          <Button size="sm" variant="outline" onClick={() => void load(filter)}>
            {t("Retry")}
          </Button>
        </div>
      )}
      {events === null && !requests.load.error && <p className="text-muted-foreground text-sm">{t("Loading…")}</p>}
      {events !== null && (
        <Card className="py-0">
          <CardContent className="px-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("Time")}</TableHead>
                  <TableHead>{t("Event")}</TableHead>
                  <TableHead>{t("Outcome")}</TableHead>
                  <TableHead>{t("Actor")}</TableHead>
                  <TableHead>{t("Subject")}</TableHead>
                  <TableHead>{t("Client address")}</TableHead>
                  <TableHead>{t("Reason")}</TableHead>
                  <TableHead className="text-right">{t("Details")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {events.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={8} className="text-center text-muted-foreground">
                      {t("No events")}
                    </TableCell>
                  </TableRow>
                )}
                {events.map((e) => (
                  <AuditRow key={e.id} event={e} />
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      {nextBefore !== null && (
        <div>
          <Button variant="outline" disabled={busy} onClick={() => void loadMore()}>
            {requests.more.pending && <Loader2Icon className="animate-spin" />}
            {t("Load more")}
          </Button>
        </div>
      )}
    </div>
  );
}

function AuditRow({ event: e }: { event: IdentityAuditEvent }) {
  const rows = detailRows(e.detail);
  return (
    <TableRow>
      <TableCell className="whitespace-nowrap">
        <Tooltip>
          <TooltipTrigger asChild>
            <time dateTime={e.at}>{exactTime(e.at)}</time>
          </TooltipTrigger>
          <TooltipContent>{utcTime(e.at)}</TooltipContent>
        </Tooltip>
      </TableCell>
      <TableCell>
        <div className="font-medium">{eventLabel(e.event)}</div>
        {eventLabel(e.event) !== e.event && <div className="text-muted-foreground text-xs">{e.event}</div>}
      </TableCell>
      <TableCell>
        <Badge variant={e.outcome === "success" ? "secondary" : "destructive"}>
          {e.outcome === "success" ? t("Success") : t("Failure")}
        </Badge>
      </TableCell>
      <TableCell>{e.actor_username || <span className="text-muted-foreground">—</span>}</TableCell>
      <TableCell>{e.subject_username || <span className="text-muted-foreground">—</span>}</TableCell>
      <TableCell className="font-mono text-xs">{e.client_ip || "—"}</TableCell>
      <TableCell>{reasonLabel(e.event, e.reason) || <span className="text-muted-foreground">—</span>}</TableCell>
      <TableCell className="text-right">
        {rows.length === 0 ? (
          <span className="text-muted-foreground">—</span>
        ) : (
          <Popover>
            <PopoverTrigger asChild>
              <Button size="sm" variant="ghost">
                {t("Details")}
              </Button>
            </PopoverTrigger>
            <PopoverContent align="end" className="w-80">
              <PopoverHeader>
                <PopoverTitle>{eventLabel(e.event)}</PopoverTitle>
              </PopoverHeader>
              {/* Text nodes only: a detail value comes from outside (a provider's name claim, a typed username). */}
              <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
                {rows.map(([k, v]) => (
                  <React.Fragment key={k}>
                    <dt className="font-mono text-muted-foreground">{k}</dt>
                    <dd className="break-all">{v}</dd>
                  </React.Fragment>
                ))}
              </dl>
            </PopoverContent>
          </Popover>
        )}
      </TableCell>
    </TableRow>
  );
}
