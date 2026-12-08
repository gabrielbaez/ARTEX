"use client";

import * as React from "react";

import { LifeBuoyIcon, Loader2Icon } from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useCurrentUser } from "@/hooks/use-current-user";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import type { AdminUser } from "@/lib/types";

import {
  confirmTarget,
  initUsersState,
  isActionBlocked,
  revokesOwnSession,
  type UserAction,
  usersReducer,
} from "../_state/users.reducer";
import {
  exactTime,
  relativeTime,
  roleLabel,
  sourceLabel,
  userConflictText,
  userName,
  userSubline,
} from "./users-format";

// The Users tab: who can sign in, from where, and the two things an admin can do about it (disable or enable an
// account, end its sessions). Roles are not edited here: they come from the identity provider's groups.
export function UsersTab() {
  const me = useCurrentUser();
  const meId = me ? me.id : null;
  const [state, dispatch] = React.useReducer(usersReducer, undefined, initUsersState);
  const { users, requests } = state;
  const target = confirmTarget(state);

  const load = React.useCallback(async () => {
    dispatch({ type: "request/started", key: "load" });
    try {
      dispatch({ type: "usersLoaded", users: await api.adminUsers() });
    } catch (e) {
      dispatch({ type: "request/failed", key: "load", error: (e as Error).message });
      toast.error(t("Failed to load users: {error}", { error: (e as Error).message }));
    } finally {
      dispatch({ type: "request/finished", key: "load" });
    }
  }, []);
  React.useEffect(() => {
    void load();
  }, [load]);

  // run does the confirmed change, then reloads the list (no polling, no local patching). A refusal the server
  // explains (409) is shown in full and the dialog closes: the list may have changed since it was loaded.
  async function run(action: UserAction, user: AdminUser) {
    dispatch({ type: "request/started", key: "action" });
    const name = userName(user);
    try {
      if (action === "revoke") {
        const { revoked } = await api.adminUserRevokeSessions(user.id);
        toast.success(t("Signed {name} out everywhere. Sessions ended: {count}.", { name, count: revoked }));
      } else {
        await api.adminUserSetDisabled(user.id, action === "disable");
        toast.success(action === "disable" ? t("Disabled {name}", { name }) : t("Enabled {name}", { name }));
      }
      dispatch({ type: "confirmClosed" });
      void load();
    } catch (e) {
      const message = (e as Error).message;
      dispatch({ type: "request/failed", key: "action", error: message });
      toast.error(e instanceof ApiError && e.status === 409 ? userConflictText(e.reason, message) : message);
      if (e instanceof ApiError && (e.status === 409 || e.status === 404)) {
        dispatch({ type: "confirmClosed" });
        void load();
      }
    } finally {
      dispatch({ type: "request/finished", key: "action" });
    }
  }

  if (users === null) {
    return requests.load.error ? (
      <div className="flex items-center gap-3 text-sm">
        <span className="text-destructive">{requests.load.error}</span>
        <Button size="sm" variant="outline" onClick={() => void load()}>
          {t("Retry")}
        </Button>
      </div>
    ) : (
      <p className="text-muted-foreground text-sm">{t("Loading…")}</p>
    );
  }

  const busy = requests.action.pending;
  return (
    <div className="grid gap-3">
      <p className="text-muted-foreground text-sm">{t("Roles come from Okta groups at each sign-in.")}</p>
      <Card className="py-0">
        <CardContent className="px-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t("User")}</TableHead>
                <TableHead>{t("Source")}</TableHead>
                <TableHead>{t("Roles")}</TableHead>
                <TableHead>{t("Status")}</TableHead>
                <TableHead>{t("Last sign-in")}</TableHead>
                <TableHead className="text-right">{t("Sessions")}</TableHead>
                <TableHead className="text-right">{t("Actions")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {users.length === 0 && (
                <TableRow>
                  <TableCell colSpan={7} className="text-center text-muted-foreground">
                    {t("No users")}
                  </TableCell>
                </TableRow>
              )}
              {users.map((u) => (
                <UserRow
                  key={u.id}
                  user={u}
                  isMe={revokesOwnSession(u, meId)}
                  blockDisable={isActionBlocked("disable", u, meId)}
                  busy={busy}
                  onAction={(action) => dispatch({ type: "confirmOpened", action, userId: u.id })}
                />
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <AlertDialog
        open={target !== null}
        onOpenChange={(open) => !open && !busy && dispatch({ type: "confirmClosed" })}
      >
        <AlertDialogContent>
          {target && (
            <>
              <AlertDialogHeader>
                <AlertDialogTitle>{confirmTitle(target.action, userName(target.user))}</AlertDialogTitle>
                <AlertDialogDescription>
                  {confirmText(target.action, userName(target.user), revokesOwnSession(target.user, meId))}
                </AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel disabled={busy}>{t("Cancel")}</AlertDialogCancel>
                <AlertDialogAction
                  onClick={(e) => {
                    e.preventDefault();
                    void run(target.action, target.user);
                  }}
                  disabled={busy}
                  className={
                    target.action === "enable"
                      ? undefined
                      : "bg-destructive text-destructive-foreground hover:bg-destructive/90"
                  }
                >
                  {busy && <Loader2Icon className="animate-spin" />}
                  {confirmButton(target.action)}
                </AlertDialogAction>
              </AlertDialogFooter>
            </>
          )}
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

function confirmTitle(action: UserAction, name: string): string {
  switch (action) {
    case "disable":
      return t("Disable {name}?", { name });
    case "enable":
      return t("Enable {name}?", { name });
    case "revoke":
      return t("Sign {name} out everywhere?", { name });
  }
}

function confirmText(action: UserAction, name: string, own: boolean): string {
  switch (action) {
    case "disable":
      return t("{name} can no longer sign in and every open session ends now. You can enable the account again.", {
        name,
      });
    case "enable":
      return t("{name} can sign in again.", { name });
    case "revoke":
      return own
        ? t("This is your own account: you will be signed out here too and will have to sign in again.")
        : t("This signs {name} out everywhere. They can sign in again straight away.", { name });
  }
}

function confirmButton(action: UserAction): string {
  switch (action) {
    case "disable":
      return t("Disable");
    case "enable":
      return t("Enable");
    case "revoke":
      return t("Revoke sessions");
  }
}

type UserRowProps = {
  user: AdminUser;
  isMe: boolean;
  blockDisable: boolean;
  busy: boolean;
  onAction: (action: UserAction) => void;
};

function UserRow({ user, isMe, blockDisable, busy, onAction }: UserRowProps) {
  const name = userName(user);
  const disableButton = (
    <Button
      size="sm"
      variant="outline"
      disabled={busy || blockDisable}
      onClick={() => onAction(user.disabled ? "enable" : "disable")}
    >
      {user.disabled ? t("Enable") : t("Disable")}
    </Button>
  );
  return (
    <TableRow
      data-disabled={user.disabled || undefined}
      className={user.disabled ? "text-muted-foreground" : undefined}
    >
      <TableCell>
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-medium">{name}</span>
          {isMe && <Badge variant="secondary">{t("You")}</Badge>}
          {user.is_break_glass && (
            <Tooltip>
              <TooltipTrigger asChild>
                <Badge variant="outline">
                  <LifeBuoyIcon />
                  {t("Break-glass")}
                </Badge>
              </TooltipTrigger>
              <TooltipContent>{t("The way back in if single sign-on fails.")}</TooltipContent>
            </Tooltip>
          )}
        </div>
        <div className="text-muted-foreground text-xs">{userSubline(user)}</div>
      </TableCell>
      <TableCell>
        <Badge variant="outline">{sourceLabel(user.source)}</Badge>
      </TableCell>
      <TableCell>
        <div className="flex flex-wrap gap-1">
          {user.roles.length === 0 ? (
            <span className="text-muted-foreground text-xs">{t("No roles")}</span>
          ) : (
            user.roles.map((r) => (
              <Badge key={r} variant="secondary">
                {roleLabel(r)}
              </Badge>
            ))
          )}
        </div>
      </TableCell>
      <TableCell>
        <Badge variant={user.disabled ? "destructive" : "secondary"}>
          {user.disabled ? t("Disabled") : t("Enabled")}
        </Badge>
      </TableCell>
      <TableCell>
        {user.last_login_at ? (
          <Tooltip>
            <TooltipTrigger asChild>
              <span>{relativeTime(user.last_login_at)}</span>
            </TooltipTrigger>
            <TooltipContent>{exactTime(user.last_login_at)}</TooltipContent>
          </Tooltip>
        ) : (
          <span className="text-muted-foreground">{t("Never")}</span>
        )}
      </TableCell>
      <TableCell className="text-right tabular-nums">{user.active_sessions}</TableCell>
      <TableCell>
        <div className="flex justify-end gap-2">
          {blockDisable ? (
            <Tooltip>
              <TooltipTrigger asChild>
                <span className="inline-flex">{disableButton}</span>
              </TooltipTrigger>
              <TooltipContent>{t("You cannot disable your own account. Ask another admin to do it.")}</TooltipContent>
            </Tooltip>
          ) : (
            disableButton
          )}
          <Button size="sm" variant="outline" disabled={busy} onClick={() => onAction("revoke")}>
            {t("Revoke sessions")}
          </Button>
        </div>
      </TableCell>
    </TableRow>
  );
}
