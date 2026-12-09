"use client";

import * as React from "react";

import { Loader2Icon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { assignableUsers, ownerId, ownerLabel } from "@/lib/chat-owner";
import { personName } from "@/lib/task-attribution";
import type { AdminUser, Conversation } from "@/lib/types";

// AssignOwnerDialog is the admin's "Assign to" action: it gives a chat to an enabled user. A chat
// nobody owns can only be read, stopped or deleted until someone is assigned.
export function AssignOwnerDialog({
  conv,
  onClose,
  onAssigned,
}: {
  conv: Conversation | null;
  onClose: () => void;
  onAssigned: () => void;
}) {
  const [users, setUsers] = React.useState<AdminUser[] | null>(null);
  const [choice, setChoice] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const open = conv !== null;

  React.useEffect(() => {
    if (!open) return;
    let live = true;
    setChoice("");
    api
      .adminUsers()
      .then((list) => {
        if (live) setUsers(assignableUsers(list));
      })
      .catch((e) => {
        if (live) toast.error(t("Failed to load users: {error}", { error: (e as Error).message }));
      });
    return () => {
      live = false;
    };
  }, [open]);

  async function assign() {
    if (!conv || !choice) return;
    setSaving(true);
    try {
      await api.assignConversationOwner(conv.id, Number(choice));
      toast.success(t("Chat assigned"));
      onAssigned();
      onClose();
    } catch (e) {
      toast.error(t("Failed to assign the chat: {error}", { error: (e as Error).message }));
    } finally {
      setSaving(false);
    }
  }

  const current = conv ? ownerId(conv) : null;
  return (
    <Dialog open={open} onOpenChange={(next) => !next && !saving && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("Assign to")}</DialogTitle>
          <DialogDescription>{conv ? t("Now owned by: {owner}", { owner: ownerLabel(conv) }) : null}</DialogDescription>
        </DialogHeader>
        <Select value={choice} onValueChange={setChoice} disabled={users === null || saving}>
          <SelectTrigger className="w-full" aria-label={t("Assign to")}>
            <SelectValue placeholder={users === null ? t("Loading…") : t("Choose a user")} />
          </SelectTrigger>
          <SelectContent>
            {(users ?? []).map((u) => (
              <SelectItem key={u.id} value={String(u.id)} disabled={u.id === current}>
                {personName(u)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={saving}>
            {t("Cancel")}
          </Button>
          <Button onClick={() => void assign()} disabled={!choice || saving}>
            {saving && <Loader2Icon data-icon="inline-start" className="animate-spin" />}
            {t("Assign")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
