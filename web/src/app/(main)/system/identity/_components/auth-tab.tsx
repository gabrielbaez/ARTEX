"use client";

import * as React from "react";

import { CheckCircle2Icon, Loader2Icon, XCircleIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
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
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { useCurrentUser } from "@/hooks/use-current-user";
import { useQueryState } from "@/hooks/use-query-state";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import { MOCK } from "@/lib/mock/enabled";
import { updateQuery } from "@/lib/navigation";

import {
  activationBlock,
  activationConflict,
  buildDraftInput,
  currentConnection,
  fieldForServer,
  identityAuthReducer,
  initIdentityAuthState,
  isDirty,
  secretRequired,
  shownProvider,
  shownTestOutcome,
  testLoginBlock,
} from "../_state/identity-auth.reducer";
import { DraftFields, fieldId } from "./draft-form";
import {
  activationBlockText,
  activationConflictText,
  connectionTitle,
  redirectTarget,
  testLoginBlockText,
  testLoginOutcome,
} from "./identity-text";
import { ActiveConfigCard, CallbackCard, StatusCard } from "./status-cards";

// The Authentication tab: the sign-in mode, the provider in use, and the draft that can replace it.
// The flow is: save the draft, test the connection, test a sign-in as an admin, activate.
export function AuthTab() {
  const me = useCurrentUser();
  const meId = me ? me.id : null;
  const [state, dispatch] = React.useReducer(identityAuthReducer, undefined, initIdentityAuthState);
  const { config, form, errors, requests } = state;
  const [testParam] = useQueryState("test", "");
  const [confirm, setConfirm] = React.useState<"discard" | "activate" | null>(null);

  // load reads the configuration. keepTyped keeps what is typed in the form (the reload after a 409).
  const load = React.useCallback(async (keepTyped: boolean) => {
    dispatch({ type: "request/started", key: "load" });
    try {
      const config = await api.identity();
      dispatch({ type: "configLoaded", config, keepTyped });
      return config;
    } catch (e) {
      dispatch({ type: "request/failed", key: "load", error: (e as Error).message });
      toast.error(t("Failed to load identity settings: {error}", { error: (e as Error).message }));
      return null;
    } finally {
      dispatch({ type: "request/finished", key: "load" });
    }
  }, []);
  React.useEffect(() => {
    void load(false);
  }, [load]);

  // A page restored from the browser's cache (Back from the provider) keeps its state: free the test sign-in button.
  React.useEffect(() => {
    const onShow = () => dispatch({ type: "request/finished", key: "testLogin" });
    window.addEventListener("pageshow", onShow);
    return () => window.removeEventListener("pageshow", onShow);
  }, []);

  // A test sign-in comes back to /system/identity/?test=<code>. Take the code, then drop it from the URL so a reload
  // does not show it again. The load above runs on this fresh page, so the draft it shows already has the result.
  React.useEffect(() => {
    if (!testParam) return;
    dispatch({ type: "testOutcomeReceived", code: testParam });
    updateQuery({ test: null }, "replace");
  }, [testParam]);

  const draft = config?.draft ?? null;
  const dirty = isDirty(state);
  const needSecret = secretRequired(state);
  const activeBlock = activationBlock(state, meId);
  const loginBlock = testLoginBlock(state);
  const connection = currentConnection(state);

  // rejectField shows a 400 that names a form field next to it and returns true; any other error is left to the caller.
  function rejectField(err: Error): boolean {
    const field = err instanceof ApiError && err.status === 400 ? fieldForServer(err.field) : null;
    if (!field) return false;
    dispatch({ type: "fieldsRejected", errors: { [field]: err.message } });
    document.getElementById(fieldId(field))?.focus();
    return true;
  }

  async function save(fromActive: boolean) {
    dispatch({ type: "request/started", key: "save" });
    try {
      // Creating a draft from the active provider sends the active settings as they are shown, secret left blank.
      const saved = await api.identitySaveDraft(buildDraftInput(fromActive ? { ...state, form: state.base } : state));
      dispatch({ type: "draftSaved", draft: saved });
      toast.success(fromActive ? t("Draft created from the active configuration") : t("Draft saved"));
    } catch (e) {
      const err = e as Error;
      if (err instanceof ApiError && err.status === 409) {
        await load(true);
        toast.error(t("Someone else changed the draft; review and save again."));
      } else if (!rejectField(err)) {
        toast.error(t("Save failed: {error}", { error: err.message }));
      }
    } finally {
      dispatch({ type: "request/finished", key: "save" });
    }
  }

  async function discard() {
    dispatch({ type: "request/started", key: "discard" });
    try {
      await api.identityDiscardDraft();
      toast.success(t("Draft discarded"));
      dispatch({ type: "testOutcomeDismissed" });
    } catch (e) {
      // 404: someone else already discarded it; the reload below shows that.
      if (!(e instanceof ApiError && e.status === 404))
        toast.error(t("Discard failed: {error}", { error: (e as Error).message }));
    } finally {
      dispatch({ type: "request/finished", key: "discard" });
      setConfirm(null);
    }
    await load(false);
  }

  async function testConnection() {
    if (!draft) return;
    dispatch({ type: "request/started", key: "connection" });
    try {
      dispatch({ type: "connectionChecked", revision: draft.revision, result: await api.identityTestConnection() });
    } catch (e) {
      toast.error(t("Connection test failed: {error}", { error: (e as Error).message }));
    } finally {
      dispatch({ type: "request/finished", key: "connection" });
    }
  }

  async function testLogin() {
    if (!draft) return;
    dispatch({ type: "request/started", key: "testLogin" });
    try {
      const target = redirectTarget(
        (await api.identityTestLogin(draft.revision)).authorize_url,
        window.location.origin,
        MOCK,
      );
      if (!target) throw new Error(t("The server returned no sign-in address"));
      // A full-page redirect: the provider sends the browser back to /system/identity/?test=<code>. The button stays
      // busy until then, so a second click cannot start a second test; the pageshow effect frees it if the browser
      // comes back to this page from its cache (Back).
      window.location.assign(target);
      return;
    } catch (e) {
      const err = e as Error;
      if (err instanceof ApiError && err.status === 409) {
        await load(true);
        toast.error(t("Someone else changed the draft; review and save again."));
      } else if (rejectField(err)) {
        // A setting the server refused for the test (for example the scopes): shown next to its field.
      } else if (err instanceof ApiError && err.status === 502 && err.reason) {
        // The provider could not be used: the same answer as a failed connection test.
        dispatch({
          type: "connectionChecked",
          revision: draft.revision,
          result: { ok: false, reason: err.reason, detail: err.detail ?? "" },
        });
      } else {
        toast.error(t("Test sign-in failed: {error}", { error: err.message }));
      }
    }
    dispatch({ type: "request/finished", key: "testLogin" });
  }

  async function activate() {
    if (!draft) return;
    dispatch({ type: "request/started", key: "activate" });
    try {
      await api.identityActivate(draft.revision);
      toast.success(t("Single sign-on is now active"));
      dispatch({ type: "testOutcomeDismissed" });
      setConfirm(null);
      await load(false);
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        // Explain from the draft as it is now: not tested, changed since the test, or tested by another admin.
        const fresh = await load(true);
        toast.error(activationConflictText(activationConflict(draft.revision, fresh?.draft ?? null, meId)));
      } else {
        toast.error(t("Activation failed: {error}", { error: (e as Error).message }));
      }
      setConfirm(null);
    } finally {
      dispatch({ type: "request/finished", key: "activate" });
    }
  }

  if (config === null) {
    return requests.load.error ? (
      <div className="flex items-center gap-3 text-sm">
        <span className="text-destructive">{requests.load.error}</span>
        <Button size="sm" variant="outline" onClick={() => void load(false)}>
          {t("Retry")}
        </Button>
      </div>
    ) : (
      <p className="text-muted-foreground text-sm">{t("Loading…")}</p>
    );
  }

  const shownCode = shownTestOutcome(state, meId);
  const outcome = shownCode === null ? null : testLoginOutcome(shownCode);
  const shown = shownProvider(config);
  const secretSet = shown ? shown.client_secret_set : false;
  // With an active provider and no draft yet, a draft starts as a copy of it; in local mode it starts blank.
  const startFromActive = draft === null && config.active !== null;

  return (
    <div className="grid gap-4">
      {outcome && (
        <Alert variant={outcome.tone === "error" ? "destructive" : "default"}>
          {outcome.tone === "error" ? <XCircleIcon /> : <CheckCircle2Icon />}
          <AlertTitle>{outcome.title}</AlertTitle>
          <AlertDescription>{outcome.next}</AlertDescription>
          <Button
            size="icon-xs"
            variant="ghost"
            className="absolute top-2 right-2"
            aria-label={t("Dismiss")}
            onClick={() => dispatch({ type: "testOutcomeDismissed" })}
          >
            <XIcon />
          </Button>
        </Alert>
      )}

      <StatusCard config={config} />
      <ActiveConfigCard active={config.active} />
      <CallbackCard url={config.callback_url} />

      <Card className="gap-3">
        <CardHeader>
          <CardTitle className="text-base">{t("Draft configuration")}</CardTitle>
          <CardDescription>
            {t(
              "Edit and test a configuration here. It changes nothing about how people sign in until you activate it.",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-4">
          {startFromActive ? (
            <div className="flex flex-wrap items-center gap-3">
              <p className="text-muted-foreground text-sm">
                {t("There is no draft. Start one from the active configuration, then change what you need.")}
              </p>
              <Button onClick={() => void save(true)} disabled={requests.save.pending}>
                {requests.save.pending && <Loader2Icon className="animate-spin" />}
                {t("Create draft from active")}
              </Button>
            </div>
          ) : (
            <form
              className="grid gap-4"
              onSubmit={(e) => {
                e.preventDefault();
                void save(false);
              }}
            >
              <fieldset disabled={requests.save.pending} className="contents">
                <DraftFields
                  form={form}
                  errors={errors}
                  secretSet={secretSet}
                  secretRequired={needSecret}
                  onChange={(field, value) => dispatch({ type: "fieldChanged", field, value })}
                />
              </fieldset>
              <div className="flex flex-wrap gap-2">
                <Button type="submit" disabled={requests.save.pending || (draft !== null && !dirty)}>
                  {requests.save.pending && <Loader2Icon className="animate-spin" />}
                  {t("Save draft")}
                </Button>
                {draft && (
                  <Button type="button" variant="outline" onClick={() => setConfirm("discard")}>
                    {t("Discard draft")}
                  </Button>
                )}
              </div>
            </form>
          )}
        </CardContent>
      </Card>

      {draft && (
        <Card className="gap-3">
          <CardHeader>
            <CardTitle className="text-base">{t("Test and activate")}</CardTitle>
            <CardDescription>
              {t("Test the connection, then sign in through the draft as an admin. Only then can it be activated.")}
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-5">
            <div className="grid gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  variant="outline"
                  onClick={() => void testConnection()}
                  disabled={requests.connection.pending || dirty}
                >
                  {requests.connection.pending && <Loader2Icon className="animate-spin" />}
                  {t("Test connection")}
                </Button>
                {dirty && <span className="text-muted-foreground text-xs">{testLoginBlockText("unsaved")}</span>}
              </div>
              <p className="text-muted-foreground text-xs">
                {t(
                  "This checks that ARTEX can reach the provider and read its settings. It does not check the client ID, the client secret or any account: the test sign-in does.",
                )}
              </p>
              {connection && (
                <Alert variant={connection.ok ? "default" : "destructive"}>
                  {connection.ok ? <CheckCircle2Icon /> : <XCircleIcon />}
                  <AlertTitle>{connectionTitle(connection.reason)}</AlertTitle>
                  <AlertDescription>{connection.detail}</AlertDescription>
                </Alert>
              )}
            </div>

            <div className="grid gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  variant="outline"
                  onClick={() => void testLogin()}
                  disabled={requests.testLogin.pending || loginBlock !== null}
                >
                  {requests.testLogin.pending && <Loader2Icon className="animate-spin" />}
                  {t("Test sign-in")}
                </Button>
                {loginBlock && <span className="text-muted-foreground text-xs">{testLoginBlockText(loginBlock)}</span>}
              </div>
              <p className="text-muted-foreground text-xs">
                {t(
                  "Signs you in through the draft's provider and brings you back here. It creates no user and no session, and it passes only if your Okta account maps to the admin role.",
                )}
              </p>
            </div>

            <div className="grid gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  onClick={() => setConfirm("activate")}
                  disabled={requests.activate.pending || activeBlock !== null}
                >
                  {requests.activate.pending && <Loader2Icon className="animate-spin" />}
                  {t("Activate")}
                </Button>
                {activeBlock && (
                  <span className="text-muted-foreground text-xs">{activationBlockText(activeBlock)}</span>
                )}
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      <AlertDialog open={confirm === "discard"} onOpenChange={(open) => !open && setConfirm(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Discard the draft?")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("The saved draft and its test are deleted. The active configuration does not change.")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={requests.discard.pending}>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                void discard();
              }}
              disabled={requests.discard.pending}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {requests.discard.pending && <Loader2Icon className="animate-spin" />}
              {t("Discard draft")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={confirm === "activate"} onOpenChange={(open) => !open && setConfirm(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Activate single sign-on?")}</AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div className="grid gap-2">
                {config.active && <p>{t("This replaces the provider that is active now.")}</p>}
                <p>
                  {t(
                    "Password sign-in, first-time setup and password change stop for everyone, the ARTEX account included. People sign in through Okta from now on.",
                  )}
                </p>
                <p>
                  {t(
                    "Sessions that are already open keep working until they expire. An admin can end them sooner from the Users tab.",
                  )}
                </p>
                <p>
                  {t(
                    "Going back to password sign-in is not possible from this page: it needs the command artex -identity-recover on the host.",
                  )}
                </p>
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={requests.activate.pending}>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                void activate();
              }}
              disabled={requests.activate.pending}
            >
              {requests.activate.pending && <Loader2Icon className="animate-spin" />}
              {t("Activate")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
