"use client";

import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { t } from "@/i18n";

import type { DraftForm as Form, FormField } from "../_state/identity-auth.reducer";

// Ids are derived from the field name so the page can focus the field a 400 names.
export const fieldId = (field: FormField) => `idp-${field}`;

type FieldProps = {
  field: FormField;
  label: string;
  hint?: string;
  placeholder?: string;
  required?: boolean;
  mono?: boolean;
  type?: "text" | "number" | "password";
  form: Form;
  errors: Partial<Record<FormField, string>>;
  onChange: (field: FormField, value: string) => void;
};

// Field is one labelled input with its hint, and the server's message under it when a save was rejected for it.
function Field({
  field,
  label,
  hint,
  placeholder,
  required,
  mono = true,
  type = "text",
  form,
  errors,
  onChange,
}: FieldProps) {
  const error = errors[field];
  return (
    <div className="grid gap-2">
      <Label htmlFor={fieldId(field)}>
        {label}
        {required && <span className="text-destructive">*</span>}
      </Label>
      <Input
        id={fieldId(field)}
        className={mono ? "font-mono" : ""}
        type={type}
        step={type === "number" ? "any" : undefined}
        min={type === "number" ? 0 : undefined}
        placeholder={placeholder}
        value={form[field]}
        onChange={(e) => onChange(field, e.target.value)}
        aria-invalid={error !== undefined}
        aria-describedby={`${fieldId(field)}-hint`}
        // The secret is typed on purpose: keep browsers and password managers from filling it in, offering to save it
        // as a sign-in password, or generating one (1Password and LastPass honour the data attributes).
        autoComplete="off"
        data-1p-ignore={type === "password" ? true : undefined}
        data-lpignore={type === "password" ? "true" : undefined}
        spellCheck={false}
      />
      {error !== undefined && (
        <p role="alert" className="text-destructive text-xs">
          {error}
        </p>
      )}
      {hint && (
        <p id={`${fieldId(field)}-hint`} className="text-muted-foreground text-xs">
          {hint}
        </p>
      )}
    </div>
  );
}

type Props = {
  form: Form;
  errors: Partial<Record<FormField, string>>;
  // Whether a client secret is stored, and whether this form needs a new one typed (see secretRequired).
  secretSet: boolean;
  secretRequired: boolean;
  onChange: (field: FormField, value: string) => void;
};

// DraftFields is the editable settings of the draft provider. It only edits the form; saving is the page's job.
export function DraftFields({ form, errors, secretSet, secretRequired, onChange }: Props) {
  const shared = { form, errors, onChange };
  return (
    <div className="grid gap-4 sm:grid-cols-2">
      <Field
        {...shared}
        field="issuer"
        label={t("Issuer")}
        required
        placeholder="https://dev-123456.okta.com/oauth2/default"
        hint={t("The base address of the Okta authorization server, copied exactly (a trailing slash counts).")}
      />
      <Field {...shared} field="clientId" label={t("Client ID")} required />
      <Field
        {...shared}
        field="clientSecret"
        type="password"
        label={t("Client secret")}
        required={secretRequired}
        placeholder={secretSet ? t("Set — leave blank to keep") : t("Not set")}
        hint={
          secretRequired && secretSet
            ? t("The issuer or the client ID changed, so the client secret must be entered again.")
            : t("Written once and never shown again.")
        }
      />
      <Field
        {...shared}
        field="redirectUrl"
        label={t("Redirect URL")}
        required
        hint={t("Must end in /api/auth/oidc/callback. Register this exact address in the Okta application.")}
      />
      <Field
        {...shared}
        field="scopes"
        label={t("Scopes")}
        required
        hint={t("Separated by spaces, and including openid. Add groups if your provider only sends groups on request.")}
      />
      <Field
        {...shared}
        field="groupsClaim"
        label={t("Groups claim")}
        required
        hint={t("The name of the claim in the ID token that lists a user's groups.")}
      />
      <Field
        {...shared}
        field="adminGroup"
        label={t("Admin group")}
        required
        mono={false}
        hint={t("Members get the admin role. Required: without it nobody could administer ARTEX after activation.")}
      />
      <Field
        {...shared}
        field="operatorGroup"
        label={t("Operator group")}
        mono={false}
        hint={t("Members get the operator role. Leave empty to give it to no one.")}
      />
      <Field
        {...shared}
        field="approverGroup"
        label={t("Approver group")}
        mono={false}
        hint={t("Members get the approver role. Leave empty to give it to no one.")}
      />
      <Field
        {...shared}
        field="sessionHours"
        type="number"
        label={t("Session lifetime (hours)")}
        required
        hint={t("The longest a sign-in lasts: from 0.25 (15 minutes) to 720 (30 days).")}
      />
      <Field
        {...shared}
        field="idleMinutes"
        type="number"
        label={t("Idle limit (minutes)")}
        required
        hint={t("A session left unused this long ends. At least 5, and no longer than the session lifetime.")}
      />
    </div>
  );
}
