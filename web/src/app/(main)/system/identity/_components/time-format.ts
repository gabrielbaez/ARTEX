import { intlLocale } from "@/i18n";

// Times as the Users and Audit tabs show them.

const UNITS: [Intl.RelativeTimeFormatUnit, number][] = [
  ["year", 365 * 86400],
  ["month", 30 * 86400],
  ["week", 7 * 86400],
  ["day", 86400],
  ["hour", 3600],
  ["minute", 60],
];

/** "3 hours ago", "yesterday", "now" in the UI language; "" for no value or one that is not a date. */
export function relativeTime(value: string | null, now = Date.now()): string {
  const diff = value ? Math.round((new Date(value).getTime() - now) / 1000) : Number.NaN;
  if (Number.isNaN(diff)) return "";
  const rtf = new Intl.RelativeTimeFormat(intlLocale, { numeric: "auto" });
  for (const [unit, seconds] of UNITS) {
    if (Math.abs(diff) >= seconds) return rtf.format(Math.round(diff / seconds), unit);
  }
  return rtf.format(0, "second");
}

/** The exact local time, for a tooltip. */
export function exactTime(value: string): string {
  return new Date(value).toLocaleString(intlLocale, { dateStyle: "medium", timeStyle: "medium" });
}

/** The exact time in UTC, for a tooltip: "2026-01-10 12:00:00 UTC". */
export function utcTime(value: string): string {
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? value : `${d.toISOString().slice(0, 19).replace("T", " ")} UTC`;
}
