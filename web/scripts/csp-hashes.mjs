// Computes the CSP script-src hashes for a Next static export.
//
// The export inlines a handful of <script> blocks per page (the Turbopack
// bootstrap and the `self.__next_f.push(...)` flight data). A strict
// `script-src` without 'unsafe-inline' needs a 'sha256-...' source for each.
// After `next build` this script reads every exported HTML file and writes
// <outDir>/csp-manifest.json, which the Go server embeds with the UI
// (server/webui_embed.go) and turns into the Content-Security-Policy header.
//
// Usage: node scripts/csp-hashes.mjs [outDir]   (default: out)

import { createHash } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export const MANIFEST_NAME = "csp-manifest.json";

const SCRIPT_RE = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
// type= values the browser executes as script; anything else (application/json,
// application/ld+json, importmap, speculationrules) is data and needs no hash.
const EXEC_TYPE_RE = /^(?:|module|(?:text|application)\/(?:javascript|ecmascript))$/i;

/** 'sha256-<base64>' of every inline executable <script> body in html, in document order. */
export function inlineScriptHashes(html) {
  const out = [];
  for (const m of html.matchAll(SCRIPT_RE)) {
    const attrs = m[1];
    if (/\ssrc\s*=/i.test(attrs)) continue;
    const type = /\stype\s*=\s*["']?([^"'\s>]*)/i.exec(attrs)?.[1] ?? "";
    if (!EXEC_TYPE_RE.test(type)) continue;
    out.push(`sha256-${createHash("sha256").update(m[2], "utf8").digest("base64")}`);
  }
  return out;
}

function htmlFiles(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    if (e.isDirectory()) return htmlFiles(join(dir, e.name));
    return e.name.endsWith(".html") ? [join(dir, e.name)] : [];
  });
}

/**
 * Union of the inline-script hashes of every HTML file under dir, sorted.
 * One union (not per page): ~35 hashes is ~2 KB of header, under the 4 KB
 * budget, and every page then gets the same policy. Fails on an empty export
 * so a broken build cannot ship a policy that blocks everything.
 */
export function buildManifest(dir) {
  const files = htmlFiles(dir);
  if (files.length === 0) throw new Error(`csp-hashes: no .html files under ${dir}`);
  const all = new Set();
  for (const f of files) for (const h of inlineScriptHashes(readFileSync(f, "utf8"))) all.add(h);
  if (all.size === 0) throw new Error(`csp-hashes: no inline scripts found under ${dir}`);
  return { version: 1, scriptHashes: [...all].sort() };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const dir = process.argv[2] ?? "out";
  const manifest = buildManifest(dir);
  writeFileSync(join(dir, MANIFEST_NAME), `${JSON.stringify(manifest, null, 2)}\n`);
  console.log(`csp-hashes: ${manifest.scriptHashes.length} inline script hashes -> ${join(dir, MANIFEST_NAME)}`);
}
