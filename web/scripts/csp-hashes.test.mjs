import { buildManifest, inlineScriptHashes } from "./csp-hashes.mjs";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const h = (s) => `sha256-${createHash("sha256").update(s).digest("base64")}`;

test("hashes inline executable scripts only", () => {
  const html = [
    `<script src="/_next/static/a.js" async></script>`,
    `<script>self.__next_f.push([1,"x</"])</script>`,
    `<script id="_R_">(globalThis.T=[]).push(1)</script>`,
    `<script type="application/json">{"a":1}</script>`,
    `<script type="module">import "/x.js"</script>`,
    `<script></script>`,
  ].join("\n");
  assert.deepEqual(inlineScriptHashes(html), [
    h(`self.__next_f.push([1,"x</"])`),
    h("(globalThis.T=[]).push(1)"),
    h(`import "/x.js"`),
    h(""),
  ]);
});

test("hash covers the exact bytes, whitespace included", () => {
  assert.notEqual(inlineScriptHashes("<script>a</script>")[0], inlineScriptHashes("<script> a</script>")[0]);
});

test("buildManifest unions every page, sorted and deduped, and refuses an empty export", () => {
  const dir = mkdtempSync(join(tmpdir(), "csp-"));
  assert.throws(() => buildManifest(dir), /no \.html files/);
  mkdirSync(join(dir, "a"));
  writeFileSync(join(dir, "index.html"), "<script>one</script><script>two</script>");
  writeFileSync(join(dir, "a", "index.html"), "<script>two</script><script>three</script>");
  const m = buildManifest(dir);
  assert.equal(m.version, 1);
  assert.deepEqual(m.scriptHashes, [h("one"), h("two"), h("three")].sort());

  const bare = mkdtempSync(join(tmpdir(), "csp-"));
  writeFileSync(join(bare, "index.html"), `<script src="/x.js"></script>`);
  assert.throws(() => buildManifest(bare), /no inline scripts/);
});
