#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Vendor embedder for the single-file Worker.
 *
 * Why this exists: static-check.mjs scans every `.js` carrying an
 * `@sekai-vendor pkg@tag path` marker and demands the WHOLE file end with
 * upstream content. A single-file Cloudflare Worker cannot satisfy that,
 * so this repo deliberately does not use the marker protocol. Instead the
 * vendored assets live inside a sentinel block whose BEGIN line carries a
 * sha256 of the embedded JSON payload, and test/vendor-pin.test.mjs pins
 * that hash. A hash change is therefore always an explicit diff event.
 *
 * Sources (read from the sibling checkouts, never copied into this repo):
 *   ../sekai-auth/dist/sekai-auth.global.js        (@25-ji-code-de/sekai-auth)
 *   ../sekai-design/{tokens,css}/...               (@25-ji-code-de/sekai-design)
 *
 * Output: one single-line JSON string literal assigned to SEKAI_VENDORS_JSON
 * between the sentinels in worker.js. Escaping is delegated entirely to
 * JSON.stringify — never hand-edit anything between the sentinels.
 *
 * Usage:
 *   node scripts/embed-vendor.mjs           # sync block + pin test to sources
 *   node scripts/embed-vendor.mjs --check   # read-only verification (CI-friendly)
 */

import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

const REPO_ROOT = path.resolve(import.meta.dirname, "..");
const WORKER_PATH = path.join(REPO_ROOT, "worker.js");
const PIN_TEST_PATH = path.join(REPO_ROOT, "test", "vendor-pin.test.mjs");
const CHECK_MODE = process.argv.includes("--check");

/** Sibling-repo asset manifest. Keys become payload keys. */
const SOURCES = {
  sekai_auth: {
    label: "@25-ji-code-de/sekai-auth",
    file: "../sekai-auth/dist/sekai-auth.global.js",
    mustStartWith: "(function (global) {",
    mustContain: ["global.SekaiAuthSDK = SekaiAuthSDK;", "global.SekaiPassAuth = SekaiAuth;"],
  },
};

/** Flat key → relative-to-sibling-root mapping for sekai-design. */
const DESIGN_CSS = [
  "tokens/primitives.css",
  "tokens/contract.css",
  "tokens/world-system.css",
  "tokens/world-night.css",
  "css/base.css",
  "css/components/card.css",
  "css/components/button.css",
  "css/components/badge.css",
  "css/components/alert.css",
  "css/components/feedback.css",
  "css/layout/page.css",
];

const SENTINEL_BEGIN = "__SEKAI_VENDOR_BEGIN__ ";
const SENTINEL_END_LINE = "/* __SEKAI_VENDOR_END__ */";
const BLOCK_RE =
  /\/\* __SEKAI_VENDOR_BEGIN__ ([0-9a-f]{64}) \*\/\r?\n[\s\S]*?\r?\n\/\* __SEKAI_VENDOR_END__ \*\//;

/** Mirrors the ecological static-check policy: C0/C1 minus tab/LF/CR, DEL, BOM, bidi. */
function firstForbiddenChar(text) {
  for (let i = 0; i < text.length; i++) {
    const cp = text.charCodeAt(i);
    if ((cp < 0x20 && cp !== 0x09 && cp !== 0x0a && cp !== 0x0d) ||
        (cp >= 0x80 && cp <= 0x9f) || cp === 0x7f ||
        cp === 0xfeff ||
        (cp >= 0x200e && cp <= 0x200f) ||
        (cp >= 0x202a && cp <= 0x202e) ||
        (cp >= 0x2066 && cp <= 0x2069)) {
      return `U+${cp.toString(16).padStart(4, "0")} at offset ${i}`;
    }
  }
  return null;
}

function loadSource(entry, relFile) {
  const abs = path.resolve(REPO_ROOT, relFile);
  let text;
  try {
    text = readFileSync(abs, "utf8");
  } catch (err) {
    throw new Error(`cannot read ${relFile} (${err.code ?? err.message}) — is the sibling checkout present?`);
  }

  const bad = firstForbiddenChar(text);
  if (bad) throw new Error(`${relFile}: forbidden control character ${bad}`);
  if (text.includes("</script")) throw new Error(`${relFile}: contains "</script"`);
  if (text.toLowerCase().includes("@sekai-vendor")) {
    throw new Error(`${relFile}: contains an @sekai-vendor marker; this file must stay marker-free`);
  }

  const anchors = entry.mustStartWith
    ? [{ kind: "prefix", probe: entry.mustStartWith }, ...entry.mustContain.map((probe) => ({ kind: "substring", probe }))]
    : entry.mustContain.map((probe) => ({ kind: "substring", probe }));
  for (const { kind, probe } of anchors) {
    const hit = kind === "prefix" ? text.startsWith(probe) : text.includes(probe);
    if (!hit) throw new Error(`${relFile}: missing ${kind} anchor ${JSON.stringify(probe)} — wrong file or unexpected upstream rewrite`);
  }
  return text;
}

function buildPayload() {
  const payload = {};
  for (const [key, entry] of Object.entries(SOURCES)) {
    payload[key] = loadSource(entry, entry.file);
  }
  payload.css = {};
  for (const relFile of DESIGN_CSS) {
    const key = relFile.replace(/\.css$/, "").replaceAll("/", "__");
    payload.css[key] = loadSource(
      { mustStartWith: "/* SPDX-License-Identifier: Apache-2.0 */", mustContain: [] },
      path.join("../sekai-design", relFile),
    );
    if (/@import\b/.test(payload.css[key]) || /\burl\s*\(/.test(payload.css[key])) {
      throw new Error(`../sekai-design/${relFile}: @import/url() found — external references break under CSP`);
    }
  }
  return payload;
}

function main() {
  const payload = buildPayload();
  const canonical = JSON.stringify(payload); // single line, plain double quotes
  // Double stringify: SEKAI_VENDORS_JSON must be a STRING literal holding the
  // canonical JSON text (consumers JSON.parse it back). A bare object literal
  // would tie the module graph to the embedding details.
  const literal = JSON.stringify(canonical);
  const sha256 = createHash("sha256").update(canonical, "utf8").digest("hex");
  const blockBody = `export const SEKAI_VENDORS_JSON = ${literal};`;
  const newBlock =
    `/* ${SENTINEL_BEGIN}${sha256} */\n${blockBody}\n${SENTINEL_END_LINE}`;

  const workerSrc = readFileSync(WORKER_PATH, "utf8");
  // worker.js is CRLF throughout; keep the generated block consistent with it.
  const eol = workerSrc.includes("\r\n") ? "\r\n" : "\n";
  const match = workerSrc.match(BLOCK_RE);
  if (!match) {
    console.error("worker.js has no complete sentinel block (BEGIN<64hex> … END). Insert the skeleton first.");
    process.exit(1);
  }

  if (match[0] === newBlock.replace(/\n/g, eol)) {
    console.log(`vendor block up to date (sha256 ${sha256.slice(0, 16)}…, ${canonical.length} bytes)`);
    return;
  }
  if (CHECK_MODE) {
    console.error("worker.js vendor block differs from sibling sources.");
    console.error(`  worker.js : sha256 ${match[1]}`);
    console.error(`  expected  : sha256 ${sha256}`);
    console.error("Run: npm run vendor");
    process.exit(1);
  }

  writeFileSync(WORKER_PATH, workerSrc.replace(BLOCK_RE, () => newBlock.replace(/\n/g, eol)));

  // Keep the pin test's hash in lockstep.
  const pinSrc = readFileSync(PIN_TEST_PATH, "utf8");
  const updatedPin = pinSrc.replace(/const PINNED_SHA256 = ["'][0-9a-f]{64}["'];/, `const PINNED_SHA256 = '${sha256}';`);
  if (updatedPin === pinSrc) {
    console.error("warning: PINNED_SHA256 line not found in test/vendor-pin.test.mjs");
  } else {
    writeFileSync(PIN_TEST_PATH, updatedPin);
  }

  console.log(`vendor block synced (sha256 ${sha256}, ${canonical.length} bytes). Commit worker.js + test/vendor-pin.test.mjs together.`);
}

main();
