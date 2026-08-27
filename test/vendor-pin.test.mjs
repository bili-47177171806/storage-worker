// SPDX-License-Identifier: AGPL-3.0-only

// Pins the vendored sekai-auth + sekai-design payload embedded in worker.js.
// The hash between the sentinels is maintained by scripts/embed-vendor.mjs;
// when this test fails after an upgrade, diff the new sibling-repo content
// against the previous tag before accepting the new PINNED_SHA256.

import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { SEKAI_VENDORS_JSON } from '../worker.js';

const PINNED_SHA256 = 'e0dc434ca9ece36c3ee4e747ab81de76a78853a35cff90881a245593dd86248a';

const workerSrc = readFileSync(path.resolve(import.meta.dirname, '../worker.js'), 'utf8');

const FORBIDDEN_CPS = [
  0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
  0x0b, 0x0c, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
  0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x7f,
  0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
  0x2066, 0x2067, 0x2068, 0x2069, 0xfeff,
];

function firstForbidden(text) {
  for (let i = 0; i < text.length; i++) {
    if (FORBIDDEN_CPS.includes(text.charCodeAt(i))) {
      return `U+${text.charCodeAt(i).toString(16).padStart(4, '0')}`;
    }
  }
  return null;
}

describe('vendored assets in worker.js', () => {
  const raw = SEKAI_VENDORS_JSON;

  test('sentinel block is well-formed and hash-pinned', () => {
    const m = workerSrc.match(
      /\/\* __SEKAI_VENDOR_BEGIN__ ([0-9a-f]{64}) \*\/\r?\n[\s\S]*?\r?\n\/\* __SEKAI_VENDOR_END__ \*\//,
    );
    assert.ok(m, 'sentinel block missing from worker.js');
    const parsed = JSON.parse(raw);
    const canonical = JSON.stringify(parsed);
    assert.equal(raw, canonical, 'embedded literal must be single-line canonical JSON');
    assert.equal(m[1], PINNED_SHA256, 'sentinel sha256 drifted — run npm run vendor, then review the diff against sibling tags');
    assert.equal(
      createHash('sha256').update(canonical, 'utf8').digest('hex'),
      PINNED_SHA256,
      'payload bytes no longer match the pinned hash',
    );
  });

  test('no forbidden control characters or </script anywhere in the payload', () => {
    const decoded = JSON.parse(raw);
    const leaves = [decoded.sekai_auth, ...Object.values(decoded.css)];
    for (const text of [raw, ...leaves]) {
      assert.equal(firstForbidden(text), null, `forbidden control char in ${text === raw ? 'serialized literal' : 'decoded asset'}`);
      assert.ok(!text.includes('</script'), '"</script" must never appear in embedded vendor content');
      assert.ok(!text.toLowerCase().includes('@sekai-vendor'), '@sekai-vendor marker must not leak into the single-file Worker');
    }
  });

  test('sekai_auth decodes to the recognizable IIFE SDK', () => {
    const sdk = JSON.parse(raw).sekai_auth;
    assert.ok(sdk.startsWith('(function (global) {'), 'SDK should start with its IIFE prologue');
    assert.ok(sdk.includes("global.SekaiAuthSDK = SekaiAuthSDK;"), 'missing SekaiAuthSDK export anchor');
    assert.ok(sdk.includes('global.SekaiPassAuth = SekaiAuth;'), 'missing legacy global alias');
  });

  test('each design CSS is the Apache-2.0 upstream layer, CSP-clean', () => {
    const css = JSON.parse(raw).css;
    assert.ok(Object.keys(css).length >= 11, 'expected all 11 design layers to be embedded');
    for (const [name, text] of Object.entries(css)) {
      assert.ok(
        text.startsWith('/* SPDX-License-Identifier: Apache-2.0 */'),
        `${name} does not start with the upstream SPDX header`,
      );
      assert.ok(!/@import\b/.test(text), `${name} contains @import — blocked by CSP`);
      assert.ok(!/\burl\s*\(/.test(text), `${name} contains url() — external references break under CSP`);
    }
  });
});
