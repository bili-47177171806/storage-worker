import { test } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import worker from '../worker.js';

const ENV = {
  OSS_BUCKET: 'bucket', OSS_ENDPOINT: 'oss.example', OSS_AKID: 'id', OSS_AKS: 'secret',
  PUBLIC_STORAGE_HOST: 'https://storage.example', PUBLIC_R2_HOST: 'https://media.example',
  PUBLIC_UPLOAD_HOST: 'https://upload.example',
};
const UUID = '01234567-89ab-4def-8123-456789abcdef';
const RESULT = { uuid: UUID, name: 'file.bin', kind: 'file', type: 'application/octet-stream', size_bytes: 4, url: `/files/${UUID}` };
const INIT = { upload: { url: 'https://upload.example', fields: { key: 'object' } }, complete_token: 'complete-token' };

async function engine(fetch, send = xhr => xhr.respond(204), timers = {}) {
  const response = await worker.fetch(new Request('https://storage.example/', { headers: { Accept: 'text/html' } }), ENV, {});
  const html = await response.text();
  let source = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => m[1])
    .find(s => s.includes('window.__STORAGE_UPLOAD_FILE__'));
  assert.ok(source);
  // Execute the shipped browser engine with a transport harness. Only the
  // unrelated login/history bootstraps are replaced by access to test hooks.
  source = source.replace('initAuth();\n\nrenderHistory();',
    'window.engine = { jsonPost, uploadFileV2, uploadDirectV2, uploadMultipartV2, runLimited, xhrSend, setAuth(value) { auth = value; } };');
  class XHR extends EventTarget {
    constructor() { super(); this.upload = new EventTarget(); this.headers = {}; }
    open(method, url) { this.method = method; this.url = url; }
    getResponseHeader(name) { return this.headers[name.toLowerCase()] || null; }
    send(body) { queueMicrotask(() => send(this, body)); }
    respond(status, headers = {}, body = '') {
      this.status = status; this.headers = headers; this.responseText = body;
      this.upload.dispatchEvent(new Event('load'));
      this.dispatchEvent(new Event('load'));
    }
    abort() { this.dispatchEvent(new Event('abort')); }
  }
  const element = () => ({ dataset: {}, style: {}, addEventListener() {}, classList: { add() {}, remove() {} } });
  const app = element();
  app.dataset = { origin: 'https://storage.example', r2Host: 'https://media.example', anonMax: String(512 * 1024 ** 2), directMax: String(800 * 1024 ** 2) };
  const window = {};
  vm.runInNewContext(source, {
    window, document: { getElementById: id => id === 'app' ? app : element(), querySelector: element },
    fetch, XMLHttpRequest: XHR, FormData, Blob, AbortController,
    setTimeout: timers.setTimeout || ((fn, ms) => setTimeout(fn, ms < 45000 ? 0 : ms)),
    clearTimeout: timers.clearTimeout || clearTimeout,
  });
  return window.engine;
}

test('completion retries without uploading the file or refreshing OAuth again', async () => {
  let inits = 0, uploads = 0, completes = 0, authCalls = 0;
  const e = await engine(async (url, options) => {
    if (url.endsWith('/init')) { inits++; return Response.json(INIT); }
    completes++;
    assert.equal(options.headers.Authorization, undefined);
    return completes === 1 ? new Response('', { status: 503 }) : Response.json(RESULT);
  }, xhr => { uploads++; xhr.respond(204); });
  e.setAuth({ isAuthenticated: () => true, getAccessToken: async () => { authCalls++; return 'login-token'; } });
  const result = await e.uploadFileV2(new File(['data'], 'file.bin'), () => {});
  assert.equal(result.uuid, UUID);
  assert.deepEqual({ inits, uploads, completes, authCalls }, { inits: 1, uploads: 1, completes: 2, authCalls: 1 });
});

test('a lost upload response is recovered by confirmation without retransmitting bytes', async () => {
  let uploads = 0;
  const e = await engine(async url => Response.json(url.endsWith('/init') ? INIT : RESULT), xhr => {
    uploads++; xhr.dispatchEvent(new Event('error'));
  });
  assert.equal((await e.uploadDirectV2(new File(['data'], 'file.bin'), () => {})).uuid, UUID);
  assert.equal(uploads, 1);
});

test('retransmission reuses the same form only after OSS confirms that the object is absent', async () => {
  let inits = 0, uploads = 0, confirms = 0;
  const keys = [];
  const e = await engine(async url => {
    if (url.endsWith('/init')) { inits++; return Response.json(INIT); }
    confirms++;
    return confirms === 1 ? Response.json({ error: 'Upload is not present in object storage' }, { status: 409 }) : Response.json(RESULT);
  }, (xhr, body) => { uploads++; keys.push(body.get('key')); xhr.respond(uploads === 1 ? 503 : 204); });
  await e.uploadDirectV2(new File(['data'], 'file.bin'), () => {});
  assert.deepEqual({ inits, uploads, keys }, { inits: 1, uploads: 2, keys: ['object', 'object'] });
});

test('ambiguous verification failures do not trigger a second file transfer', async () => {
  let uploads = 0;
  const e = await engine(async url => url.endsWith('/init') ? Response.json(INIT) : new Response('', { status: 503 }), xhr => {
    uploads++; xhr.dispatchEvent(new Event('error'));
  });
  await assert.rejects(e.uploadDirectV2(new File(['data'], 'file.bin'), () => {}));
  assert.equal(uploads, 1);
});

test('init and permanent validation errors are not automatically repeated', async () => {
  const calls = [];
  const e = await engine(async url => { calls.push(url); return new Response('', { status: url.endsWith('/init') ? 503 : 400 }); });
  await assert.rejects(e.jsonPost('/v2/upload/init', {}));
  await assert.rejects(e.jsonPost('/v2/upload/complete', {}));
  assert.equal(calls.length, 2);
});

test('a stalled upload is aborted, clears its timer, and is marked retryable', async () => {
  const timers = new Map();
  let sent;
  const e = await engine(async () => {}, xhr => { sent = xhr; }, {
    setTimeout(fn, ms) { timers.set(ms, fn); return ms; },
    clearTimeout(id) { timers.delete(id); },
  });
  const pending = e.xhrSend({ method: 'PUT', url: 'https://upload.example', body: new Blob(['data']), timeout: 900000 });
  await Promise.resolve();
  assert.ok(sent);
  const rejected = assert.rejects(pending, err => err.retryable === true);
  timers.get(120000)();
  await rejected;
  assert.equal(timers.size, 0);
});

test('multipart retries only failed parts with freshly signed URLs', async () => {
  const calls = [], transfers = new Map();
  let signatures = 0;
  const e = await engine(async (url, options) => {
    const body = JSON.parse(options.body); calls.push(url);
    if (url.endsWith('/init')) return Response.json({ multipart_token: 'mp', part_size: 2, part_count: 2, recommended_concurrency: 2 });
    if (url.endsWith('/parts')) {
      signatures++;
      return Response.json({ parts: body.part_numbers.map(n => ({ part_number: n, upload: { url: `https://upload.example/${n}?signed=${signatures}` } })) });
    }
    assert.equal(url.endsWith('/complete'), true);
    assert.deepEqual(body.parts, [{ part_number: 1, etag: 'etag-1' }, { part_number: 2, etag: 'etag-2' }]);
    return Response.json(RESULT);
  }, xhr => {
    const n = Number(new URL(xhr.url).pathname.slice(1));
    transfers.set(n, (transfers.get(n) || 0) + 1);
    if (n === 2 && transfers.get(n) === 1) xhr.respond(403);
    else xhr.respond(200, { etag: `etag-${n}` });
  });
  assert.equal((await e.uploadMultipartV2(new File(['data'], 'file.bin'), () => {}, 'login')).uuid, UUID);
  assert.equal(transfers.get(1), 1);
  assert.equal(transfers.get(2), 2);
  assert.equal(signatures, 2);
  assert.ok(!calls.some(url => url.endsWith('/abort')));
});

test('the pool stops scheduling and waits for in-flight work before rejecting', async () => {
  const e = await engine(async () => {});
  const started = [];
  let release;
  const pending = e.runLimited([1, 2, 3, 4], 2, async n => {
    started.push(n);
    if (n === 1) throw new Error('failed');
    await new Promise(resolve => { release = resolve; });
  });
  let settled = false;
  const rejected = assert.rejects(pending, /failed/).then(() => { settled = true; });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(settled, false);
  assert.deepEqual(started, [1, 2]);
  release(); await rejected;
});

test('logged-in 32 MiB files use multipart while anonymous files use direct upload', async () => {
  const paths = [];
  const e = await engine(async url => { paths.push(url); return new Response('', { status: 400 }); });
  const file = { size: 32 * 1024 ** 2, name: 'large.bin', type: '' };
  await assert.rejects(e.uploadFileV2(file, () => {}));
  e.setAuth({ isAuthenticated: () => true, getAccessToken: async () => 'login' });
  await assert.rejects(e.uploadFileV2(file, () => {}));
  assert.deepEqual(paths, ['https://storage.example/v2/upload/init', 'https://storage.example/v2/upload/multipart/init']);
});
