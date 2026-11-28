/* SPDX-License-Identifier: AGPL-3.0-only */
import assert from 'node:assert/strict';
import test from 'node:test';
import worker from '../worker.js';

const secret = 'internal-csp-secret-'.repeat(3);
const env = { OSS_BUCKET: 'bucket', OSS_ENDPOINT: 'oss.example', OSS_AKID: 'access-id', OSS_AKS: 'access-secret',
  OSS_UPLOAD_HOST: 'https://public-upload.example', PUBLIC_STORAGE_HOST: 'https://storage.example', PUBLIC_R2_HOST: 'https://media.example', CSP_REPORT_TOKEN: secret };
const origin = 'https://chat.example';
const report = { documentUrl: origin + '/auth/callback?code=secret#token', directive: 'img-src', blockedUrl: 'https://user:password@external.example/image.png?token=secret#fragment', disposition: 'report', sample: 'private text', policy: 'nonce-secret' };
function request(method = 'POST', body = { version: 1, origin, reports: [report] }, search = '') {
  return new Request('https://storage.example/internal/csp-reports' + search, {
    method, headers: { Authorization: `Bearer ${secret}`, 'Content-Type': 'application/json' },
    ...(method === 'POST' ? { body: typeof body === 'string' ? body : JSON.stringify(body) } : {}),
  });
}
test('report storage authenticates, strips secrets, writes to the private bucket and reads reports back', async t => {
  const objects = new Map(); let puts = 0;
  env.CSP_REPORTS_BUCKET = {
    async put(key, body, options) {
      puts++;
      assert.equal(options.httpMetadata.cacheControl, 'private, no-store');
      objects.set(key, body);
      return { key };
    },
    async get(key) { return objects.has(key) ? { body: objects.get(key) } : null; },
    async list(options) {
      assert.equal(options.prefix, 'CSPReports/nightcord/2026-11-28/');
      assert.equal(options.limit, 100);
      assert.equal(options.cursor, 'page+2');
      return { objects: [...objects.keys()].map(key => ({key})), truncated: true, cursor: 'page+3' };
    },
  };
  t.mock.method(globalThis, 'fetch', async () => { assert.fail('CSP archive must use its private binding'); });
  const unauthorized = request(); unauthorized.headers.delete('Authorization');
  assert.equal((await worker.fetch(unauthorized, env, {})).status, 401);
  const wrong = request(); wrong.headers.set('Authorization', 'Bearer ' + 'x'.repeat(48));
  assert.equal((await worker.fetch(wrong, env, {})).status, 401);
  assert.equal(puts, 0);
  const response = await worker.fetch(request(), env, {});
  assert.equal(response.status, 201);
  const { key } = await response.json();
  assert.match(key, /^CSPReports\/nightcord\/\d{4}-\d{2}-\d{2}\/[0-9a-f-]{36}\.json$/);
  const stored = JSON.parse(objects.get(key));
  assert.deepEqual(stored.reports, [{ documentUrl: origin + '/auth/callback', directive: 'img-src', blockedUrl: 'https://external.example/image.png', disposition: 'report' }]);
  assert.doesNotMatch(JSON.stringify(stored), /secret|private text|nonce-|password/);
  const read = await worker.fetch(request('GET', undefined, '?key=' + encodeURIComponent(key)), env, {});
  assert.equal(read.status, 200);
  assert.equal(read.headers.get('Cache-Control'), 'private, no-store');
  assert.deepEqual(await read.json(), stored);
  const list = await worker.fetch(request('GET', undefined, '?date=2026-11-28&cursor=page%2B2'), env, {});
  assert.equal(list.status, 200);
  assert.deepEqual(await list.json(), { date: '2026-11-28', keys: [key], cursor: 'page+3' });
});

test('storage rejects malformed reports and arbitrary reads without accessing storage', async t => {
  env.CSP_REPORTS_BUCKET = { put: async () => assert.fail('unexpected archive write'), get: async () => assert.fail('unexpected archive read'), list: async () => assert.fail('unexpected archive list') };
  t.mock.method(globalThis, 'fetch', async () => { assert.fail('unexpected HTTP request'); });
  for (const [input,status] of [['{',400], ['x'.repeat(32769),413], [{version:1,origin,reports:Array(21).fill(report)},400]]) {
    assert.equal((await worker.fetch(request('POST',input),env,{})).status,status);
  }
  const stream = new Request('https://storage.example/internal/csp-reports', {method:'POST',headers:{Authorization:`Bearer ${secret}`,'Content-Type':'application/json'},duplex:'half',body:new ReadableStream({start(controller){controller.enqueue(new Uint8Array(32769));controller.close();}})});
  assert.equal((await worker.fetch(stream,env,{})).status,413);
  for (const search of ['?key=AttachFiles/sekai/private','?key=../secret','?date=2026-02-30','?limit=1000']) assert.equal((await worker.fetch(request('GET',undefined,search),env,{})).status,400);
  const ignored = await worker.fetch(request('POST',{version:1,origin,reports:[{...report,documentUrl:'https://elsewhere.example/'}]}),env,{});
  assert.equal(ignored.status,204);
  assert.equal((await worker.fetch(request(),{...env,CSP_REPORT_TOKEN:undefined},{})).status,503);
});

test('bucket write failures are not acknowledged as saved reports', async t => {
  env.CSP_REPORTS_BUCKET = { put: async () => { throw new Error('storage unavailable'); } };
  t.mock.method(console, 'error', () => {});
  const response=await worker.fetch(request(),env,{});
  assert.equal(response.status,503);
  assert.equal(response.headers.get('Retry-After'),'60');
});
