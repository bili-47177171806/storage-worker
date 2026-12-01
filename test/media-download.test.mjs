import { test } from 'node:test';
import assert from 'node:assert/strict';
import worker from '../worker.js';

const ENV = { OSS_BUCKET: 'bucket', OSS_ENDPOINT: 'oss.example', PUBLIC_R2_HOST: 'https://media.example' };
const UUID = '01234567-89ab-4def-8123-456789abcdef';
const request = (suffix = '', options) => new Request(`https://media.example/images/${UUID}${suffix}`, options);

test('cold download ranges stream from OSS unchanged, including If-Range', async t => {
  let options;
  t.mock.method(globalThis, 'fetch', async (_url, init) => {
    options = init;
    return new Response('abc', { status: 206, headers: {
      'Content-Type': 'image/png', 'Content-Range': 'bytes 3-5/10', 'Content-Length': '3', ETag: '"v1"',
    } });
  });
  const r = await worker.fetch(request('?download=1', { headers: { Range: 'bytes=3-5', 'If-Range': '"v1"' } }), ENV, {});
  assert.equal(r.status, 206);
  assert.equal(options.headers.get('If-Range'), '"v1"');
  assert.equal(options.headers.get('Range'), 'bytes=3-5');
  assert.equal(options.headers.get('x-oss-range-behavior'), 'standard');
  assert.equal(options.headers.get('Accept-Encoding'), 'identity');
  assert.equal(options.cache, 'no-store');
  assert.equal(options.cf, undefined);
  assert.equal(r.headers.get('Content-Range'), 'bytes 3-5/10');
  assert.match(r.headers.get('Server-Timing'), /^oss_read;dur=/);
  assert.equal(await r.text(), 'abc');
  assert.equal(options.signal.aborted, false);
});

test('unsatisfiable ranges retain HTTP 416 and the object length without caching errors', async t => {
  t.mock.method(globalThis, 'fetch', async () => new Response('origin error', { status: 416, headers: { 'Content-Range': 'bytes */10' } }));
  const r = await worker.fetch(request('?download=1', { headers: { Range: 'bytes=99-' } }), ENV, {});
  assert.equal(r.status, 416);
  assert.equal(r.headers.get('Content-Range'), 'bytes */10');
  assert.equal(r.headers.get('Cache-Control'), 'no-store');
});

test('a temporary read failure is retried before streaming any file bytes', async t => {
  let calls = 0, cancelled = false;
  t.mock.method(globalThis, 'fetch', async () => {
    calls++;
    return calls === 1
      ? new Response(new ReadableStream({ cancel() { cancelled = true; } }), { status: 503 })
      : new Response('whole file');
  });
  const r = await worker.fetch(request('?download=1'), ENV, {});
  assert.equal(await r.text(), 'whole file');
  assert.equal(calls, 2);
  assert.equal(cancelled, true);
});

test('persistent origin errors stop after two attempts and are not cached', async t => {
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async () => { calls++; throw new TypeError('network'); });
  const r = await worker.fetch(request(), ENV, {});
  assert.equal(r.status, 502);
  assert.equal(r.headers.get('Cache-Control'), 'no-store');
  assert.equal(calls, 2);
});

test('mutable gallery objects bypass the edge cache', async t => {
  let options;
  t.mock.method(globalThis, 'fetch', async (_url, init) => { options = init; return Response.json({}); });
  const r = await worker.fetch(new Request('https://media.example/public/gallery/manifest.json'), ENV, {});
  assert.equal(options.cache, 'no-store');
  assert.equal(options.cf, undefined);
  assert.match(r.headers.get('Cache-Control'), /no-store/);
});

test('explicit image previews use bounded JPEG transformations and a distinct upstream cache URL', async t => {
  const urls = [];
  t.mock.method(globalThis, 'fetch', async url => {
    urls.push(new URL(url));
    return new Response('jpg', { headers: { 'Content-Type': 'image/jpeg', 'Content-Length': '3', 'Content-Disposition': 'attachment; filename="a.heic"' } });
  });
  const r = await worker.fetch(request('?preview=1&w=960&format=jpeg&x-oss-process=evil'), ENV, {});
  assert.equal(r.status, 200);
  assert.equal(urls[0].searchParams.get('x-oss-process'), 'image/resize,m_lfit,w_960,h_960,limit_1/quality,q_80/format,jpg/interlace,1');
  assert.equal(r.headers.get('Content-Disposition'), 'inline; filename="preview.jpg"');
  assert.equal(r.headers.get('Content-Length'), '3');
  assert.equal(await r.text(), 'jpg');
  await worker.fetch(request('?download=1'), ENV, {});
  assert.equal(urls[1].search, '', 'original downloads are not resized or transcoded');
});

test('invalid preview sizes and non-image paths are rejected before fetching', async t => {
  t.mock.method(globalThis, 'fetch', async () => { throw new Error('must not fetch'); });
  assert.equal((await worker.fetch(request('?preview=1&w=90000'), ENV, {})).status, 400);
  assert.equal((await worker.fetch(new Request(`https://media.example/files/${UUID}?preview=1`), ENV, {})).status, 400);
});

test('an origin that ignores transformation parameters cannot masquerade as a compressed preview', async t => {
  t.mock.method(globalThis, 'fetch', async () => new Response('heic', { headers: { 'Content-Type': 'image/heic' } }));
  const r = await worker.fetch(request('?preview=1'), ENV, {});
  assert.equal(r.status, 502);
  assert.equal(r.headers.get('Cache-Control'), 'no-store');
});

test('existing image links directly request a compressed WebP while explicit downloads preserve original bytes', async t => {
  const urls = [];
  t.mock.method(globalThis, 'fetch', async url => {
    urls.push(String(url));
    const preview = new URL(url).searchParams.has('x-oss-process');
    return new Response(preview ? 'webp' : 'heic', { headers: {
      'Content-Type': preview ? 'image/webp' : 'image/heic',
      'Content-Disposition': 'attachment; filename="photo.heic"',
    } });
  });
  const image = await worker.fetch(request(), ENV, {});
  assert.equal(image.headers.get('Content-Type'), 'image/webp');
  assert.match(image.headers.get('Content-Disposition'), /^inline/);
  assert.equal(await image.text(), 'webp');
  assert.equal(urls.length, 1, 'no preliminary original image fetch');
  const original = await worker.fetch(request('?download=1'), ENV, {});
  assert.equal(original.headers.get('Content-Type'), 'image/heic');
  assert.equal(await original.text(), 'heic');
  assert.equal(urls.length, 2);
  const file = await worker.fetch(new Request(`https://media.example/files/${UUID}`), ENV, {});
  assert.equal(file.headers.get('Content-Type'), 'image/heic');
  assert.equal(await file.text(), 'heic');
});

test('redirects and error responses cannot disclose origin hostnames or Bucket names', async t => {
  let status = 302;
  t.mock.method(globalThis, 'fetch', async (_url, options) => {
    assert.equal(options.redirect, 'manual');
    return new Response('<Error><HostId>private-origin.example</HostId></Error>', { status, headers: {
      Location: 'https://private-origin.example/bucket/object',
      'x-origin': 'private-origin.example',
    } });
  });
  for (status of [302, 403, 404, 503]) {
    const response = await worker.fetch(request(), ENV, {});
    assert.equal(response.status, status === 404 ? 404 : 502);
    assert.equal(response.headers.get('Location'), null);
    assert.equal(response.headers.get('x-origin'), null);
    assert.ok(!(await response.text()).includes('private-origin'));
  }
});

test('validating a previously cached HEIC returns a new preview instead of an unusable 304', async t => {
  const methods = [];
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    methods.push(options.method);
    if (new URL(url).searchParams.has('x-oss-process')) {
      assert.equal(new Headers(options.headers).has('If-None-Match'), false);
      return new Response('webp', { headers: { 'Content-Type': 'image/webp', ETag: '"webp"' } });
    }
    assert.equal(new Headers(options.headers).has('If-None-Match'), false);
    return new Response('heic', { headers: { 'Content-Type': 'image/heic', ETag: '"heic"' } });
  });
  const response = await worker.fetch(request('', { headers: { 'If-None-Match': '"heic"' } }), ENV, {});
  assert.equal(response.status, 200);
  assert.match(response.headers.get('ETag'), /^W\/"preview-webp-v1-1600-webp"$/);
  assert.equal(await response.text(), 'webp');
  assert.deepEqual(methods, ['GET']);
});

test('original HEAD and conditional responses preserve validators without a response body', async t => {
  t.mock.method(globalThis, 'fetch', async (_url, options) => {
    assert.equal(options.method, 'HEAD');
    assert.equal(options.headers.get('If-None-Match'), '"preview"');
    return new Response(null, { status: 304, headers: { ETag: '"preview"' } });
  });
  const r = await worker.fetch(request('?download=1', { method: 'HEAD', headers: { 'If-None-Match': '"preview"' } }), ENV, {});
  assert.equal(r.status, 304);
  assert.equal(r.headers.get('ETag'), '"preview"');
  assert.equal(r.body, null);
});

test('OSS original-file ETags cannot validate transformed JPEGs or combine incompatible ranges', async t => {
  t.mock.method(globalThis, 'fetch', async (_url, options) => {
    const headers = new Headers(options.headers);
    assert.equal(headers.has('If-None-Match'), false);
    assert.equal(headers.has('If-Modified-Since'), false);
    assert.equal(headers.has('If-Range'), false);
    assert.equal(headers.has('Range'), false);
    return new Response('jpeg', { headers: { 'Content-Type': 'image/jpeg', 'Content-Length': '4', ETag: '"original"' } });
  });
  const first = await worker.fetch(request('?preview=1&format=jpeg', { headers: {
    'If-None-Match': '"original"', 'If-Range': '"original"', Range: 'bytes=1-',
  } }), ENV, {});
  assert.equal(first.status, 200);
  assert.equal(await first.text(), 'jpeg');
  const etag = first.headers.get('ETag');
  assert.notEqual(etag, '"original"');
  const next = await worker.fetch(request('?preview=1&format=jpeg', { headers: { 'If-None-Match': etag } }), ENV, {});
  assert.equal(next.status, 304);
  assert.equal(next.body, null);
  assert.equal(next.headers.get('Content-Length'), null);
  const otherSize = await worker.fetch(request('?preview=1&w=480&format=jpeg', { headers: { 'If-None-Match': etag } }), ENV, {});
  assert.equal(otherSize.status, 200);
  assert.notEqual(otherSize.headers.get('ETag'), etag);
});

test('explicit preview formats have distinct URLs and validators', async t => {
  const urls = [];
  t.mock.method(globalThis, 'fetch', async url => {
    urls.push(new URL(url));
    const type = String(url).includes('format%2Cwebp') ? 'image/webp' : 'image/jpeg';
    return new Response('image', { headers: { 'Content-Type': type, ETag: '"same-source"', 'Last-Modified': 'Tue, 01 Dec 2026 00:00:00 GMT' } });
  });
  const webp = await worker.fetch(request('?preview=1', { headers: { Accept: 'image/avif,image/webp,image/*;q=0.8' } }), ENV, {});
  assert.equal(webp.headers.get('Content-Type'), 'image/webp');
  assert.equal(webp.headers.get('Content-Disposition'), 'inline; filename="preview.webp"');
  assert.match(webp.headers.get('ETag'), /^W\/"preview-webp-v1-1600-/);
  assert.equal(webp.headers.get('Last-Modified'), null);
  assert.equal(webp.headers.get('Accept-Ranges'), 'none');
  assert.equal(webp.headers.get('Vary'), 'Host');
  assert.match(urls[0].searchParams.get('x-oss-process'), /quality,q_80\/format,webp$/);
  const jpeg = await worker.fetch(request('?preview=1&format=jpeg', { headers: { Accept: 'image/jpeg', 'If-None-Match': webp.headers.get('ETag') } }), ENV, {});
  assert.equal(jpeg.status, 200);
  assert.equal(jpeg.headers.get('Content-Type'), 'image/jpeg');
  assert.notEqual(jpeg.headers.get('ETag'), webp.headers.get('ETag'));
});

test('default preview format is stable across Accept headers and explicit formats have their own URLs', async t => {
  const formats = [];
  t.mock.method(globalThis, 'fetch', async url => {
    const webp = new URL(url).searchParams.get('x-oss-process').endsWith('format,webp');
    formats.push(webp ? 'webp' : 'jpeg');
    return new Response('image', { headers: { 'Content-Type': webp ? 'image/webp' : 'image/jpeg' } });
  });
  for (const Accept of ['*/*', 'image/webp;q=0, image/*', 'image/webp;q=invalid', 'IMAGE/WEBP ; q=0.5']) {
    await worker.fetch(request('?preview=1', { headers: { Accept } }), ENV, {});
  }
  await worker.fetch(request('?preview=1&format=jpeg', { headers: { Accept: 'image/webp' } }), ENV, {});
  await worker.fetch(request('?preview=1&format=webp'), ENV, {});
  assert.deepEqual(formats, ['webp', 'webp', 'webp', 'webp', 'jpeg', 'webp']);
  assert.equal((await worker.fetch(request('?preview=1&format=avif'), ENV, {})).status, 400);
});

test('unsupported image processing redirects only to the public original without exposing OSS errors', async t => {
  const processes = [];
  t.mock.method(globalThis, 'fetch', async url => {
    const process = new URL(url).searchParams.get('x-oss-process');
    processes.push(process);
    if (process?.endsWith('format,webp')) return new Response('private origin error', { status: 400 });
    return new Response('image', { headers: { 'Content-Type': process ? 'image/jpeg' : 'image/heic', ETag: '"source"' } });
  });
  const r = await worker.fetch(request('', { headers: { Accept: 'image/webp' } }), ENV, {});
  assert.equal(r.status, 302);
  assert.equal(r.headers.get('Location'), `https://media.example/images/${UUID}?download=1`);
  assert.equal(r.headers.get('Cache-Control'), 'no-store');
  assert.equal(await r.text(), '');
  assert.equal(processes.length, 1);
});

test('original downloads override preview options and browser WebP support', async t => {
  t.mock.method(globalThis, 'fetch', async url => {
    assert.equal(new URL(url).search, '');
    return new Response('original', { headers: { 'Content-Type': 'image/heic' } });
  });
  const r = await worker.fetch(request('?download=1&preview=1&format=webp', { headers: { Accept: 'image/webp' } }), ENV, {});
  assert.equal(r.headers.get('Content-Type'), 'image/heic');
  assert.equal(await r.text(), 'original');
  assert.equal(r.headers.get('Vary'), 'Host');
});

test('API docs and rejected storage downloads cannot share cached media responses', async t => {
  const env = { ...ENV, OSS_AKID: 'key', OSS_AKS: 'secret', PUBLIC_STORAGE_HOST: 'https://storage.example' };
  t.mock.method(globalThis, 'fetch', async () => { throw new Error('unexpected origin request'); });
  const r = await worker.fetch(new Request(`https://storage.example/images/${UUID}`), env, {});
  assert.equal(r.status, 410);
  assert.equal(r.headers.get('Cache-Control'), 'no-store');
  assert.equal(r.headers.get('Vary'), 'Host');
  const docs = await worker.fetch(new Request('https://storage.example/?json'), env, {});
  assert.deepEqual(new Set(docs.headers.get('Vary').toLowerCase().split(/,\s*/)), new Set(['accept', 'host']));
});

test('bounded previews ignore byte ranges while original-file downloads retain resume support', async t => {
  t.mock.method(globalThis, 'fetch', async (_url, options) => {
    assert.equal(options.headers.has('Range'), false);
    return new Response('whole-preview', { headers: { 'Content-Type': 'image/webp', 'Accept-Ranges': 'bytes' } });
  });
  const r = await worker.fetch(request('?preview=1', { headers: { Accept: 'image/webp', Range: 'bytes=2-4' } }), ENV, {});
  assert.equal(r.status, 200);
  assert.equal(r.headers.get('Accept-Ranges'), 'none');
  assert.equal(await r.text(), 'whole-preview');
});

test('transparent PNG can be explicitly selected and preview HEAD has the representation length', async t => {
  let cancelled = false;
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    assert.match(new URL(url).searchParams.get('x-oss-process'), /w_480,h_480.*format,png$/);
    assert.equal(options.method, 'GET', 'OSS HEAD ignores the transformation');
    return new Response(new ReadableStream({ cancel() { cancelled = true; } }), { headers: { 'Content-Type': 'image/png', 'Content-Length': '7289', ETag: '"source"' } });
  });
  const r = await worker.fetch(request('?w=480&format=png', { method: 'HEAD' }), ENV, {});
  assert.equal(r.status, 200);
  assert.equal(r.body, null);
  assert.equal(r.headers.get('Content-Length'), '7289');
  assert.equal(r.headers.get('Content-Disposition'), 'inline; filename="preview.png"');
  assert.match(r.headers.get('ETag'), /preview-png-v1-480-/);
  assert.equal(cancelled, true);
});

test('an origin that ignores If-Range cannot mix bytes from different file revisions', async t => {
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async (_url, options) => {
    calls++;
    if (calls === 1) return new Response('new', { status: 206, headers: { ETag: '"new-file"', 'Content-Range': 'bytes 0-2/8' } });
    assert.equal(options.headers.has('Range'), false);
    assert.equal(options.headers.has('If-Range'), false);
    return new Response('new-file', { headers: { ETag: '"new-file"', 'Content-Length': '8' } });
  });
  const r = await worker.fetch(new Request(`https://media.example/files/${UUID}`, { headers: { Range: 'bytes=0-2', 'If-Range': '"old-file"' } }), ENV, {});
  assert.equal(r.status, 200);
  assert.equal(await r.text(), 'new-file');
  assert.equal(calls, 2);
});
