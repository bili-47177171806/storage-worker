/* SPDX-License-Identifier: AGPL-3.0-only */

const MAX_BYTES = 32768;
const MAX_REPORTS = 20;
const PREFIX = 'CSPReports/nightcord/';
const KEY = /^CSPReports\/nightcord\/\d{4}-\d{2}-\d{2}\/[0-9a-f-]{36}\.json$/;

function reply(status, body = null) {
  return new Response(body === null ? null : JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      ...(status === 401 ? { 'WWW-Authenticate': 'Bearer' } : {}),
      ...(status === 405 ? { Allow: 'GET, POST' } : {}),
      ...(status === 503 ? { 'Retry-After': '60' } : {}),
    },
  });
}

async function authorized(request, secret) {
  if (typeof secret !== 'string' || secret.length < 32) return false;
  const supplied = request.headers.get('Authorization')?.match(/^Bearer ([^\s]{32,256})$/)?.[1];
  if (!supplied) return false;
  const bytes = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', bytes.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
  const signature = await crypto.subtle.sign('HMAC', key, bytes.encode(secret));
  return crypto.subtle.verify('HMAC', key, signature, bytes.encode(supplied));
}

async function boundedText(request, limit) {
  if (Number(request.headers.get('Content-Length')) > limit) throw new RangeError();
  if (!request.body) return '';
  const reader = request.body.getReader();
  const decoder = new TextDecoder();
  let size = 0, text = '';
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) { await reader.cancel(); throw new RangeError(); }
      text += decoder.decode(value, { stream: true });
    }
    return text + decoder.decode();
  } finally { reader.releaseLock(); }
}

function safeUrl(value) {
  if (typeof value !== 'string') return '';
  if (['inline', 'eval', 'wasm-eval'].includes(value)) return value;
  try {
    const url = new URL(value);
    return ['http:', 'https:', 'ws:', 'wss:'].includes(url.protocol)
      ? (url.origin + url.pathname).slice(0, 512) : url.protocol;
  } catch { return ''; }
}

function sanitize(input) {
  if (!input || input.version !== 1 || !Array.isArray(input.reports) || input.reports.length > MAX_REPORTS) return null;
  let origin;
  try { origin = new URL(input.origin).origin; } catch { return null; }
  if (!/^https:\/\//.test(origin) || origin !== input.origin) return null;
  const reports = [];
  for (const value of input.reports) {
    if (!value || typeof value !== 'object') continue;
    const documentUrl = safeUrl(value.documentUrl);
    if (!documentUrl.startsWith(origin + '/')) continue;
    if (typeof value.directive !== 'string' || !/^[a-z-]{1,64}$/.test(value.directive)) continue;
    reports.push({ documentUrl, directive: value.directive, blockedUrl: safeUrl(value.blockedUrl),
      disposition: value.disposition === 'enforce' ? 'enforce' : 'report' });
  }
  return { version: 1, receivedAt: new Date().toISOString(), origin, reports };
}

// Only this authenticated route can read reports. The dedicated R2 bucket has
// no public domain and is separate from all user-uploaded media.
export async function handleCspReports(request, env) {
  if (!env.CSP_REPORTS_BUCKET || !env.CSP_REPORT_TOKEN || env.CSP_REPORT_TOKEN.length < 32) return reply(503, { error: 'Report storage is not configured' });
  if (!await authorized(request, env.CSP_REPORT_TOKEN)) return reply(401, { error: 'Unauthorized' });
  const url = new URL(request.url);
  try {
    if (request.method === 'POST') {
      if (request.headers.get('Content-Type')?.split(';')[0].trim() !== 'application/json') return reply(415, { error: 'Expected JSON' });
      let batch;
      try { batch = sanitize(JSON.parse(await boundedText(request, MAX_BYTES))); }
      catch (error) { return reply(error instanceof RangeError ? 413 : 400, { error: 'Invalid report batch' }); }
      if (!batch) return reply(400, { error: 'Invalid report batch' });
      if (!batch.reports.length) return reply(204);
      const key = `${PREFIX}${batch.receivedAt.slice(0,10)}/${crypto.randomUUID()}.json`;
      const result = await env.CSP_REPORTS_BUCKET.put(key, JSON.stringify(batch), {
        httpMetadata: { contentType: 'application/json', cacheControl: 'private, no-store' },
      });
      if (!result) return reply(503, { error: 'Could not store reports' });
      return reply(201, { key, reports: batch.reports.length });
    }
    if (request.method !== 'GET') return reply(405);
    const key = url.searchParams.get('key');
    if (key !== null) {
      if (!KEY.test(key)) return reply(400, { error: 'Invalid report key' });
      const result = await env.CSP_REPORTS_BUCKET.get(key);
      if (!result) return reply(404, { error: 'Report batch not found' });
      return new Response(result.body, { headers: {
        'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'private, no-store', 'X-Content-Type-Options': 'nosniff',
      } });
    }
    const date = url.searchParams.get('date') || new Date().toISOString().slice(0,10);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !Number.isFinite(Date.parse(date)) || new Date(date).toISOString().slice(0,10) !== date) return reply(400, { error: 'Invalid UTC date' });
    const cursor = url.searchParams.get('cursor') || '';
    const limit = Number(url.searchParams.get('limit') || 100);
    if (cursor.length > 2048 || !Number.isInteger(limit) || limit < 1 || limit > 100) return reply(400, { error: 'Invalid page' });
    const result = await env.CSP_REPORTS_BUCKET.list({ prefix: `${PREFIX}${date}/`, limit, ...(cursor ? { cursor } : {}) });
    return reply(200, { date, keys: result.objects.map(object => object.key), cursor: result.truncated ? result.cursor : null });
  } catch {
    console.error('csp_report_storage_unavailable');
    return reply(503, { error: 'Report storage is unavailable' });
  }
}
