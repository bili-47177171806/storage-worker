/* SPDX-License-Identifier: AGPL-3.0-only */
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { resolve, dirname } from 'node:path';

const args = process.argv.slice(2);
function option(name, fallback) { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : fallback; }
const date = option('--date', new Date().toISOString().slice(0,10));
if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) throw new Error('Use --date YYYY-MM-DD (UTC)');
const base = option('--base', process.env.CSP_STORAGE_URL || 'https://storage.nightcord.de5.net');
const file = option('--token-file', '');
const token = file ? JSON.parse(await readFile(file, 'utf8')).CSP_REPORT_TOKEN : process.env.CSP_REPORT_TOKEN;
if (!token) throw new Error('Set CSP_REPORT_TOKEN or pass --token-file with a local secrets JSON file');
const output = resolve(option('--output', `.wrangler/csp-reports/${date}.jsonl`));
async function get(params) {
  const url = new URL('/internal/csp-reports', base);
  url.search = new URLSearchParams(params).toString();
  const response = await fetch(url, { headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(20000) });
  if (!response.ok) throw new Error(`Report export failed: HTTP ${response.status}`);
  return response.json();
}
const records = [], summary = new Map();
let cursor = '', objects = 0;
do {
  const page = await get({ date, ...(cursor ? { cursor } : {}) });
  for (const key of page.keys) {
    const batch = await get({ key });
    objects++;
    for (const report of batch.reports) {
      const row = { receivedAt: batch.receivedAt, origin: batch.origin, ...report };
      records.push(row);
      const group = `${report.disposition} | ${report.directive} | ${report.blockedUrl}`;
      summary.set(group, (summary.get(group) || 0) + 1);
    }
  }
  cursor = page.cursor;
} while (cursor);
await mkdir(dirname(output), { recursive: true });
await writeFile(output, records.map(row => JSON.stringify(row)).join('\n') + (records.length ? '\n' : ''));
console.log(JSON.stringify({ date, objects, reports: records.length, output,
  groups: [...summary].sort((a,b)=>b[1]-a[1]).map(([group,count])=>({group,count})) }, null, 2));
