/*
 * 本地预览辅助:调用 worker.fetch 渲染上传页为静态 HTML 文件,
 * 供 Playwright 直接打开冒烟(wrangler dev 在本机因 workerd 具名导出
 * 校验无法启动 —— 原始 commit c65cde9 同样复现,环境级既有问题)。
 * 用法:node scripts/render-upload-preview.mjs [output.html]
 */
import { writeFileSync } from 'node:fs';
import worker from '../worker.js';

const env = {
  OSS_BUCKET: 'bucket',
  OSS_ENDPOINT: 'oss.example',
  OSS_AKID: 'id',
  OSS_AKS: 'secret',
  PUBLIC_STORAGE_HOST: 'https://storage.nightcord.de5.net',
  PUBLIC_R2_HOST: 'https://r2.nightcord.de5.net',
  PUBLIC_UPLOAD_HOST: 'https://upload.nightcord.de5.net',
  // 登录按钮相关验证需要它;传 SEKAI_OAUTH_CLIENT_ID= 覆盖,传 none 关掉
  SEKAI_OAUTH_CLIENT_ID: process.env.SEKAI_OAUTH_CLIENT_ID || 'storage_client',
};

const out = process.argv[2] || 'upload-page-preview.html';
const response = await worker.fetch(
  new Request('https://storage.nightcord.de5.net/', {
    headers: { Accept: 'text/html,application/xhtml+xml' },
  }),
  env,
  { waitUntil: () => {} },
);
const html = await response.text();
writeFileSync(out, html);
console.log(`HTTP ${response.status}, ${html.length} bytes -> ${out}`);
if (!html.includes('data-page="upload"')) {
  console.error('FAIL: 上传页哨兵缺失');
  process.exit(1);
}
