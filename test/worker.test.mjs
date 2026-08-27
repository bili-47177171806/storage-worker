/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2025-2026 The 25-ji-code-de Team
 *
 * storage-worker 的单元测试。
 *
 * 本仓 1600+ 行此前零测试。这里覆盖的是纯函数 —— 尤其是几个
 * 直接关系到安全的：路径白名单、文件名解码、sanitize、UUID 校验。
 */

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

import worker, {
  CORS_HEADERS,
  SAFE_USERIDS,
  ANON_MAX_UPLOAD_BYTES,
  MAX_UPLOAD_BYTES,
  UUID_RE,
  cfg,
  configOk,
  getSafeId,
  negotiateDocsFormat,
  estimateMarkdownTokens,
  inferKind,
  safeDecodeFilename,
  extOf,
  sanitize,
  encRFC5987,
  trimUploadHistory,
} from '../worker.js';

describe('getSafeId —— 路径白名单', () => {
  test('接受白名单里的首段', () => {
    for (const id of SAFE_USERIDS) {
      assert.equal(getSafeId(`${id}/a/b.png`), id);
      assert.equal(getSafeId(`/${id}/a.png`), id, '前导斜杠应被忽略');
    }
  });

  test('拒绝不在白名单的首段', () => {
    assert.equal(getSafeId('private/secret.png'), null);
    assert.equal(getSafeId('admin/../public/x.png'), null);
  });

  test('只看首段 —— 白名单值出现在后面不算数', () => {
    assert.equal(getSafeId('evil/public/x.png'), null);
  });

  test('空路径返回 null', () => {
    assert.equal(getSafeId(''), null);
    assert.equal(getSafeId('/'), null);
    assert.equal(getSafeId('///'), null);
  });
});

describe('UUID_RE', () => {
  test('接受合法的 v1–v5 UUID', () => {
    assert.ok(UUID_RE.test('a1b2c3d4-5678-40ab-89ef-1234567890ab'));
    assert.ok(UUID_RE.test('A1B2C3D4-5678-40AB-89EF-1234567890AB'), '大小写不敏感');
  });

  test('拒绝畸形值与路径穿越尝试', () => {
    assert.ok(!UUID_RE.test('not-a-uuid'));
    assert.ok(!UUID_RE.test('a1b2c3d4-5678-40ab-89ef-1234567890a'), '少一位');
    assert.ok(!UUID_RE.test('../a1b2c3d4-5678-40ab-89ef-1234567890ab'));
    assert.ok(!UUID_RE.test('a1b2c3d4-5678-90ab-89ef-1234567890ab'), '版本位必须是 1-5');
    assert.ok(!UUID_RE.test('a1b2c3d4-5678-40ab-79ef-1234567890ab'), 'variant 位必须是 8/9/a/b');
  });
});

describe('safeDecodeFilename', () => {
  test('解码百分号编码', () => {
    assert.equal(safeDecodeFilename('hello%20world.png'), 'hello world.png');
    assert.equal(safeDecodeFilename('%E5%9B%BE%E7%89%87.png'), '图片.png');
  });

  test('空值回落到 file', () => {
    assert.equal(safeDecodeFilename(''), 'file');
    assert.equal(safeDecodeFilename(null), 'file');
    assert.equal(safeDecodeFilename('   '), 'file');
  });

  test('畸形编码返回 null 而不抛异常', () => {
    assert.equal(safeDecodeFilename('%'), null);
    assert.equal(safeDecodeFilename('%ZZ'), null);
  });

  test('超长文件名返回 null', () => {
    assert.equal(safeDecodeFilename('a'.repeat(513)), null);
    assert.equal(safeDecodeFilename('a'.repeat(512)).length, 512);
  });
});

describe('sanitize —— 文件名清洗', () => {
  test('保留中日韩等非 ASCII 字符', () => {
    assert.equal(sanitize('图片.png'), '图片.png');
    assert.equal(sanitize('なこ.jpg'), 'なこ.jpg');
  });

  test('替换掉路径分隔符与控制字符', () => {
    assert.ok(!sanitize('a/b.png').includes('/'));
    assert.ok(!sanitize('a\\b.png').includes('\\'));
    // 用转义写，不要写裸控制字符 —— 裸的会让整个文件被 grep/git 当成二进制
    assert.ok(!sanitize('a\u0000b.png').includes('\u0000'));
  });

  test('折叠连续下划线', () => {
    assert.ok(!/_{2,}/.test(sanitize('a///b.png')));
  });

  test('空值回落到 file', () => {
    assert.equal(sanitize(''), 'file');
    assert.equal(sanitize(null), 'file');
  });

  test('清洗后不产生路径穿越', () => {
    const result = sanitize('../../etc/passwd');
    assert.ok(!result.includes('/'));
  });

  test('双引号被清掉 —— 结果会被插进两处 filename="..."', () => {
    /*
     * sanitize 的输出有两个下游，都是把它放进引号里：
     *   buildContentDisposition → `attachment; filename="${d}"`
     *   postToOSSOnce 的 multipart → `name="file"; filename="${displayName}"`
     *
     * 后者是**签过名的 POST 表单**。一个没被清掉的 `"` 就能闭合引号
     * 往里塞参数，而那一段没有别的转义兜底。
     */
    assert.ok(!sanitize('evil".txt').includes('"'));
    const injected = sanitize('a"; filename="b.html');
    assert.ok(!injected.includes('"'), `还有引号：${injected}`);
  });

  test('ASCII 里只留词字符与 . -，其余全部替换', () => {
    /*
     * 把**边界**钉死，因为那个正则极容易读错：字符类里连字符后面跟的是
     * U+00A0（不间断空格），不是普通空格。看成普通空格就会以为范围从
     * U+0020 起，从而以为引号、分号、空格都能通过 —— 实际都会变成下划线。
     *
     * 我自己就照着抄错过一次，据此得出「引号能闭合 filename」的错误结论。
     * 所以这个文件里凡是不可见字符一律写 \u 转义，绝不写字面量 ——
     * 顺带一提，本文件此前还留着两个**裸 NUL 字节**，
     * 让 grep 与 git 把整个文件当成二进制。
     */
    for (const ch of ['a', 'Z', '0', '_', '.', '-']) {
      assert.equal(sanitize(`x${ch}y`), `x${ch}y`, `${ch} 应当保留`);
    }

    const REPLACED = [
      '\u0020', '"', "'", '\\', '/', ';', ':', '?', '*', '<', '>', '|', '&', '#',
    ];
    for (const ch of REPLACED) {
      const out = sanitize(`x${ch}y`);
      assert.equal(out, 'x_y', `${JSON.stringify(ch)} 应当被替换，得到 ${JSON.stringify(out)}`);
    }
  });

  test('非 ASCII 从 U+00A0 起全部保留', () => {
    // 边界两侧各验一个：U+007F（ASCII 末尾）应替换，U+00A0 应保留
    assert.equal(sanitize('x\u007fy'), 'x_y');
    assert.equal(sanitize('x\u00a0y'), 'x\u00a0y');
    assert.equal(sanitize('x\u00e9y'), 'x\u00e9y');
  });
});

describe('extOf', () => {
  test('取小写扩展名', () => {
    assert.equal(extOf('a.PNG'), '.png');
    assert.equal(extOf('archive.tar.gz'), '.gz');
  });

  test('无扩展名返回空串', () => {
    assert.equal(extOf('README'), '');
  });

  test('以点开头的隐藏文件整体算扩展名', () => {
    assert.equal(extOf('.gitignore'), '.gitignore');
  });
});

describe('encRFC5987', () => {
  test('转义 Content-Disposition 里会出问题的字符', () => {
    for (const ch of ["'", '(', ')', '*']) {
      assert.ok(!encRFC5987(`a${ch}b.png`).includes(ch), ch);
    }
  });

  test('非 ASCII 走百分号编码', () => {
    assert.equal(encRFC5987('图片.png'), '%E5%9B%BE%E7%89%87.png');
  });
});

describe('inferKind', () => {
  test('显式 hint 优先于 MIME', () => {
    assert.equal(inferKind('image/png', 'file'), 'file');
    assert.equal(inferKind('application/pdf', 'image'), 'image');
    assert.equal(inferKind('image/png', 'STICKER'), 'sticker', 'hint 大小写不敏感');
  });

  test('无 hint 时按 MIME 推断', () => {
    assert.equal(inferKind('image/jpeg'), 'image');
    assert.equal(inferKind('IMAGE/JPEG'), 'image', 'MIME 大小写不敏感');
    assert.equal(inferKind('application/pdf'), 'file');
  });

  test('无法识别的 hint 被忽略', () => {
    assert.equal(inferKind('image/png', 'nonsense'), 'image');
  });

  test('全空时回落到 file', () => {
    assert.equal(inferKind(), 'file');
    assert.equal(inferKind('', ''), 'file');
  });
});

describe('negotiateDocsFormat', () => {
  const req = (accept) => new Request('https://s.example/', accept ? { headers: { Accept: accept } } : {});
  const url = (qs = '') => new URL(`https://s.example/${qs}`);

  test('query 参数优先于 Accept 头', () => {
    assert.equal(negotiateDocsFormat(req('text/html'), url('?json')), 'json');
    assert.equal(negotiateDocsFormat(req('text/html'), url('?markdown')), 'markdown');
    assert.equal(negotiateDocsFormat(req('text/html'), url('?md')), 'markdown');
    assert.equal(negotiateDocsFormat(req('text/html'), url('?format=json')), 'json');
    assert.equal(negotiateDocsFormat(req('text/html'), url('?format=md')), 'markdown');
    assert.equal(negotiateDocsFormat(req('text/html'), url('?format=markdown')), 'markdown');
  });

  test('按 Accept 头协商，具体类型优先于 */*', () => {
    assert.equal(negotiateDocsFormat(req('text/markdown'), url()), 'markdown');
    assert.equal(negotiateDocsFormat(req('text/x-markdown'), url()), 'markdown');
    assert.equal(negotiateDocsFormat(req('application/json'), url()), 'json');
    assert.equal(negotiateDocsFormat(req('application/vnd.api+json'), url()), 'json');
    // agent 常发这种组合，应命中最具体的
    assert.equal(negotiateDocsFormat(req('text/markdown, application/json, */*'), url()), 'markdown');
    assert.equal(negotiateDocsFormat(req('text/markdown;q=0.5, application/json'), url()), 'json');
  });

  test('浏览器回落到 html，无 Accept 回落到纯文本', () => {
    assert.equal(negotiateDocsFormat(req('text/html,*/*'), url()), 'html');
    assert.equal(negotiateDocsFormat(req('*/*'), url()), 'html');
    assert.equal(negotiateDocsFormat(req('text/plain'), url()), 'text');
    assert.equal(negotiateDocsFormat(req(), url()), 'text');
  });
});

describe('API index representations', () => {
  const env = {
    OSS_BUCKET: 'bucket',
    OSS_ENDPOINT: 'oss.example',
    OSS_AKID: 'access-id',
    OSS_AKS: 'access-secret',
  };

  async function fetchIndex(path = '/', headers = {}) {
    return worker.fetch(
      new Request(`https://s.example${path}`, { headers }),
      env,
      { waitUntil: () => {} },
    );
  }

  test('returns plain text without Accept', async () => {
    const response = await fetchIndex();
    assert.match(response.headers.get('content-type'), /^text\/plain; charset=utf-8$/);
    assert.match(await response.text(), /^Nightcord Storage API/);
  });

  test('supports bare JSON and Markdown query aliases', async () => {
    const json = await fetchIndex('?json');
    assert.match(json.headers.get('content-type'), /^application\/json;charset=utf-8$/);
    assert.equal((await json.json()).service, 'Nightcord Storage');

    const markdown = await fetchIndex('?markdown');
    assert.match(markdown.headers.get('content-type'), /^text\/markdown; charset=utf-8$/);
    assert.match(await markdown.text(), /^# Nightcord Storage/);
  });
});

describe('上传页路由分裂 —— agent 流量零变化', () => {
  const env = {
    OSS_BUCKET: 'bucket',
    OSS_ENDPOINT: 'oss.example',
    OSS_AKID: 'access-id',
    OSS_AKS: 'access-secret',
    PUBLIC_STORAGE_HOST: 'https://s.example',
    PUBLIC_R2_HOST: 'https://r2.example',
    PUBLIC_UPLOAD_HOST: 'https://upload.example',
  };

  async function fetchIndex(path = '/', headers = {}) {
    return worker.fetch(
      new Request(`https://s.example${path}`, { headers }),
      env,
      { waitUntil: () => {} },
    );
  }

  const UPLOAD_SENTINEL = '<div id="app" data-page="upload"';
  const DOCS_SENTINEL = 'Machine-readable';

  test('浏览器导航 GET / 拿到上传页(含安全头,no-store)', async () => {
    const response = await fetchIndex('/', { Accept: 'text/html,application/xhtml+xml' });
    assert.equal(response.status, 200);
    assert.match(response.headers.get('content-type'), /^text\/html;charset=utf-8$/);
    assert.match(await response.text(), /data-page="upload"/);

    assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(response.headers.get('x-frame-options'), 'DENY');
    assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
    assert.match(response.headers.get('content-security-policy'), /connect-src[^;]*id\.nightcord\.de5\.net/);
    assert.match(response.headers.get('content-security-policy'), /connect-src[^;]*upload\.nightcord\.de5\.net/);
    assert.match(response.headers.get('content-security-policy'), /frame-ancestors 'none'/);
    assert.equal(response.headers.get('cache-control'), 'no-store');
  });

  test(' */ 默认 Accept(text/html,*) 是 curl -L 浏览器场景 → 也拿上传页', async () => {
    const response = await fetchIndex('/', { Accept: 'text/html,*/*' });
    assert.match(await response.text(), /data-page="upload"/);
  });

  test('?format=html 逃生门仍回 docs HTML', async () => {
    const response = await fetchIndex('/?format=html', { Accept: 'text/html' });
    const text = await response.text();
    assert.match(text, /Machine-readable/, '?format=html 必须保持 docs HTML 契约');
    assert.doesNotMatch(text, /data-page="upload"/);
    assert.equal(response.headers.get('cache-control'), 'public, max-age=300');
    assert.ok(response.headers.get('content-security-policy'), 'docs HTML 也有 CSP');
  });

  test('无 Accept(curl)/?json/?markdown/Accept json|md 全部不变', async () => {
    const plain = await fetchIndex('/');
    assert.match(plain.headers.get('content-type'), /^text\/plain/);
    const plainText = await plain.text();
    assert.match(plainText, /^Nightcord Storage API/);
    assert.match(plainText, /Web upload UI:/, 'text 文档包含网页版互链段');

    const json = await fetchIndex('/?json');
    assert.equal((await json.json()).sekaiv2.direct_upload.anonymous_max_file_bytes, ANON_MAX_UPLOAD_BYTES);
    assert.equal(json.headers.get('x-content-type-options'), 'nosniff');

    const md = await fetchIndex('/?markdown', { Accept: 'text/markdown' });
    const mdText = await md.text();
    assert.match(mdText, /^# Nightcord Storage/);
    assert.match(mdText, /## Web upload UI/, 'markdown 文档包含网页版互链段');

    const byAccept = await fetchIndex('/', { Accept: 'application/json' });
    assert.equal((await byAccept.json()).service, 'Nightcord Storage');
  });

  test('/v2 与 /docs 任意 Accept 都不变', async () => {
    for (const path of ['/v2', '/v2/', '/docs']) {
      for (const accept of [undefined, 'text/html']) {
        const headers = accept ? { Accept: accept } : {};
        const response = await fetchIndex(path, headers);
        assert.equal(response.status, 200);
        const body = await response.text();
        assert.match(body, /^Nightcord Storage API|^<!DOCTYPE html>/);
        assert.doesNotMatch(body, new RegExp(UPLOAD_SENTINEL.replaceAll('"', '\\"')));
      }
    }
  });

  test('HEAD 上传页与 HEAD ?format=html 头照发体为空', async () => {
    const head1 = await worker.fetch(new Request('https://s.example/', { method: 'HEAD', headers: { Accept: 'text/html' } }), env, {});
    assert.equal(await head1.text(), '', 'HEAD 不得带 body 字节');
    assert.equal(head1.headers.get('cache-control'), 'no-store');
    const head2 = await worker.fetch(new Request('https://s.example/?format=html', { method: 'HEAD', headers: { Accept: 'text/html' } }), env, {});
    assert.equal(await head2.text(), '');
    assert.equal(head2.headers.get('cache-control'), 'public, max-age=300');
  });

  test('/auth/callback 返回上传页', async () => {
    const response = await fetchIndex('/auth/callback?code=x&state=y', { Accept: 'text/html' });
    assert.equal(response.status, 200);
    assert.match(await response.text(), /data-page="upload"/);
  });
});

describe('trimUploadHistory —— 历史封顶裁剪', () => {
  const entry = (n) => ({ uuid: `uuid-${n}`, name: `f${n}` });

  test('恰等 cap 时原样保留', () => {
    const list = [entry(1), entry(2), entry(3)];
    assert.deepEqual(trimUploadHistory(list, 3), list);
  });

  test('超过 cap 时裁掉最老的尾部', () => {
    const list = [entry(3), entry(2), entry(1)]; // 新在前
    assert.deepEqual(trimUploadHistory(list, 2), [entry(3), entry(2)]);
  });

  test('cap=0 清空但仍是数组', () => {
    assert.deepEqual(trimUploadHistory([entry(1)], 0), []);
  });

  test('过滤脏值:null、非对象、缺 uuid、uuid 非字符串', () => {
    const list = [
      null,
      'junk',
      42,
      { name: 'no-uuid' },
      { uuid: 123 },
      entry(5),
    ];
    assert.deepEqual(trimUploadHistory(list, 10), [entry(5)]);
  });

  test('非数组输入返回空数组而不抛异常', () => {
    assert.deepEqual(trimUploadHistory(null), []);
    assert.deepEqual(trimUploadHistory(undefined), []);
    assert.deepEqual(trimUploadHistory('nope'), []);
    assert.deepEqual(trimUploadHistory({ 0: entry(1) }), []);
  });

  test('默认 cap 为 50', () => {
    const list = Array.from({ length: 80 }, (_, i) => entry(i));
    const trimmed = trimUploadHistory(list);
    assert.equal(trimmed.length, 50);
    assert.equal(trimmed[0].uuid, 'uuid-0');
    assert.equal(trimmed[49].uuid, 'uuid-49');
  });

  test('cap 非法时保留全部(宽容策略)', () => {
    const list = [entry(1), entry(2)];
    assert.equal(trimUploadHistory(list, NaN).length, 2);
    assert.equal(trimUploadHistory(list, -1).length, 2);
    assert.equal(trimUploadHistory(list, Infinity).length, 2);
  });
});

describe('直传引擎契约 —— 前端读取的 complete 响应字段必须真实存在', () => {
  const env = {
    OSS_BUCKET: 'bucket',
    OSS_ENDPOINT: 'oss.example',
    OSS_AKID: 'access-id',
    OSS_AKS: 'access-secret',
    PUBLIC_STORAGE_HOST: 'https://s.example',
    PUBLIC_R2_HOST: 'https://r2.example',
    PUBLIC_UPLOAD_HOST: 'https://upload.example',
  };

  test('UPLOAD_APP_SCRIPT 从 complete 响应只读服务端真实返回的字段', async () => {
    // 前端历史 entry 从 result.* 取这些键;任何一个若服务端不发,
    // 历史里就会落下 undefined 字段 —— 按真实代码办事,这里钉住两边的交集。
    const response = await worker.fetch(
      new Request('https://s.example/', { headers: { Accept: 'text/html' } }),
      env, { waitUntil: () => {} },
    );
    const html = await response.text();
    const appScript = html.match(/<script>([\s\S]*uploadDirectV2[\s\S]*?)<\/script>/)?.[1] ?? '';
    assert.ok(appScript.includes('uploadDirectV2'), '应用脚本应包含直传引擎');

    // 服务端 complete 成功响应体(ok() 包裹)确实返回的键 —— worker.js:1990-2001
    const serverKeys = ['uuid', 'kind', 'type', 'size_bytes', 'name', 'url'];
    for (const key of serverKeys) {
      assert.match(
        appScript,
        new RegExp(`result\\.${key}\\b`),
        `前端应读取 result.${key}`,
      );
    }
    // 前端不得读取服务端不发的键(防止历史里存 undefined)
    for (const phantom of ['result.token', 'result.ossKey', 'result.complete_token']) {
      assert.ok(!appScript.includes(phantom), `不应读取不存在的 ${phantom}`);
    }
  });

  test('超匿名档且未登录:前端拒发请求(与服务端 authorizeUploadSize 对齐)', async () => {
    const response = await worker.fetch(
      new Request('https://s.example/', { headers: { Accept: 'text/html' } }),
      env, { waitUntil: () => {} },
    );
    const html = await response.text();
    assert.match(
      html,
      /file\.size > CONFIG\.anonMax && !\(auth && auth\.isAuthenticated\(\)\)/,
      '引擎必须先于任何网络请求做本地档位预检',
    );
    assert.match(html, /err\.needsLogin = true/, '预检失败标记 needsLogin 供 UI 引导登录');
  });

  test('FormData 里 file 必须最后 append(OSS PostObject 协议)', async () => {
    const response = await worker.fetch(
      new Request('https://s.example/', { headers: { Accept: 'text/html' } }),
      env, { waitUntil: () => {} },
    );
    const html = await response.text();
    const fieldsLoop = html.indexOf('for (const [fieldName, value] of Object.entries(fields))');
    const fileAppend = html.indexOf('form.append("file", file, file.name)');
    assert.ok(fieldsLoop > -1 && fileAppend > fieldsLoop, 'file 必须在 fields 之后 append');
  });
});

describe('登录接线契约 —— 与嵌入的 sekai-auth SDK 真实 API 对齐', () => {
  const env = {
    OSS_BUCKET: 'bucket',
    OSS_ENDPOINT: 'oss.example',
    OSS_AKID: 'access-id',
    OSS_AKS: 'access-secret',
    PUBLIC_STORAGE_HOST: 'https://s.example',
    PUBLIC_R2_HOST: 'https://r2.example',
    PUBLIC_UPLOAD_HOST: 'https://upload.example',
  };

  async function pageHtml() {
    const response = await worker.fetch(
      new Request('https://s.example/', { headers: { Accept: 'text/html' } }),
      env, { waitUntil: () => {} },
    );
    return response.text();
  }

  test('SDK 源文真的被注入(回归:曾有校验无注入的 bug)', async () => {
    const html = await pageHtml();
    const firstScript = html.match(/<script>([\s\S]*?)<\/script>/)?.[1] ?? '';
    // SDK 的 IIFE 开头与全局挂载尾锚都是 vendor-pin 已验证的真实特征
    assert.match(firstScript, /\(function \(global\) \{/, 'SDK 源文必须在第一个 script 内');
    assert.match(firstScript, /global\.SekaiAuthSDK = SekaiAuthSDK;/, 'SDK 全局挂载必须存在');
  });

  test('SDK 全局名与解构方式与 vendor 实际导出一致', async () => {
    const html = await pageHtml();
    assert.match(html, /window\.SekaiAuthSDK/, '注入脚本挂载 SekaiAuthSDK');
    assert.match(
      html,
      /const \{ SekaiAuth, SEKAI_PASS_ENDPOINTS \} = window\.SekaiAuthSDK;/,
      'app 脚本按 SDK 实际导出名解构',
    );
  });

  test('storagePrefix / redirectUri / endpoints 按计划与 SDK 常量接线', async () => {
    const html = await pageHtml();
    assert.match(html, /storagePrefix: "storage_pass_"/);
    assert.match(html, /redirectUri: CONFIG\.origin \+ "\/auth\/callback"/);
    // endpoints 必须取自 SDK 冻结常量(SEKAI_PASS_ENDPOINTS),不得手写 URL 漂移
    for (const ep of ['authorize', 'token', 'userinfo', 'revoke']) {
      assert.match(html, new RegExp(`${ep}: SEKAI_PASS_ENDPOINTS\\.${ep}`));
    }
  });

  test('callback 路径:handleCallback → replaceState("/") → 刷新 UI;失败有文案', async () => {
    const html = await pageHtml();
    assert.match(html, /location\.pathname === "\/auth\/callback"/);
    assert.match(html, /auth\.handleCallback\(\)/);
    assert.match(html, /history\.replaceState\(\{\}, "", "\/"\)/);
    assert.match(html, /登录会话已失效/);
  });

  test('refreshAuthUI:先画缓存再后台刷新;无缓存且刷新失败回匿名态', async () => {
    const html = await pageHtml();
    assert.match(html, /auth\.getCachedUser\(\)/);
    assert.match(html, /getUserInfo\(\{ cache: true \}\)/);
    assert.match(html, /登录状态已过期,请重新登录。/, 'onAuthExpired 有提示');
  });

  test('未配置 clientId:登录按钮不渲染,注明未配置,不产生必败跳转', async () => {
    // env 不注入 SEKAI_OAUTH_CLIENT_ID → injectUploadScripts 走注释分支
    const html = await pageHtml();
    assert.match(html, /SEKAI_OAUTH_CLIENT_ID not configured/);
    assert.match(html, /登录功能未配置/);
  });

  test('登录/登出按钮不得读裸共享 auth(回归:线上 null.login() 崩溃)', async () => {
    // 生产事故:refreshAuthUI/onAuthExpired 把共享 auth 置 null 后,屏幕上的
    // 登录按钮闭包仍指向它 → 点击 TypeError: Cannot read properties of null。
    // 修复 = 按钮走 `auth || ensureAuthInstance()`,且任何路径不再 `auth = null`。
    const html = await pageHtml();
    const appScript = html.match(/<script>([\s\S]*?initAuth\(\)[\s\S]*?)<\/script>/)?.[1] ?? '';
    const loginBtn = appScript.match(/btn\.textContent = "使用 SEKAI Pass 登录";[\s\S]*?\}\);/)?.[0] ?? '';
    assert.match(loginBtn, /auth \|\| ensureAuthInstance\(\)/, '登录按钮必须有 null 兜底');
    assert.ok(!/=\s*auth\.login\(\)/.test(loginBtn) && loginBtn.includes('sdk.login()'),
      '登录按钮应经局部变量调 login');
    const logoutBtn = appScript.match(/btn\.textContent = "登出";[\s\S]*?\}\);/)?.[0] ?? '';
    assert.match(logoutBtn, /auth \|\| ensureAuthInstance\(\)/, '登出按钮必须有 null 兜底');
    // 整个 app 脚本不允许再把 auth 置 null(实例常驻复用;`let auth = null` 声明除外)
    assert.ok(!/^\s*auth\s*=\s*null/m.test(appScript), '任何路径都不得 auth = null');
    assert.match(appScript, /function ensureAuthInstance\(\)/, '兜底工厂存在');
    // ensureAuthInstance 必须幂等:有实例直接返回,不重建
    const factory = appScript.match(/function ensureAuthInstance\(\)[\s\S]*?\n\}/)?.[0] ?? '';
    assert.match(factory, /if \(auth\) return auth;/);
  });
});

describe('分片引擎契约 —— 与服务端 multipart 路由真实协议对齐', () => {
  const env = {
    OSS_BUCKET: 'bucket',
    OSS_ENDPOINT: 'oss.example',
    OSS_AKID: 'access-id',
    OSS_AKS: 'access-secret',
    PUBLIC_STORAGE_HOST: 'https://s.example',
    PUBLIC_R2_HOST: 'https://r2.example',
    PUBLIC_UPLOAD_HOST: 'https://upload.example',
  };

  async function pageHtml() {
    const response = await worker.fetch(
      new Request('https://s.example/', { headers: { Accept: 'text/html' } }),
      env, { waitUntil: () => {} },
    );
    return response.text();
  }

  test('调度器按 directMax 分路:超过走 multipart 且必须已登录', async () => {
    const html = await pageHtml();
    const dispatch = html.match(/async function uploadFileV2[\s\S]*?\n\}/)?.[0] ?? '';
    assert.ok(dispatch.includes('uploadFileV2'), '调度器存在');
    assert.match(dispatch, /file\.size > CONFIG\.directMax/, '按 directMax 分路');
    assert.match(dispatch, /!\(auth && auth\.isAuthenticated\(\)\)/, '未登录不发 multipart 请求');
    assert.match(dispatch, /err\.needsLogin = true/, 'needsLogin 标记供 UI 引导');
    assert.match(dispatch, /return uploadMultipartV2\(file, onPhase, await auth\.getAccessToken\(\)\)/);
    assert.match(dispatch, /return uploadDirectV2\(file, onPhase\)/);
    assert.match(html, /window\.__STORAGE_UPLOAD_FILE__ = uploadFileV2;/, '入口换成调度器');
  });

  test('multipart 读取的 init 响应字段与服务端真实返回键一致', async () => {
    // 服务端 initSekaiV2MultipartUpload ok() 返回:uuid key url part_size
    // part_count recommended_concurrency expires_at multipart_token [multipart_sts]
    const html = await pageHtml();
    const engine = html.match(/async function uploadMultipartV2[\s\S]*?\n\}/)?.[0] ?? '';
    for (const key of ['multipart_token', 'part_size', 'part_count', 'recommended_concurrency']) {
      assert.match(engine, new RegExp(`(?:init|Number\\(init)\\.${key}`), `应读取 init.${key}`);
    }
    assert.ok(!engine.includes('multipart_sts'), '刻意忽略 STS 凭据路线');
    assert.ok(!engine.includes('result.token') && !engine.includes('result.ossKey'),
      '不得读取服务端不发的幽灵键');
    // multipartResult 与直传 complete 同构,前端读同一组真实键
    for (const key of ['uuid', 'kind', 'type', 'size_bytes', 'name', 'url']) {
      assert.match(engine, new RegExp(`result\\.${key}\\b`), `应读取 result.${key}`);
    }
  });

  test('分片批大小与并发钳制照服务端契约', async () => {
    const html = await pageHtml();
    assert.match(html, /const MULTIPART_SIGN_BATCH = 20;/,
      '服务端 MULTIPART_SIGN_BATCH_MAX = 20');
    assert.match(html, /MULTIPART_MAX_CONCURRENCY = 4;/);
    assert.match(
      html,
      /Math\.max\(1, Math\.min\(MULTIPART_MAX_CONCURRENCY,\s*\n?\s*Number\(init\.recommended_concurrency\) \|\| 2\)\)/,
      '并发 = max(1, min(4, recommended_concurrency || 2))',
    );
  });

  test('分片 PUT 从响应头取 ETag;缺失即终止(OSS 合并必需)', async () => {
    const html = await pageHtml();
    const putPart = html.match(/function putPart[\s\S]*?\n\}/)?.[0] ?? '';
    assert.match(putPart, /getResponseHeader\("ETag"\)/);
    assert.match(putPart, /ETag,无法合并分片/, 'ETag 缺失必须报错而非静默');
    assert.match(putPart, /part_number: Number\(part\.part_number\), etag/);
  });

  test('失败路径:fire-and-forget abort,不吞原始错误', async () => {
    const html = await pageHtml();
    const engine = html.match(/async function uploadMultipartV2[\s\S]*?\n\}/)?.[0] ?? '';
    assert.match(engine, /\/v2\/upload\/multipart\/abort/);
    assert.match(engine, /\.catch\(\(\) => \{\}\)/, 'abort 失败静默');
    assert.match(engine, /throw err/, '原始错误必须继续抛出');
  });

  test('批循环:每批 ≤20 片号;进度取 Σ已传字节比(诚实进度)', async () => {
    const html = await pageHtml();
    const engine = html.match(/async function uploadMultipartV2[\s\S]*?\n\}/)?.[0] ?? '';
    assert.match(engine, /start \+= MULTIPART_SIGN_BATCH/);
    assert.match(engine, /start <= partCount/, '覆盖全部片');
    assert.match(engine, /loadedByPart/, '按分片累计真实字节');
    assert.match(engine, /Math\.min\(99, Math\.floor\(\(loaded \/ file\.size\) \* 100\)\)/,
      '传输期封顶 99%,合并是独立阶段');
    assert.match(engine, /file\.slice\(begin, Math\.min\(file\.size, begin \+ partSize\)\)/);
  });
});

describe('estimateMarkdownTokens', () => {
  test('按空白切分计数', () => {
    assert.equal(estimateMarkdownTokens('a b c'), 3);
    assert.equal(estimateMarkdownTokens('  a \n\n b  '), 2, '折叠连续空白');
  });

  test('空串为 0', () => {
    assert.equal(estimateMarkdownTokens(''), 0);
    assert.equal(estimateMarkdownTokens('   '), 0);
  });
});

describe('cfg / configOk', () => {
  const complete = {
    OSS_BUCKET: 'b',
    OSS_ENDPOINT: 'oss-cn-hangzhou.aliyuncs.com',
    OSS_AKID: 'id',
    OSS_AKS: 'secret',
  };

  test('由 bucket + endpoint 拼出 OSS_HOST', () => {
    assert.equal(cfg(complete).OSS_HOST, 'https://b.oss-cn-hangzhou.aliyuncs.com');
  });

  test('OSS_PREFIX 缺省为 AttachFiles', () => {
    assert.equal(cfg(complete).PREFIX, 'AttachFiles');
    assert.equal(cfg({ ...complete, OSS_PREFIX: '  ' }).PREFIX, 'AttachFiles');
  });

  test('UPLOAD_HOST 缺省回落到 OSS_HOST，并去掉尾部斜杠', () => {
    assert.equal(cfg(complete).UPLOAD_HOST, 'https://b.oss-cn-hangzhou.aliyuncs.com');
    assert.equal(cfg({ ...complete, OSS_UPLOAD_HOST: 'https://cdn.x/' }).UPLOAD_HOST, 'https://cdn.x');
  });

  test('有本地 SK 时配置完整', () => {
    assert.equal(configOk(cfg(complete)), true);
  });

  test('SK 与远端签名后端都没有时配置不完整', () => {
    const { OSS_AKS, ...noSecret } = complete;
    void OSS_AKS;
    assert.equal(configOk(cfg(noSecret)), false);
    // 远端签名后端可作为 fallback
    assert.equal(configOk(cfg({ ...noSecret, SIGN_BACKEND: 'https://sign.x' })), true);
  });

  test('缺 bucket / endpoint / AKID 一律不完整', () => {
    for (const key of ['OSS_BUCKET', 'OSS_ENDPOINT', 'OSS_AKID']) {
      const partial = { ...complete, [key]: '' };
      assert.equal(configOk(cfg(partial)), false, key);
    }
  });

  test('env 为空时不抛异常', () => {
    assert.doesNotThrow(() => cfg(undefined));
    assert.equal(configOk(cfg(undefined)), false);
  });
});

describe('常量', () => {
  test('MAX_UPLOAD_BYTES 是鉴权后的绝对硬顶（约 1GB，不变）', () => {
    assert.equal(MAX_UPLOAD_BYTES, 1048576000);
  });

  test('ANON_MAX_UPLOAD_BYTES 对齐 Cloudflare 512 MiB 缓存上限', () => {
    assert.equal(ANON_MAX_UPLOAD_BYTES, 512 * 1024 * 1024);
    assert.equal(ANON_MAX_UPLOAD_BYTES, 536870912);
  });

  test('匿名档严格小于绝对硬顶 —— 否则「需 token」的档位不存在', () => {
    assert.ok(ANON_MAX_UPLOAD_BYTES < MAX_UPLOAD_BYTES);
  });

  test('CORS 允许上传所需的自定义头（含 Authorization）', () => {
    const allowed = CORS_HEADERS['Access-Control-Allow-Headers'];
    for (const h of ['Authorization', 'Content-Type']) {
      assert.ok(allowed.includes(h), h);
    }
    for (const retired of ['X-Filename', 'X-Chunk-Index', 'X-Sekai-Kind']) {
      assert.ok(!allowed.includes(retired), retired);
    }
  });

  test('CORS 暴露 WWW-Authenticate 给浏览器脚本', () => {
    assert.ok(
      (CORS_HEADERS['Access-Control-Expose-Headers'] || '').includes('WWW-Authenticate'),
    );
  });
});

describe('worker.fetch —— OPTIONS 预检', () => {
  test('返回 204 与 CORS 头', async () => {
    const response = await worker.fetch(
      new Request('https://s.example/anything', { method: 'OPTIONS' }),
      {},
      { waitUntil: () => {} },
    );
    assert.equal(response.status, 204);
    assert.equal(response.headers.get('Access-Control-Allow-Origin'), '*');
  });
});
