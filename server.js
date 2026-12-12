'use strict';
/* 粉丝互动小游戏 · 带收件箱的后端（安全加固版）
 * ---------------------------------------------------------------
 * 1. 把游戏页面发出去
 * 2. 收玩家寄来的信（POST /api/mail），落到 data/messages.jsonl
 * 3. 一个只有你知道密码的后台（/admin），能读信、删信、导出 CSV
 * 4. 不做任何"公开墙"——信不会出现在任何其他玩家能打开的地方
 *
 * 管理密码：优先读环境变量 ADMIN_KEY；否则读 data/admin.key；
 *           都没有则首次启动时生成随机密码写入 data/admin.key 并打印。
 *           密码不写在源码里，仓库公开也不会泄露。
 * ---------------------------------------------------------------
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');

const PORT = process.env.PORT || 3000;
const ROOT = __dirname;
const PUB = path.join(ROOT, 'public');
const DATA_DIR = path.join(ROOT, 'data');
const DATA_FILE = path.join(DATA_DIR, 'messages.jsonl');
const KEY_FILE = path.join(DATA_DIR, 'admin.key');

fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(DATA_FILE)) fs.writeFileSync(DATA_FILE, '');

/* 管理密码：环境变量 > 本地密钥文件 > 首次随机生成（不落明文于源码） */
function loadAdminKey() {
  if (process.env.ADMIN_KEY) return String(process.env.ADMIN_KEY);
  try { if (fs.existsSync(KEY_FILE)) { const k = fs.readFileSync(KEY_FILE, 'utf8').trim(); if (k) return k; } } catch (e) {}
  const k = crypto.randomBytes(9).toString('base64url');
  try { fs.writeFileSync(KEY_FILE, k, { mode: 0o600 }); } catch (e) {}
  return k;
}
const ADMIN_KEY = loadAdminKey();
const ADMIN_FROM_ENV = !!process.env.ADMIN_KEY;
const TOKEN = crypto.createHmac('sha256', ADMIN_KEY).update('fan-game-admin-v1').digest('hex');

const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8',
  '.png': 'image/png', '.webp': 'image/webp', '.mp3': 'audio/mpeg',
  '.svg': 'image/svg+xml', '.ico': 'image/x-icon'
};
const SEC_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Content-Security-Policy': "default-src 'self' data: blob:; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' data: blob:; connect-src 'self'; font-src 'self' data:; object-src 'none'; base-uri 'self'"
};

function send(res, code, body, headers) {
  res.writeHead(code, Object.assign({ 'Cache-Control': 'no-store' }, SEC_HEADERS, headers || {}));
  res.end(body);
}
function json(res, code, obj, headers) {
  send(res, code, JSON.stringify(obj), Object.assign({ 'Content-Type': 'application/json; charset=utf-8' }, headers || {}));
}
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => {
      size += c.length;
      if (size > (limit || 16384)) { reject(new Error('too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
function cookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach(p => {
    const i = p.indexOf('=');
    if (i > 0) {
      let v = p.slice(i + 1).trim();
      try { v = decodeURIComponent(v); } catch (e) { /* 畸形 cookie 忽略 */ }
      out[p.slice(0, i).trim()] = v;
    }
  });
  return out;
}
function isAdmin(req) {
  const t = cookies(req).fm_admin || '';
  return t.length === TOKEN.length && crypto.timingSafeEqual(Buffer.from(t), Buffer.from(TOKEN));
}

function readAll() {
  const raw = fs.readFileSync(DATA_FILE, 'utf8');
  const list = [];
  raw.split('\n').forEach(line => {
    if (!line.trim()) return;
    try { list.push(JSON.parse(line)); } catch (e) {}
  });
  return list;
}
function appendOne(m) { fs.appendFileSync(DATA_FILE, JSON.stringify(m) + '\n'); }
function rewriteAll(list) {
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, list.map(m => JSON.stringify(m)).join('\n') + (list.length ? '\n' : ''));
  fs.renameSync(tmp, DATA_FILE);
}

/* 双重限流：XFF 可伪造，故同时按 (socket+XFF) 与 socket IP 计数，任一超限即拒 */
const hits = new Map();
function bump(key, limit, now) {
  let h = hits.get(key);
  if (!h || now - h.ts > 60000) { h = { n: 0, ts: now }; hits.set(key, h); }
  h.n++;
  return h.n <= limit;
}
function socketIp(req) { return (req.socket && req.socket.remoteAddress) || 'unknown'; }
function clientKey(req) {
  const xf = req.headers['x-forwarded-for'];
  // 取最后一个值：反向代理会把真实 IP 追加到末尾，客户端伪造的前缀会被忽略
  const x = xf ? String(xf).split(',').pop().trim() : '';
  return x || socketIp(req);
}
function rateLimit(req, label, perMinute, socketPerMinute) {
  const now = Date.now();
  const okByClient = bump('r:' + label + ':' + clientKey(req), perMinute, now);
  const okBySocket = socketPerMinute ? bump('r:' + label + ':sock:' + socketIp(req), socketPerMinute, now) : true;
  return okByClient && okBySocket;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, h] of hits) if (now - h.ts > 120000) hits.delete(k);
}, 60000).unref();

const pageCache = new Map();
function servePage(req, res, file, gzipOk) {
  let ent = pageCache.get(file);
  if (!ent) {
    const buf = fs.readFileSync(file);
    ent = { raw: buf, gz: zlib.gzipSync(buf) };
    pageCache.set(file, ent);
  }
  const headers = {
    'Content-Type': MIME[path.extname(file)] || 'text/html; charset=utf-8',
    'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
    'Pragma': 'no-cache', 'Expires': '0'
  };
  const body = gzipOk ? ent.gz : ent.raw;
  if (gzipOk) headers['Content-Encoding'] = 'gzip';
  headers['Content-Length'] = body.length;
  res.writeHead(200, Object.assign({}, SEC_HEADERS, headers));
  res.end(req.method === 'HEAD' ? undefined : body);
}

const server = http.createServer(async (req, res) => {
  let url;
  try { url = new URL(req.url, 'http://localhost'); } catch (e) { return send(res, 400, 'bad request'); }
  const p = url.pathname, method = req.method;
  const gzipOk = /gzip/.test(req.headers['accept-encoding'] || '');

  try {
    if ((p === '/' || p === '/index.html') && method !== 'POST') return servePage(req, res, path.join(PUB, 'index.html'), gzipOk);
    if ((p === '/admin' || p === '/admin/') && method !== 'POST') return servePage(req, res, path.join(PUB, 'admin.html'), gzipOk);
    if (method === 'GET' && /^\/(audio\/)?[a-zA-Z0-9._-]+$/.test(p)) {
      const f = path.resolve(PUB, '.' + p);
      if (f.startsWith(PUB + path.sep) && fs.existsSync(f) && fs.statSync(f).isFile()) return servePage(req, res, f, gzipOk);
    }

    if (p === '/api/mail' && method === 'POST') {
      const body = await readBody(req);
      let d = {};
      try { d = JSON.parse(body || '{}'); } catch (e) { return json(res, 400, { ok: false, error: 'bad json' }); }
      const text = String(d.text == null ? '' : d.text).trim();
      let name = String(d.name == null ? '' : d.name).trim().slice(0, 20);
      if (!name) name = '匿名粉丝';
      if (text.length < 2) return json(res, 400, { ok: false, error: 'too short' });
      if (text.length > 800) return json(res, 400, { ok: false, error: 'too long' });
      if (!rateLimit(req, 'mail', 6, 60)) return json(res, 429, { ok: false, error: 'too many' });
      const m = { id: Date.now().toString(36) + crypto.randomBytes(3).toString('hex'), t: Date.now(), name, text };
      appendOne(m);
      console.log('[mail] 收到一封 ' + m.id + ' 来自 ' + name + '，' + text.length + ' 字');
      return json(res, 200, { ok: true, id: m.id });
    }

    if (p === '/api/login' && method === 'POST') {
      const body = await readBody(req, 4096);
      let d = {};
      try { d = JSON.parse(body || '{}'); } catch (e) { return json(res, 400, { ok: false }); }
      const key = String(d.key || '');
      if (!rateLimit(req, 'login', 10, 40)) return json(res, 429, { ok: false, error: 'too many' });
      const a = Buffer.from(key), b = Buffer.from(ADMIN_KEY);
      const same = a.length === b.length && crypto.timingSafeEqual(a, b);
      if (!same) return json(res, 401, { ok: false, error: 'wrong key' });
      const secure = (req.headers['x-forwarded-proto'] === 'https') ? ' Secure;' : '';
      return json(res, 200, { ok: true }, {
        'Set-Cookie': 'fm_admin=' + TOKEN + '; Path=/; HttpOnly' + secure + ' SameSite=Lax; Max-Age=604800'
      });
    }

    if (p === '/api/logout' && method === 'POST') {
      return json(res, 200, { ok: true }, { 'Set-Cookie': 'fm_admin=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0' });
    }

    if (p === '/api/messages' && method === 'GET') {
      if (!isAdmin(req)) return json(res, 401, { ok: false, error: 'need login' });
      const all = readAll();
      const today = new Date(); today.setHours(0, 0, 0, 0);
      const todayCount = all.filter(m => m.t >= today.getTime()).length;
      return json(res, 200, { ok: true, total: all.length, today: todayCount, list: all.slice(-500).reverse() });
    }

    if (p === '/api/messages/delete' && method === 'POST') {
      if (!isAdmin(req)) return json(res, 401, { ok: false, error: 'need login' });
      const body = await readBody(req, 4096);
      let d = {};
      try { d = JSON.parse(body || '{}'); } catch (e) { return json(res, 400, { ok: false }); }
      const id = String(d.id || '');
      const all = readAll();
      const left = all.filter(m => m.id !== id);
      if (left.length === all.length) return json(res, 404, { ok: false, error: 'not found' });
      rewriteAll(left);
      return json(res, 200, { ok: true, total: left.length });
    }

    if (p === '/api/export.csv' && method === 'GET') {
      if (!isAdmin(req)) return send(res, 401, 'need login');
      const all = readAll();
      const cell = v => '"' + String(v == null ? '' : v).replace(/"/g, '""').replace(/\r?\n/g, ' ') + '"';
      const rows = [['时间', '昵称', '信件内容'].map(cell).join(',')];
      all.forEach(m => {
        const t = new Date(m.t);
        const s = t.getFullYear() + '-' + String(t.getMonth() + 1).padStart(2, '0') + '-' + String(t.getDate()).padStart(2, '0') +
          ' ' + String(t.getHours()).padStart(2, '0') + ':' + String(t.getMinutes()).padStart(2, '0');
        rows.push([s, m.name, m.text].map(cell).join(','));
      });
      return send(res, 200, '\ufeff' + rows.join('\r\n'), {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': 'attachment; filename="letters.csv"'
      });
    }

    return send(res, 404, 'not found');
  } catch (e) {
    console.error('[error]', e && e.message);
    return send(res, 500, 'server error');
  }
});

server.listen(PORT, '0.0.0.0', () => {
  console.log('粉丝互动小游戏 已启动：端口 ' + PORT);
  console.log('管理密码来源：' + (ADMIN_FROM_ENV ? '环境变量 ADMIN_KEY' : '本地文件 data/admin.key'));
  if (!ADMIN_FROM_ENV) console.log('>>> 本次管理密码：' + ADMIN_KEY + '（请妥善保存；忘记可删 data/admin.key 重启生成新的）');
  console.log('后台地址：/admin');
  console.log('信件保存于：' + DATA_FILE);
});
