'use strict';
// 海风论坛 v2 - zero npm dependencies, uses Node's built-in node:sqlite.
// Requires Node >= 22.5 (DatabaseSync). Designed for small-memory PaaS tiers.
//
// v2: pagination, Markdown rendering (lib/markdown.js), search, admin panel,
// session expiry, CSRF tokens, rate limiting, CSS polish, migrations for old DBs.

const http = require('node:http');
const crypto = require('node:crypto');
const path = require('node:path');
const fs = require('node:fs');
const { DatabaseSync } = require('node:sqlite');
const { esc, renderMarkdown } = require('./lib/markdown.js');

const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const ADMIN_NAME = process.env.ADMIN || ''; // optional: this username is auto-promoted to admin
const SESSION_DAYS = 7;
const PER_PAGE = 20;
const USER_POST_COOLDOWN_MS = 60 * 1000;   // same user: 1 write per 60s
const IP_WRITE_LIMIT = 10;                 // same IP: max 10 writes...
const IP_WRITE_WINDOW_MS = 10 * 60 * 1000; // ...per 10 minutes
const BODY_LIMIT = 200000;

fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new DatabaseSync(path.join(DATA_DIR, 'forum.sqlite'));

db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    pass_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS categories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS topics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    views INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    topic_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
`);

// ---- v2 schema migration (idempotent; old databases keep working) ----
const MIGRATIONS = [
  ['users', 'is_admin', 'INTEGER NOT NULL DEFAULT 0'],
  ['users', 'banned', 'INTEGER NOT NULL DEFAULT 0'],
  ['sessions', 'expires_at', 'TEXT'],
  ['sessions', 'csrf_token', 'TEXT'],
  ['topics', 'pinned', 'INTEGER NOT NULL DEFAULT 0'],
];
for (const [table, col, def] of MIGRATIONS) {
  try {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${col} ${def}`);
  } catch (_) { /* column already exists - ignore */ }
}
// Promote the configured ADMIN username if it exists and has no admin role.
if (ADMIN_NAME) {
  try {
    db.prepare('UPDATE users SET is_admin=1 WHERE username=? AND is_admin=0').run(ADMIN_NAME);
  } catch (_) {}
}

// Seed default categories only on first run.
if (db.prepare('SELECT COUNT(*) AS n FROM categories').get().n === 0) {
  const seed = db.prepare('INSERT INTO categories (name, description) VALUES (?, ?)');
  seed.run('公告', '站点公告与规则');
  seed.run('闲聊', '灌水、日常、随便聊聊');
  seed.run('技术', '技术讨论与分享');
  seed.run('问答', '有问题就来问');
}

// ---------- helpers ----------
function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(pw, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}
function verifyPassword(pw, stored) {
  const [salt, hex] = String(stored).split(':');
  if (!salt || !hex) return false;
  const h = crypto.scryptSync(pw, salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(h, 'hex'), Buffer.from(hex, 'hex'));
}
function newToken() { return crypto.randomBytes(24).toString('hex'); }

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || '';
  raw.split(';').forEach((part) => {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  });
  return out;
}

// Sessions expire after SESSION_DAYS; expired rows are invalid (and swept).
function currentUser(req) {
  const token = parseCookies(req).sid;
  if (!token) return null;
  try {
    db.prepare(`DELETE FROM sessions WHERE expires_at IS NOT NULL AND expires_at <= datetime('now')`).run();
  } catch (_) {}
  const row = db.prepare(`
    SELECT u.id, u.username, u.is_admin, u.banned, s.csrf_token, s.token
    FROM sessions s JOIN users u ON u.id = s.user_id
    WHERE s.token = ? AND (s.expires_at IS NULL OR s.expires_at > datetime('now'))
  `).get(token);
  return row || null;
}

function bodyParser(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
      if (data.length > BODY_LIMIT) req.destroy();
    });
    req.on('end', () => {
      const params = new URLSearchParams(data);
      const obj = {};
      params.forEach((v, k) => { obj[k] = v; });
      resolve(obj);
    });
    req.on('error', () => resolve({}));
  });
}

function redirect(res, location, status = 302) {
  res.writeHead(status, { Location: location, 'Content-Type': 'text/plain; charset=utf-8' });
  res.end(`Redirecting to ${location}`);
}

// CSRF: logged-in users use the per-session csrf_token; anonymous visitors
// use a double-submit cookie. All POST forms must carry a valid _csrf field.
function csrfValue(req, user) {
  if (user) return user.csrf_token || '';
  return parseCookies(req).csrftoken || '';
}
function ensureAnonCsrf(req, res) {
  let token = parseCookies(req).csrftoken;
  if (!token) {
    token = newToken();
    res.setHeader('Set-Cookie', `csrftoken=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}`);
  }
  return token;
}
function checkCsrf(req, user, body) {
  const expected = csrfValue(req, user);
  const got = String(body._csrf || '');
  if (!expected || got.length !== expected.length) return false;
  return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(got));
}
function csrfField(req, user) {
  return `<input type="hidden" name="_csrf" value="${esc(csrfValue(req, user))}">`;
}

// Rate limiting (in-memory; resets on restart).
const userLastWrite = new Map(); // userId -> ms timestamp
const ipWrites = new Map();      // ip -> ms timestamps
function rateLimitReason(user, ip) {
  const now = Date.now();
  if (user) {
    const last = userLastWrite.get(user.id) || 0;
    if (now - last < USER_POST_COOLDOWN_MS)
      return '发帖太频繁：同一用户 60 秒内限 1 次发言，请稍后再试。';
  }
  const arr = (ipWrites.get(ip) || []).filter((t) => now - t < IP_WRITE_WINDOW_MS);
  if (arr.length >= IP_WRITE_LIMIT)
    return '操作太频繁：同一 IP 10 分钟内限 10 次写操作，请稍后再试。';
  return null;
}
function recordWrite(user, ip) {
  const now = Date.now();
  if (user) userLastWrite.set(user.id, now);
  const arr = (ipWrites.get(ip) || []).filter((t) => now - t < IP_WRITE_WINDOW_MS);
  arr.push(now);
  ipWrites.set(ip, arr);
  if (ipWrites.size > 5000) ipWrites.clear();
}

function send(res, html, status = 200) {
  if (!res.headersSent) res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(html);
}

// Letter avatar: first character of the username, hue derived from its hash.
function avatar(username) {
  const name = String(username || '?');
  let h = 0;
  for (const ch of name) h = (h * 31 + ch.codePointAt(0)) >>> 0;
  const hue = h % 360;
  const first = [...name][0].toUpperCase();
  return `<span class="avatar" style="background:hsl(${hue},55%,42%)" aria-hidden="true">${esc(first)}</span>`;
}

function pager(base, page, pages) {
  if (pages <= 1) return '';
  const mk = (n, label, cur) =>
    cur ? `<span class="page cur">${label}</span>`
        : `<a class="page" href="${esc(base)}${base.includes('?') ? '&' : '?'}page=${n}">${label}</a>`;
  const parts = [];
  const win = [];
  for (let n = 1; n <= pages; n++) {
    if (n === 1 || n === pages || Math.abs(n - page) <= 2) win.push(n);
  }
  let prev = 0;
  for (const n of win) {
    if (prev && n - prev > 1) parts.push('<span class="page">…</span>');
    parts.push(mk(n, String(n), n === page));
    prev = n;
  }
  return `<div class="pager">共 ${pages} 页 · ${parts.join(' ')}</div>`;
}

function paginate(count, pageRaw) {
  const pages = Math.max(1, Math.ceil(count / PER_PAGE));
  let page = Math.max(1, parseInt(pageRaw, 10) || 1);
  if (page > pages) page = pages;
  return { page, pages, offset: (page - 1) * PER_PAGE };
}

const CAT_ICONS = ['📢', '💬', '💻', '❓', '🎮', '📚', '🎬', '🍜', '🛠️', '🌱'];
function catIcon(id) { return CAT_ICONS[(id - 1) % CAT_ICONS.length]; }

// ---------- view ----------
function layout(title, inner, user, req) {
  const nav = user
    ? `<form method="post" action="/logout" class="inline">${csrfField(req, user)}<button class="link" type="submit">退出</button></form>
       ${user.banned ? '<span class="pill banned">已封禁</span>' : ''}
       ${user.is_admin ? '<a href="/admin">后台</a>' : ''}
       ${avatar(user.username)}<span class="user">${esc(user.username)}</span>`
    : `<a href="/login">登录</a><a href="/register">注册</a>`;
  return `<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<style>
  :root{--bg:#0d1017;--bg2:#0a0c11;--card:#151922;--card-h:#1a2029;--line:#252b38;
    --txt:#e8ebf2;--muted:#94a0b4;--acc:#34d399;--acc2:#5eead4;--link:#60a5fa;
    --danger:#f87171;--shadow:0 4px 16px rgba(0,0,0,.35);--radius:12px}
  *{box-sizing:border-box}
  body{margin:0;background:radial-gradient(1200px 600px at 70% -10%,#131a2a 0%,var(--bg) 55%);
    color:var(--txt);font:15px/1.7 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
  a{color:var(--link);text-decoration:none;transition:color .15s} a:hover{color:var(--acc2)}
  header{background:rgba(16,20,28,.9);backdrop-filter:blur(8px);border-bottom:1px solid var(--line);
    padding:13px 22px;display:flex;align-items:center;gap:16px;flex-wrap:wrap;position:sticky;top:0;z-index:10}
  header .brand{font-weight:800;font-size:20px;color:var(--acc);text-decoration:none;letter-spacing:.5px}
  header .brand:hover{color:var(--acc2)}
  header .spacer{flex:1}
  header .user{color:var(--muted);font-weight:600}
  .inline{display:inline}
  .wrap{max-width:960px;margin:28px auto;padding:0 18px 60px}
  h1{font-size:26px;margin:0 0 18px;letter-spacing:.3px}
  h2{font-size:18px;margin:28px 0 12px;color:var(--txt)}
  .card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);
    padding:18px;margin-bottom:14px;box-shadow:var(--shadow);transition:border-color .2s,transform .2s}
  .card.hoverable:hover{border-color:#33405a;transform:translateY(-2px)}
  .row{display:flex;gap:12px;align-items:center;justify-content:space-between;flex-wrap:wrap}
  .muted{color:var(--muted);font-size:13px}
  label{display:block;margin:12px 0 5px;color:var(--muted);font-size:14px}
  input,textarea,select{width:100%;background:var(--bg2);color:var(--txt);border:1px solid var(--line);
    border-radius:9px;padding:10px 12px;font:inherit;transition:border-color .15s}
  input:focus,textarea:focus{outline:none;border-color:var(--acc)}
  textarea{min-height:130px;resize:vertical}
  button,.btn{background:var(--acc);color:#04241a;border:0;border-radius:9px;padding:10px 18px;
    font:inherit;font-weight:700;cursor:pointer;display:inline-block;text-decoration:none;
    transition:filter .15s,transform .1s;box-shadow:0 2px 8px rgba(52,211,153,.18)}
  button:hover,.btn:hover{filter:brightness(1.12);text-decoration:none;transform:translateY(-1px);color:#04241a}
  button.link{background:none;color:var(--link);padding:0;font-weight:400;box-shadow:none}
  button.link:hover{filter:none;transform:none;color:var(--acc2)}
  button.small{padding:4px 10px;font-size:13px;border-radius:7px}
  button.danger{background:var(--danger);color:#2b0a0a;box-shadow:none}
  button.warn{background:#fbbf24;color:#3a2503;box-shadow:none}
  .cat{display:block;color:var(--txt);text-decoration:none}
  .cat:hover{text-decoration:none;color:var(--txt)}
  .cat .icon{font-size:24px;margin-right:6px}
  .cat .name{font-size:17px;font-weight:700}
  .title{font-size:17px;font-weight:600;color:var(--txt)}
  a.title:hover{color:var(--acc2)}
  .pill{background:#222a38;color:var(--muted);border-radius:20px;padding:2px 10px;font-size:12px;white-space:nowrap}
  .pill.pinned{background:#2b3a2e;color:#86efac}
  .pill.banned{background:#3a2222;color:#fca5a5}
  .err{background:#2d1717;color:#fca5a5;border:1px solid #7f2d2d;padding:10px 13px;border-radius:9px;margin-bottom:14px}
  .notice{background:#16283d;color:#93c5fd;border:1px solid #274a72;padding:10px 13px;border-radius:9px;margin-bottom:14px}
  .post{border-top:1px solid var(--line);padding:15px 0}
  .post:first-of-type{border-top:0}
  .who{display:flex;gap:8px;align-items:center}
  .md{margin-top:8px;word-break:break-word}
  .md p{margin:0 0 10px} .md p:last-child{margin-bottom:0}
  .md code{background:var(--bg2);border:1px solid var(--line);border-radius:5px;padding:1px 6px;
    font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;color:var(--acc2)}
  .md pre{background:var(--bg2);border:1px solid var(--line);border-radius:9px;padding:14px 16px;
    overflow-x:auto;margin:10px 0;box-shadow:inset 0 1px 4px rgba(0,0,0,.3)}
  .md pre code{background:none;border:0;padding:0;color:var(--txt);font-size:13px;line-height:1.6}
  .tok-kw{color:#c792ea} .tok-str{color:#a5d6a7} .tok-num{color:#f78c6c}
  .tok-com{color:#6b7a90;font-style:italic} .tok-type{color:#82aaff}
  .avatar{display:inline-flex;align-items:center;justify-content:center;width:26px;height:26px;
    border-radius:50%;color:#fff;font-size:13px;font-weight:700;flex:none;user-select:none}
  .avatar.big{width:34px;height:34px;font-size:16px}
  .pager{margin:16px 0;text-align:center;color:var(--muted);font-size:14px}
  .page{display:inline-block;padding:3px 10px;margin:0 2px;border:1px solid var(--line);
    border-radius:7px;color:var(--link);transition:border-color .15s}
  a.page:hover{border-color:var(--acc);color:var(--acc2);text-decoration:none}
  .page.cur{background:var(--acc);color:#04241a;border-color:var(--acc);font-weight:700}
  .center{max-width:420px;margin:40px auto}
  .searchbar{display:flex;gap:10px}
  .searchbar input{flex:1}
  table.list{width:100%;border-collapse:collapse}
  table.list td,table.list th{padding:8px 6px;border-bottom:1px solid var(--line);text-align:left;font-size:14px}
  table.list th{color:var(--muted);font-weight:600}
  @media (max-width:600px){
    .wrap{margin:16px auto}
    h1{font-size:22px}
    header{gap:10px;padding:11px 14px}
    .pager{flex-wrap:wrap}
  }
</style></head>
<body>
<header>
  <a class="brand" href="/">🌊 海风论坛</a>
  <a href="/">首页</a>
  <span class="spacer"></span>
  ${nav}
</header>
<div class="wrap">${inner}</div>
</body></html>`;
}

function renderNotFound(res, user, req, msg) {
  return send(res, layout('未找到', msg || '<h1>404 · 页面不存在</h1><p><a href="/">返回首页</a></p>', user, req), 404);
}

function renderIndex(req, user, msg) {
  const q = req.url.searchParams;
  const { page, pages, offset } = paginate(
    db.prepare('SELECT COUNT(*) AS n FROM topics').get().n, q.get('page'));
  const cats = db.prepare(`
    SELECT c.*, (SELECT COUNT(*) FROM topics t WHERE t.category_id=c.id) AS topics
    FROM categories c ORDER BY c.id
  `).all();
  const latest = db.prepare(`
    SELECT t.id, t.title, t.views, t.pinned, t.created_at, u.username, c.name AS cat,
      (SELECT COUNT(*) FROM posts p WHERE p.topic_id=t.id) AS replies
    FROM topics t JOIN users u ON u.id=t.user_id JOIN categories c ON c.id=t.category_id
    ORDER BY t.pinned DESC, t.id DESC LIMIT ? OFFSET ?
  `).all(PER_PAGE, offset);
  const catHtml = cats.map((c) => `
    <a class="card cat hoverable" href="/category/${c.id}">
      <div class="row">
        <span><span class="icon">${catIcon(c.id)}</span><span class="name">${esc(c.name)}</span></span>
        <span class="pill">${c.topics} 主题</span>
      </div>
      <div class="muted">${esc(c.description)}</div>
    </a>`).join('');
  const latestHtml = latest.length
    ? latest.map((t) => `
      <div class="row" style="padding:10px 0;border-top:1px solid var(--line)">
        <span><a href="/topic/${t.id}">${t.pinned ? '<span class="pill pinned">置顶</span> ' : ''}${esc(t.title)}</a></span>
        <span class="muted">${esc(t.username)} · ${t.replies} 回复 · ${t.views} 浏览 · ${esc(t.created_at)}</span>
      </div>`).join('')
    : '<p class="muted">还没有帖子，来发第一帖吧。</p>';
  return layout('海风论坛', `
    <h1>海风论坛</h1>
    ${msg ? `<div class="${/太频繁/.test(msg) ? 'err' : 'notice'}">${esc(msg)}</div>` : ''}
    <form class="searchbar" action="/search" method="get">
      <input name="q" placeholder="搜索标题或正文…" value="${esc(q.get('q') || '')}">
      <button type="submit">搜索</button>
    </form>
    <h2>版块</h2>${catHtml}
    <h2>全部主题</h2><div class="card">${latestHtml}</div>
    ${pager('/', page, pages)}
  `, user, req);
}

function renderCategory(req, res, cat, user, msg, status = 200) {
  const { page, pages, offset } = paginate(
    db.prepare('SELECT COUNT(*) AS n FROM topics WHERE category_id=?').get(cat.id).n,
    req.url.searchParams.get('page'));
  const topics = db.prepare(`
    SELECT t.id, t.title, t.views, t.pinned, t.created_at, u.username,
      (SELECT COUNT(*) FROM posts p WHERE p.topic_id=t.id) AS replies
    FROM topics t JOIN users u ON u.id=t.user_id
    WHERE t.category_id=? ORDER BY t.pinned DESC, t.id DESC LIMIT ? OFFSET ?
  `).all(cat.id, PER_PAGE, offset);
  const list = topics.length
    ? topics.map((t) => `
      <div class="row" style="padding:11px 0;border-top:1px solid var(--line)">
        <a href="/topic/${t.id}" class="title">${t.pinned ? '<span class="pill pinned">置顶</span> ' : ''}${esc(t.title)}</a>
        <span class="muted">${esc(t.username)} · ${t.replies} 回复 · ${t.views} 浏览 · ${esc(t.created_at)}</span>
      </div>`).join('')
    : '<p class="muted">本版块暂无主题。</p>';
  const isAdmin = user && user.is_admin;
  return send(res, layout(`${cat.name} - 海风论坛`, `
    <p><a href="/">← 返回首页</a></p>
    <h1>${catIcon(cat.id)} ${esc(cat.name)}</h1>
    <p class="muted">${esc(cat.description)}</p>
    ${isAdmin ? `
      <details class="card"><summary class="muted">✏️ 管理此版块</summary>
        <form method="post" action="/admin/category/${cat.id}">
          ${csrfField(req, user)}
          <label>版块名称</label><input name="name" value="${esc(cat.name)}" maxlength="40" required>
          <label>描述</label><input name="description" value="${esc(cat.description)}" maxlength="200">
          <p style="margin-top:12px"><button class="small" type="submit">保存修改</button></p>
        </form>
      </details>` : ''}
    ${msg ? `<div class="err">${esc(msg)}</div>` : ''}
    ${user && !user.banned
      ? `<a class="btn" href="/new/${cat.id}">+ 发新主题</a>`
      : `<p class="muted">${user ? '你已被封禁，无法发帖。' : '<a href="/login">登录</a>后即可发帖。'}</p>`}
    <div class="card">${list}</div>
    ${pager(`/category/${cat.id}`, page, pages)}
  `, user, req), status);
}

function renderNewTopic(req, cat, user, err) {
  return layout('发新主题 - 海风论坛', `
    <p><a href="/category/${cat.id}">← 返回版块</a></p>
    <h1>发新主题 · ${esc(cat.name)}</h1>
    ${err ? `<div class="err">${esc(err)}</div>` : ''}
    <div class="card">
      <form method="post" action="/new/${cat.id}">
        ${csrfField(req, user)}
        <label>标题</label>
        <input name="title" maxlength="120" required autofocus>
        <label>正文（支持 Markdown：**粗体**、*斜体*、\`行内码\`、\`\`\`代码块\`\`\`、[链接](https://…)）</label>
        <textarea name="body" maxlength="20000" required></textarea>
        <p style="margin-top:16px"><button type="submit">发布</button></p>
      </form>
    </div>
  `, user, req);
}

function renderTopic(req, topic, posts, user, err) {
  const postHtml = posts.map((p, i) => `
    <div class="post">
      <div class="row">
        <span class="who">${avatar(p.username)}<strong>${esc(p.username)}</strong></span>
        <span class="muted">#${i + 1} · ${esc(p.created_at)}
          ${user && user.is_admin ? `
            <form method="post" action="/admin/post/${p.id}/delete" class="inline">${csrfField(req, user)}
              <button class="link" type="submit">删除</button></form>` : ''}
        </span>
      </div>
      <div class="md">${renderMarkdown(p.body)}</div>
    </div>`).join('');
  const isAdmin = user && user.is_admin;
  return layout(`${topic.title} - 海风论坛`, `
    <p><a href="/category/${topic.category_id}">← 返回版块</a></p>
    <h1>${topic.pinned ? '<span class="pill pinned">置顶</span> ' : ''}${esc(topic.title)}</h1>
    ${isAdmin ? `
      <div class="row" style="margin-bottom:14px">
        <form method="post" action="/admin/topic/${topic.id}/pin" class="inline">${csrfField(req, user)}
          <button class="small warn" type="submit">${topic.pinned ? '取消置顶' : '置顶'}</button></form>
        <form method="post" action="/admin/topic/${topic.id}/delete" class="inline">${csrfField(req, user)}
          <button class="small danger" type="submit">删除主题</button></form>
      </div>` : ''}
    <div class="card">${postHtml}</div>
    ${err ? `<div class="err">${esc(err)}</div>` : ''}
    ${user && !user.banned ? `
      <div class="card">
        <h2>回复</h2>
        <form method="post" action="/reply/${topic.id}">
          ${csrfField(req, user)}
          <textarea name="body" maxlength="20000" required placeholder="写下你的回复…（支持 Markdown）"></textarea>
          <p style="margin-top:12px"><button type="submit">发表回复</button></p>
        </form>
      </div>` : `<p class="muted">${user ? '你已被封禁，无法回复。' : '<a href="/login">登录</a>后可以回复。'}</p>`}
  `, user, req);
}

function renderAuth(req, kind, user, err) {
  const isLogin = kind === 'login';
  return layout(`${isLogin ? '登录' : '注册'} - 海风论坛`, `
    <div class="card center">
      <h1>${isLogin ? '登录' : '注册'}</h1>
      ${err ? `<div class="err">${esc(err)}</div>` : ''}
      <form method="post" action="/${kind}">
        ${csrfField(req, user)}
        <label>用户名</label>
        <input name="username" required maxlength="32" autocomplete="username">
        <label>密码${isLogin ? '' : '（至少 6 位）'}</label>
        <input name="password" type="password" required minlength="${isLogin ? 1 : 6}" autocomplete="${isLogin ? 'current-password' : 'new-password'}">
        <p style="margin-top:18px"><button type="submit">${isLogin ? '登录' : '注册'}</button></p>
      </form>
      <p class="muted">${isLogin ? '还没有账号？<a href="/register">注册</a>' : '已有账号？<a href="/login">登录</a>'}</p>
    </div>
  `, user, req);
}

function renderSearch(req, user) {
  const q = String(req.url.searchParams.get('q') || '').trim();
  let resultsHtml = '';
  if (q) {
    const like = `%${q.replace(/[%_]/g, (c) => `\\${c}`)}%`;
    const rows = db.prepare(`
      SELECT t.id, t.title, t.views, t.created_at, u.username, c.name AS cat,
        (SELECT COUNT(*) FROM posts p WHERE p.topic_id=t.id) AS replies
      FROM topics t JOIN users u ON u.id=t.user_id JOIN categories c ON c.id=t.category_id
      WHERE t.title LIKE ? ESCAPE '\\' OR t.body LIKE ? ESCAPE '\\'
      ORDER BY t.id DESC LIMIT 50
    `).all(like, like);
    resultsHtml = rows.length
      ? rows.map((t) => `
        <div class="row" style="padding:10px 0;border-top:1px solid var(--line)">
          <span><a href="/topic/${t.id}" class="title">${esc(t.title)}</a><br>
            <span class="muted">版块：${esc(t.cat)}</span></span>
          <span class="muted">${esc(t.username)} · ${t.replies} 回复 · ${esc(t.created_at)}</span>
        </div>`).join('')
      : '<p class="muted">没有找到匹配的主题。</p>';
  }
  return layout(`搜索 - 海风论坛`, `
    <h1>搜索</h1>
    <form class="searchbar" action="/search" method="get">
      <input name="q" placeholder="搜索标题或正文…" value="${esc(q)}" autofocus>
      <button type="submit">搜索</button>
    </form>
    ${q ? `<h2>“${esc(q)}” 的结果</h2><div class="card">${resultsHtml}</div>` : ''}
  `, user, req);
}

function renderAdmin(req, user, msg, err) {
  const cats = db.prepare(`
    SELECT c.*, (SELECT COUNT(*) FROM topics t WHERE t.category_id=c.id) AS topics
    FROM categories c ORDER BY c.id`).all();
  const users = db.prepare(`
    SELECT u.*, (SELECT COUNT(*) FROM topics t WHERE t.user_id=u.id) AS topics
    FROM users u ORDER BY u.id`).all();
  const admins = users.filter((u) => u.is_admin).length;
  return layout('管理后台 - 海风论坛', `
    <h1>⚙️ 管理后台</h1>
    ${msg ? `<div class="notice">${esc(msg)}</div>` : ''}
    ${err ? `<div class="err">${esc(err)}</div>` : ''}
    <h2>版块管理</h2>
    <div class="card">
      ${cats.map((c) => `
        <form method="post" action="/admin/category/${c.id}" class="row" style="margin-bottom:10px">
          ${csrfField(req, user)}
          <span class="muted">#${c.id} · ${c.topics} 主题</span>
          <input name="name" value="${esc(c.name)}" maxlength="40" required style="max-width:220px">
          <input name="description" value="${esc(c.description)}" maxlength="200" style="max-width:280px">
          <button class="small" type="submit">保存</button>
        </form>`).join('')}
      <form method="post" action="/admin/category" class="row" style="border-top:1px solid var(--line);padding-top:12px">
        ${csrfField(req, user)}
        <strong>新增版块：</strong>
        <input name="name" placeholder="名称" maxlength="40" required style="max-width:220px">
        <input name="description" placeholder="描述" maxlength="200" style="max-width:280px">
        <button class="small" type="submit">添加</button>
      </form>
    </div>
    <h2>用户管理</h2>
    <div class="card">
      <table class="list">
        <tr><th>ID</th><th>用户名</th><th>主题</th><th>角色</th><th>操作</th></tr>
        ${users.map((u) => `
          <tr>
            <td>${u.id}</td>
            <td class="who">${avatar(u.username)} ${esc(u.username)}${u.banned ? ' <span class="pill banned">已封禁</span>' : ''}</td>
            <td>${u.topics}</td>
            <td>${u.is_admin ? '<span class="pill" style="color:#86efac">管理员</span>' : '用户'}</td>
            <td>${u.is_admin || (admins <= 1 && u.is_admin) ? '' : `
              <form method="post" action="/admin/user/${u.id}/${u.banned ? 'unban' : 'ban'}" class="inline">
                ${csrfField(req, user)}
                <button class="small ${u.banned ? '' : 'danger'}" type="submit">${u.banned ? '解封' : '封禁'}</button>
              </form>`}</td>
          </tr>`).join('')}
      </table>
    </div>
  `, user, req);
}

// ---------- router ----------
const server = http.createServer((req, res) => {
  handle(req, res);
});

async function handle(req, res) {
  try {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const p = url.pathname;
    const rq = { url, headers: req.headers };
    const user = currentUser(req);
    const ip = (req.socket.remoteAddress || '').replace('::ffff:', '') || 'unknown';

    if (req.method === 'GET' && p === '/') {
      return send(res, renderIndex(rq, user, url.searchParams.get('msg')));
    }
    if (req.method === 'GET' && (p === '/login' || p === '/register')) {
      if (user) return redirect(res, '/');
      ensureAnonCsrf(req, res);
      return send(res, renderAuth(rq, p.slice(1), user));
    }
    if (req.method === 'POST' && p === '/register') {
      const b = await bodyParser(req);
      if (!checkCsrf(req, null, b)) return send(res, layout('错误', '<h1>403</h1><p>CSRF 校验失败，请刷新页面重试。</p>', user, rq), 403);
      const username = String(b.username || '').trim();
      const password = String(b.password || '');
      if (!/^[\w\u4e00-\u9fa5-]{2,32}$/.test(username))
        return send(res, renderAuth(rq, 'register', user, '用户名需为 2-32 位中英文、数字、下划线或横线'), 400);
      if (password.length < 6)
        return send(res, renderAuth(rq, 'register', user, '密码至少 6 位'), 400);
      if (db.prepare('SELECT 1 FROM users WHERE username=?').get(username))
        return send(res, renderAuth(rq, 'register', user, '用户名已存在'), 400);
      const isFirst = db.prepare('SELECT COUNT(*) AS n FROM users').get().n === 0;
      const isAdmin = isFirst || (ADMIN_NAME && username === ADMIN_NAME);
      db.prepare('INSERT INTO users (username, pass_hash, is_admin) VALUES (?, ?, ?)')
        .run(username, hashPassword(password), isAdmin ? 1 : 0);
      return redirect(res, '/login');
    }
    if (req.method === 'POST' && p === '/login') {
      const b = await bodyParser(req);
      if (!checkCsrf(req, null, b)) return send(res, layout('错误', '<h1>403</h1><p>CSRF 校验失败，请刷新页面重试。</p>', user, rq), 403);
      const row = db.prepare('SELECT id, username, pass_hash, banned FROM users WHERE username=?')
        .get(String(b.username || '').trim());
      if (!row || !verifyPassword(String(b.password || ''), row.pass_hash))
        return send(res, renderAuth(rq, 'login', user, '用户名或密码错误'), 401);
      if (row.banned) return send(res, renderAuth(rq, 'login', user, '该账号已被封禁，无法登录'), 403);
      const token = newToken();
      const csrf = newToken();
      db.prepare(`INSERT INTO sessions (token, user_id, expires_at, csrf_token)
                  VALUES (?, ?, datetime('now', '+${SESSION_DAYS} days'), ?)`)
        .run(token, row.id, csrf);
      res.writeHead(302, {
        Location: '/',
        'Set-Cookie': `sid=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}`,
      });
      return res.end();
    }
    if (req.method === 'POST' && p === '/logout') {
      const b = await bodyParser(req);
      if (!checkCsrf(req, user, b)) return send(res, layout('错误', '<h1>403</h1><p>CSRF 校验失败。</p>', user, rq), 403);
      const token = parseCookies(req).sid;
      if (token) db.prepare('DELETE FROM sessions WHERE token=?').run(token);
      res.writeHead(302, { Location: '/', 'Set-Cookie': 'sid=; Path=/; HttpOnly; Max-Age=0' });
      return res.end();
    }

    let m;
    if (req.method === 'GET' && (m = p.match(/^\/category\/(\d+)$/))) {
      const cat = db.prepare('SELECT * FROM categories WHERE id=?').get(Number(m[1]));
      if (!cat) return renderNotFound(res, user, rq);
      return renderCategory(rq, res, cat, user, url.searchParams.get('msg'));
    }
    if (req.method === 'GET' && (m = p.match(/^\/new\/(\d+)$/))) {
      if (!user) return redirect(res, '/login');
      if (user.banned) return redirect(res, `/?msg=${encodeURIComponent('你已被封禁，无法发帖')}`);
      const cat = db.prepare('SELECT * FROM categories WHERE id=?').get(Number(m[1]));
      if (!cat) return renderNotFound(res, user, rq);
      return send(res, renderNewTopic(rq, cat, user));
    }
    if (req.method === 'POST' && (m = p.match(/^\/new\/(\d+)$/))) {
      if (!user) return redirect(res, '/login');
      const b = await bodyParser(req);
      if (!checkCsrf(req, user, b)) return send(res, layout('错误', '<h1>403</h1><p>CSRF 校验失败，请刷新页面重试。</p>', user, rq), 403);
      if (user.banned) return send(res, layout('封禁', '<h1>你已被封禁，无法发帖。</h1><p><a href="/">返回首页</a></p>', user, rq), 403);
      const title = String(b.title || '').trim();
      const body = String(b.body || '').trim();
      const cat = db.prepare('SELECT * FROM categories WHERE id=?').get(Number(m[1]));
      if (!cat) return renderNotFound(res, user, rq);
      if (!title || !body) return send(res, renderNewTopic(rq, cat, user, '标题和正文不能为空'), 400);
      const limit = rateLimitReason(user, ip);
      if (limit) return send(res, renderNewTopic(rq, cat, user, limit), 429);
      recordWrite(user, ip);
      const info = db.prepare('INSERT INTO topics (category_id, user_id, title, body) VALUES (?, ?, ?, ?)')
        .run(cat.id, user.id, title, body);
      db.prepare('INSERT INTO posts (topic_id, user_id, body) VALUES (?, ?, ?)')
        .run(info.lastInsertRowid, user.id, body);
      return redirect(res, `/topic/${info.lastInsertRowid}`);
    }
    if (req.method === 'GET' && (m = p.match(/^\/topic\/(\d+)$/))) {
      const id = Number(m[1]);
      const topic = db.prepare(`
        SELECT t.*, u.username, c.name AS cat FROM topics t
        JOIN users u ON u.id=t.user_id JOIN categories c ON c.id=t.category_id WHERE t.id=?
      `).get(id);
      if (!topic) return renderNotFound(res, user, rq, '<h1>主题不存在</h1><p><a href="/">返回首页</a></p>');
      db.prepare('UPDATE topics SET views=views+1 WHERE id=?').run(id);
      const posts = db.prepare(`
        SELECT p.*, u.username FROM posts p JOIN users u ON u.id=p.user_id
        WHERE p.topic_id=? ORDER BY p.id
      `).all(id);
      return send(res, renderTopic(rq, topic, posts, user, url.searchParams.get('msg')));
    }
    if (req.method === 'POST' && (m = p.match(/^\/reply\/(\d+)$/))) {
      if (!user) return redirect(res, '/login');
      const id = Number(m[1]);
      const b = await bodyParser(req);
      if (!checkCsrf(req, user, b)) return send(res, layout('错误', '<h1>403</h1><p>CSRF 校验失败，请刷新页面重试。</p>', user, rq), 403);
      if (user.banned) return send(res, layout('封禁', '<h1>你已被封禁，无法回复。</h1><p><a href="/">返回首页</a></p>', user, rq), 403);
      const body = String(b.body || '').trim();
      const topic = db.prepare('SELECT id FROM topics WHERE id=?').get(id);
      if (!topic) return renderNotFound(res, user, rq, '<h1>主题不存在</h1><p><a href="/">返回首页</a></p>');
      if (!body) return redirect(res, `/topic/${id}`);
      const limit = rateLimitReason(user, ip);
      if (limit) return redirect(res, `/topic/${id}?msg=${encodeURIComponent(limit)}`);
      recordWrite(user, ip);
      db.prepare('INSERT INTO posts (topic_id, user_id, body) VALUES (?, ?, ?)').run(id, user.id, body);
      return redirect(res, `/topic/${id}`);
    }
    if (req.method === 'GET' && p === '/search') {
      return send(res, renderSearch(rq, user));
    }

    // ---------- admin ----------
    function requireAdmin() {
      if (!user || !user.is_admin) {
        send(res, layout('无权限', '<h1>403 · 仅管理员可访问</h1><p><a href="/">返回首页</a></p>', user, rq), 403);
        return false;
      }
      return true;
    }
    if (req.method === 'GET' && p === '/admin') {
      if (!requireAdmin()) return;
      return send(res, renderAdmin(rq, user, url.searchParams.get('msg'), url.searchParams.get('err')));
    }
    if (req.method === 'POST' && (m = p.match(/^\/admin\/topic\/(\d+)\/(delete|pin)$/))) {
      if (!requireAdmin()) return;
      const b = await bodyParser(req);
      if (!checkCsrf(req, user, b)) return send(res, layout('错误', '<h1>403</h1><p>CSRF 校验失败。</p>', user, rq), 403);
      const id = Number(m[1]);
      if (m[2] === 'delete') {
        db.prepare('DELETE FROM posts WHERE topic_id=?').run(id);
        db.prepare('DELETE FROM topics WHERE id=?').run(id);
        return redirect(res, '/');
      }
      db.prepare('UPDATE topics SET pinned = CASE WHEN pinned=1 THEN 0 ELSE 1 END WHERE id=?').run(id);
      return redirect(res, `/topic/${id}`);
    }
    if (req.method === 'POST' && (m = p.match(/^\/admin\/post\/(\d+)\/delete$/))) {
      if (!requireAdmin()) return;
      const b = await bodyParser(req);
      if (!checkCsrf(req, user, b)) return send(res, layout('错误', '<h1>403</h1><p>CSRF 校验失败。</p>', user, rq), 403);
      const post = db.prepare('SELECT topic_id FROM posts WHERE id=?').get(Number(m[1]));
      if (!post) return redirect(res, '/');
      db.prepare('DELETE FROM posts WHERE id=?').run(Number(m[1]));
      return redirect(res, `/topic/${post.topic_id}`);
    }
    if (req.method === 'POST' && (m = p.match(/^\/admin\/user\/(\d+)\/(ban|unban)$/))) {
      if (!requireAdmin()) return;
      const b = await bodyParser(req);
      if (!checkCsrf(req, user, b)) return send(res, layout('错误', '<h1>403</h1><p>CSRF 校验失败。</p>', user, rq), 403);
      const id = Number(m[1]);
      const target = db.prepare('SELECT * FROM users WHERE id=?').get(id);
      if (!target || target.is_admin) return redirect(res, '/admin?err=' + encodeURIComponent('不能封禁管理员或用户不存在'));
      db.prepare('UPDATE users SET banned=? WHERE id=?').run(m[2] === 'ban' ? 1 : 0, id);
      if (m[2] === 'ban') db.prepare('DELETE FROM sessions WHERE user_id=?').run(id);
      return redirect(res, '/admin?msg=' + encodeURIComponent(m[2] === 'ban' ? '已封禁该用户' : '已解封该用户'));
    }
    if (req.method === 'POST' && p === '/admin/category') {
      if (!requireAdmin()) return;
      const b = await bodyParser(req);
      if (!checkCsrf(req, user, b)) return send(res, layout('错误', '<h1>403</h1><p>CSRF 校验失败。</p>', user, rq), 403);
      const name = String(b.name || '').trim();
      if (!name) return redirect(res, '/admin?err=' + encodeURIComponent('版块名称不能为空'));
      db.prepare('INSERT INTO categories (name, description) VALUES (?, ?)')
        .run(name, String(b.description || '').trim());
      return redirect(res, '/admin?msg=' + encodeURIComponent('已新增版块'));
    }
    if (req.method === 'POST' && (m = p.match(/^\/admin\/category\/(\d+)$/))) {
      if (!requireAdmin()) return;
      const b = await bodyParser(req);
      if (!checkCsrf(req, user, b)) return send(res, layout('错误', '<h1>403</h1><p>CSRF 校验失败。</p>', user, rq), 403);
      const id = Number(m[1]);
      const name = String(b.name || '').trim();
      if (!name) return redirect(res, '/admin?err=' + encodeURIComponent('版块名称不能为空'));
      db.prepare('UPDATE categories SET name=?, description=? WHERE id=?')
        .run(name, String(b.description || '').trim(), id);
      return redirect(res, '/admin?msg=' + encodeURIComponent('已更新版块'));
    }

    if (req.method === 'GET' && p === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, uptime: process.uptime(), version: 2 }));
    }

    return renderNotFound(res, user, rq);
  } catch (err) {
    console.error(err);
    return send(res, layout('错误', `<h1>服务器错误</h1><pre>${esc(err.message)}</pre>`, null, { url: new URL("/", "http://localhost"), headers: {} }), 500);
  }
}

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Forum v2 listening on 0.0.0.0:${PORT} (data: ${DATA_DIR})`);
});
