'use strict';
// Lightweight forum - zero npm dependencies, uses Node's built-in node:sqlite.
// Requires Node >= 22.5 (DatabaseSync). Designed for small-memory PaaS tiers.

const http = require('node:http');
const crypto = require('node:crypto');
const path = require('node:path');
const fs = require('node:fs');
const { DatabaseSync } = require('node:sqlite');

const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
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

// Seed default categories only on first run.
if (db.prepare('SELECT COUNT(*) AS n FROM categories').get().n === 0) {
  const seed = db.prepare('INSERT INTO categories (name, description) VALUES (?, ?)');
  seed.run('公告', '站点公告与规则');
  seed.run('闲聊', '灌水、日常、随便聊聊');
  seed.run('技术', '技术讨论与分享');
  seed.run('问答', '有问题就来问');
}

// ---------- helpers ----------
const esc = (s) => String(s == null ? '' : s)
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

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
function currentUser(req) {
  const token = parseCookies(req).sid;
  if (!token) return null;
  const row = db.prepare(`
    SELECT u.id, u.username FROM sessions s
    JOIN users u ON u.id = s.user_id WHERE s.token = ?
  `).get(token);
  return row || null;
}
function bodyParser(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
      if (data.length > 200000) req.destroy();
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

// ---------- view ----------
function layout(title, inner, user) {
  const nav = user
    ? `<span class="user">${esc(user.username)}</span>
       <form method="post" action="/logout" style="display:inline">
         <button class="link" type="submit">退出</button>
       </form>`
    : `<a href="/login">登录</a><a href="/register">注册</a>`;
  return `<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<style>
  :root{--bg:#0f1115;--card:#171a21;--line:#262b36;--txt:#e6e9ef;--muted:#9aa3b2;--acc:#6ee7b7;--acc2:#38bdf8;--danger:#f87171}
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--txt);font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
  a{color:var(--acc2);text-decoration:none} a:hover{text-decoration:underline}
  header{background:var(--card);border-bottom:1px solid var(--line);padding:14px 20px;display:flex;align-items:center;gap:18px;flex-wrap:wrap}
  header .brand{font-weight:700;font-size:19px;color:var(--acc);text-decoration:none}
  header .spacer{flex:1}
  header .user{color:var(--muted)}
  .wrap{max-width:960px;margin:26px auto;padding:0 18px}
  h1{font-size:24px;margin:0 0 18px} h2{font-size:18px;margin:26px 0 12px}
  .card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:18px;margin-bottom:14px}
  .row{display:flex;gap:14px;align-items:center;justify-content:space-between;flex-wrap:wrap}
  .muted{color:var(--muted);font-size:13px}
  label{display:block;margin:12px 0 5px;color:var(--muted);font-size:14px}
  input,textarea,select{width:100%;background:#0b0d11;color:var(--txt);border:1px solid var(--line);border-radius:8px;padding:10px 12px;font:inherit}
  textarea{min-height:130px;resize:vertical}
  button,.btn{background:var(--acc);color:#06281e;border:0;border-radius:8px;padding:10px 18px;font:inherit;font-weight:600;cursor:pointer;display:inline-block;text-decoration:none}
  button:hover,.btn:hover{filter:brightness(1.08);text-decoration:none}
  button.link{background:none;color:var(--acc2);padding:0;font-weight:400}
  button.danger{background:var(--danger);color:#2b0a0a}
  .cat{display:block;color:var(--txt);text-decoration:none}
  .cat:hover{text-decoration:none;border-color:var(--acc)}
  .title{font-size:17px;font-weight:600;color:var(--txt)}
  .pill{background:#222836;color:var(--muted);border-radius:20px;padding:2px 9px;font-size:12px}
  .err{background:#3a1c1c;color:#fca5a5;border:1px solid #7f2d2d;padding:10px 12px;border-radius:8px;margin-bottom:14px}
  .post{border-top:1px solid var(--line);padding:14px 0}
  .post:first-of-type{border-top:0}
  .body{white-space:pre-wrap;word-break:break-word;margin-top:8px}
  .center{max-width:420px;margin:40px auto}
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

function renderIndex(user, msg) {
  const cats = db.prepare(`
    SELECT c.*, (SELECT COUNT(*) FROM topics t WHERE t.category_id=c.id) AS topics
    FROM categories c ORDER BY c.id
  `).all();
  const latest = db.prepare(`
    SELECT t.id, t.title, t.views, t.created_at, u.username, c.name AS cat,
      (SELECT COUNT(*) FROM posts p WHERE p.topic_id=t.id) AS replies
    FROM topics t JOIN users u ON u.id=t.user_id JOIN categories c ON c.id=t.category_id
    ORDER BY t.id DESC LIMIT 8
  `).all();
  const catHtml = cats.map((c) => `
    <a class="card cat" href="/category/${c.id}">
      <div class="row"><span class="title">📁 ${esc(c.name)}</span><span class="pill">${c.topics} 主题</span></div>
      <div class="muted">${esc(c.description)}</div>
    </a>`).join('');
  const latestHtml = latest.length
    ? latest.map((t) => `
      <div class="row" style="padding:9px 0;border-top:1px solid var(--line)">
        <a href="/topic/${t.id}">${esc(t.title)}</a>
        <span class="muted">${esc(t.username)} · ${t.replies} 回复 · ${t.views} 浏览 · ${esc(t.created_at)}</span>
      </div>`).join('')
    : '<p class="muted">还没有帖子，来发第一帖吧。</p>';
  return layout('海风论坛', `
    <h1>海风论坛</h1>
    ${msg ? `<div class="err">${esc(msg)}</div>` : ''}
    <h2>版块</h2>${catHtml}
    <h2>最新动态</h2><div class="card">${latestHtml}</div>
  `, user);
}

function renderCategory(cat, user) {
  const topics = db.prepare(`
    SELECT t.id, t.title, t.views, t.created_at, u.username,
      (SELECT COUNT(*) FROM posts p WHERE p.topic_id=t.id) AS replies
    FROM topics t JOIN users u ON u.id=t.user_id
    WHERE t.category_id=? ORDER BY t.id DESC
  `).all(cat.id);
  const list = topics.length
    ? topics.map((t) => `
      <div class="row" style="padding:11px 0;border-top:1px solid var(--line)">
        <a href="/topic/${t.id}" class="title">${esc(t.title)}</a>
        <span class="muted">${esc(t.username)} · ${t.replies} 回复 · ${esc(t.created_at)}</span>
      </div>`).join('')
    : '<p class="muted">本版块暂无主题。</p>';
  return layout(`${cat.name} - 海风论坛`, `
    <p><a href="/">← 返回首页</a></p>
    <h1>📁 ${esc(cat.name)}</h1>
    <p class="muted">${esc(cat.description)}</p>
    ${user
      ? `<a class="btn" href="/new/${cat.id}">+ 发新主题</a>`
      : '<p class="muted"><a href="/login">登录</a>后即可发帖。</p>'}
    <div class="card">${list}</div>
  `, user);
}

function renderNewTopic(cat, user, err) {
  return layout('发新主题 - 海风论坛', `
    <p><a href="/category/${cat.id}">← 返回版块</a></p>
    <h1>发新主题 · ${esc(cat.name)}</h1>
    ${err ? `<div class="err">${esc(err)}</div>` : ''}
    <div class="card">
      <form method="post" action="/new/${cat.id}">
        <label>标题</label>
        <input name="title" maxlength="120" required autofocus>
        <label>正文</label>
        <textarea name="body" maxlength="20000" required></textarea>
        <p style="margin-top:16px"><button type="submit">发布</button></p>
      </form>
    </div>
  `, user);
}

function renderTopic(topic, posts, user, err) {
  const postHtml = posts.map((p, i) => `
    <div class="post">
      <div class="row"><strong>${esc(p.username)}</strong><span class="muted">#${i + 1} · ${esc(p.created_at)}</span></div>
      <div class="body">${esc(p.body)}</div>
    </div>`).join('');
  return layout(`${topic.title} - 海风论坛`, `
    <p><a href="/category/${topic.category_id}">← 返回版块</a></p>
    <h1>${esc(topic.title)}</h1>
    <div class="card">${postHtml}</div>
    ${err ? `<div class="err">${esc(err)}</div>` : ''}
    ${user ? `
      <div class="card">
        <h2>回复</h2>
        <form method="post" action="/reply/${topic.id}">
          <textarea name="body" maxlength="20000" required placeholder="写下你的回复…"></textarea>
          <p style="margin-top:12px"><button type="submit">发表回复</button></p>
        </form>
      </div>` : '<p class="muted"><a href="/login">登录</a>后可以回复。</p>'}
  `, user);
}

function renderAuth(kind, user, err) {
  const isLogin = kind === 'login';
  return layout(`${isLogin ? '登录' : '注册'} - 海风论坛`, `
    <div class="card center">
      <h1>${isLogin ? '登录' : '注册'}</h1>
      ${err ? `<div class="err">${esc(err)}</div>` : ''}
      <form method="post" action="/${kind}">
        <label>用户名</label>
        <input name="username" required maxlength="32" autocomplete="username">
        <label>密码${isLogin ? '' : '（至少 6 位）'}</label>
        <input name="password" type="password" required minlength="${isLogin ? 1 : 6}" autocomplete="${isLogin ? 'current-password' : 'new-password'}">
        <p style="margin-top:18px"><button type="submit">${isLogin ? '登录' : '注册'}</button></p>
      </form>
      <p class="muted">${isLogin ? '还没有账号？<a href="/register">注册</a>' : '已有账号？<a href="/login">登录</a>'}</p>
    </div>
  `, user);
}

function send(res, html, status = 200) {
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(html);
}

// ---------- router ----------
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const p = url.pathname;
    const user = currentUser(req);

    if (req.method === 'GET' && p === '/') return send(res, renderIndex(user, url.searchParams.get('msg')));

    if (req.method === 'GET' && (p === '/login' || p === '/register')) {
      if (user) return redirect(res, '/');
      return send(res, renderAuth(p.slice(1), user));
    }
    if (req.method === 'POST' && p === '/register') {
      const b = await bodyParser(req);
      const username = String(b.username || '').trim();
      const password = String(b.password || '');
      if (!/^[\w\u4e00-\u9fa5-]{2,32}$/.test(username))
        return send(res, renderAuth('register', user, '用户名需为 2-32 位中英文、数字、下划线或横线'), 400);
      if (password.length < 6)
        return send(res, renderAuth('register', user, '密码至少 6 位'), 400);
      if (db.prepare('SELECT 1 FROM users WHERE username=?').get(username))
        return send(res, renderAuth('register', user, '用户名已存在'), 400);
      db.prepare('INSERT INTO users (username, pass_hash) VALUES (?, ?)').run(username, hashPassword(password));
      return redirect(res, '/login');
    }
    if (req.method === 'POST' && p === '/login') {
      const b = await bodyParser(req);
      const row = db.prepare('SELECT id, username, pass_hash FROM users WHERE username=?').get(String(b.username || '').trim());
      if (!row || !verifyPassword(String(b.password || ''), row.pass_hash))
        return send(res, renderAuth('login', user, '用户名或密码错误'), 401);
      const token = newToken();
      db.prepare('INSERT INTO sessions (token, user_id) VALUES (?, ?)').run(token, row.id);
      res.writeHead(302, {
        Location: '/',
        'Set-Cookie': `sid=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000`,
      });
      return res.end();
    }
    if (req.method === 'POST' && p === '/logout') {
      const token = parseCookies(req).sid;
      if (token) db.prepare('DELETE FROM sessions WHERE token=?').run(token);
      res.writeHead(302, { Location: '/', 'Set-Cookie': 'sid=; Path=/; HttpOnly; Max-Age=0' });
      return res.end();
    }

    let m;
    if (req.method === 'GET' && (m = p.match(/^\/category\/(\d+)$/))) {
      const cat = db.prepare('SELECT * FROM categories WHERE id=?').get(Number(m[1]));
      if (!cat) return send(res, layout('未找到', '<h1>版块不存在</h1>', user), 404);
      return send(res, renderCategory(cat, user));
    }
    if (req.method === 'GET' && (m = p.match(/^\/new\/(\d+)$/))) {
      if (!user) return redirect(res, '/login');
      const cat = db.prepare('SELECT * FROM categories WHERE id=?').get(Number(m[1]));
      if (!cat) return send(res, layout('未找到', '<h1>版块不存在</h1>', user), 404);
      return send(res, renderNewTopic(cat, user));
    }
    if (req.method === 'POST' && (m = p.match(/^\/new\/(\d+)$/))) {
      if (!user) return redirect(res, '/login');
      const b = await bodyParser(req);
      const title = String(b.title || '').trim();
      const body = String(b.body || '').trim();
      const cat = db.prepare('SELECT * FROM categories WHERE id=?').get(Number(m[1]));
      if (!cat) return send(res, layout('未找到', '<h1>版块不存在</h1>', user), 404);
      if (!title || !body) return send(res, renderNewTopic(cat, user, '标题和正文不能为空'), 400);
      const info = db.prepare(`
        INSERT INTO topics (category_id, user_id, title, body) VALUES (?, ?, ?, ?)
      `).run(cat.id, user.id, title, body);
      db.prepare('INSERT INTO posts (topic_id, user_id, body) VALUES (?, ?, ?)').run(info.lastInsertRowid, user.id, body);
      return redirect(res, `/topic/${info.lastInsertRowid}`);
    }
    if (req.method === 'GET' && (m = p.match(/^\/topic\/(\d+)$/))) {
      const id = Number(m[1]);
      const topic = db.prepare(`
        SELECT t.*, u.username, c.name AS cat FROM topics t
        JOIN users u ON u.id=t.user_id JOIN categories c ON c.id=t.category_id WHERE t.id=?
      `).get(id);
      if (!topic) return send(res, layout('未找到', '<h1>主题不存在</h1>', user), 404);
      db.prepare('UPDATE topics SET views=views+1 WHERE id=?').run(id);
      const posts = db.prepare(`
        SELECT p.*, u.username FROM posts p JOIN users u ON u.id=p.user_id
        WHERE p.topic_id=? ORDER BY p.id
      `).all(id);
      return send(res, renderTopic(topic, posts, user));
    }
    if (req.method === 'POST' && (m = p.match(/^\/reply\/(\d+)$/))) {
      if (!user) return redirect(res, '/login');
      const id = Number(m[1]);
      const b = await bodyParser(req);
      const body = String(b.body || '').trim();
      const topic = db.prepare('SELECT id FROM topics WHERE id=?').get(id);
      if (!topic) return send(res, layout('未找到', '<h1>主题不存在</h1>', user), 404);
      if (!body) return redirect(res, `/topic/${id}?msg=empty`);
      db.prepare('INSERT INTO posts (topic_id, user_id, body) VALUES (?, ?, ?)').run(id, user.id, body);
      return redirect(res, `/topic/${id}`);
    }
    if (req.method === 'GET' && p === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, uptime: process.uptime() }));
    }

    return send(res, layout('404', '<h1>404 · 页面不存在</h1><p><a href="/">返回首页</a></p>', user), 404);
  } catch (err) {
    console.error(err);
    return send(res, layout('错误', `<h1>服务器错误</h1><pre>${esc(err.message)}</pre>`, null), 500);
  }
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Forum listening on 0.0.0.0:${PORT} (data: ${DATA_DIR})`);
});
