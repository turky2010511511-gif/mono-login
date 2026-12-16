import http from 'node:http';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { randomBytes, timingSafeEqual, createHmac } from 'node:crypto';
import { hashPassword, verifyPassword } from './auth.js';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = path.join(ROOT, 'data');
const DB_FILE = path.join(DATA_DIR, 'users.json');
const PORT = Number(process.env.PORT || 3000);
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const SESSION_SECRET = process.env.SESSION_SECRET || '';
const COOKIE_SECURE = process.env.COOKIE_SECURE === 'true';
const CONSENT_VERSION = '2026-12-16-v1';
const sessions = new Map();
const attempts = new Map();

async function loadUsers() {
  try { return JSON.parse(await readFile(DB_FILE, 'utf8')); }
  catch (e) { if (e.code === 'ENOENT') return []; throw e; }
}
async function saveUsers(users) {
  await mkdir(DATA_DIR, { recursive: true });
  const tmp = `${DB_FILE}.${process.pid}.tmp`;
  await writeFile(tmp, JSON.stringify(users, null, 2), { mode: 0o600 });
  const { rename } = await import('node:fs/promises');
  await rename(tmp, DB_FILE);
}
const send = (res, status, body, type = 'application/json; charset=utf-8', headers = {}) => {
  res.writeHead(status, { 'Content-Type': type, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY', 'Content-Security-Policy': "default-src 'self'; style-src 'self'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'", ...headers });
  res.end(type.startsWith('application/json') ? JSON.stringify(body) : body);
};
function cookies(req) { return Object.fromEntries((req.headers.cookie || '').split(';').map(v => v.trim().split(/=(.*)/s).slice(0, 2)).filter(v => v.length === 2)); }
function signed(value) { return createHmac('sha256', SESSION_SECRET).update(value).digest('hex'); }
function setSession(res, username, admin = false) {
  const id = randomBytes(32).toString('hex');
  sessions.set(id, { username, admin, expires: Date.now() + 8 * 60 * 60 * 1000 });
  const value = `${id}.${signed(id)}`;
  res.setHeader('Set-Cookie', `sid=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${COOKIE_SECURE ? '; Secure' : ''}`);
}
function getSession(req) {
  const value = cookies(req).sid || '';
  const [id, sig] = value.split('.');
  if (!id || !sig || !SESSION_SECRET) return null;
  const expected = Buffer.from(signed(id));
  const actual = Buffer.from(sig);
  if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) return null;
  const session = sessions.get(id);
  if (!session || session.expires < Date.now()) { sessions.delete(id); return null; }
  return { id, ...session };
}
function clearSession(res) { res.setHeader('Set-Cookie', `sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${COOKIE_SECURE ? '; Secure' : ''}`); }
async function body(req) {
  let raw = ''; for await (const chunk of req) { raw += chunk; if (raw.length > 12_000) throw new Error('Request too large'); }
  return JSON.parse(raw || '{}');
}
function rateLimited(key) {
  const now = Date.now(); const entry = attempts.get(key) || { count: 0, start: now };
  if (now - entry.start > 10 * 60 * 1000) { entry.count = 0; entry.start = now; }
  entry.count++; attempts.set(key, entry); return entry.count > 12;
}
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    if (req.method === 'GET' && url.pathname === '/') {
      const html = await readFile(path.join(ROOT, 'public/index.html'));
      return send(res, 200, html, 'text/html; charset=utf-8');
    }
    if (req.method === 'GET' && url.pathname === '/app.js') {
      return send(res, 200, await readFile(path.join(ROOT, 'public/app.js')), 'text/javascript; charset=utf-8');
    }
    if (req.method === 'GET' && url.pathname === '/style.css') {
      return send(res, 200, await readFile(path.join(ROOT, 'public/style.css')), 'text/css; charset=utf-8');
    }
    if (req.method === 'GET' && url.pathname === '/api/me') {
      const session = getSession(req); return send(res, 200, { authenticated: Boolean(session), username: session?.username || null });
    }
    if (req.method === 'POST' && ['/api/register', '/api/login'].includes(url.pathname)) {
      const ip = req.socket.remoteAddress || 'unknown';
      if (rateLimited(`${ip}:${url.pathname}`)) return send(res, 429, { error: 'محاولات كثيرة. حاول بعد عشر دقائق.' });
      const data = await body(req);
      if (data.consentAccepted !== true || data.consentVersion !== CONSENT_VERSION) return send(res, 400, { error: 'يجب قراءة الشروط والموافقة عليها قبل المتابعة.' });
      const consentAcceptedAt = new Date().toISOString();
      const username = String(data.username || '').trim(); const password = String(data.password || '');
      if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(username)) return send(res, 400, { error: 'اسم المستخدم يجب أن يكون 3–32 حرفاً أو رقماً.' });
      if (password.length < 10 || password.length > 128) return send(res, 400, { error: 'كلمة المرور يجب أن تكون بين 10 و128 حرفاً.' });
      const users = await loadUsers();
      if (url.pathname === '/api/register') {
        if (users.some(u => u.username.toLowerCase() === username.toLowerCase())) return send(res, 409, { error: 'اسم المستخدم مستخدم بالفعل.' });
        users.push({ username, passwordHash: await hashPassword(password), createdAt: new Date().toISOString(), lastLoginAt: new Date().toISOString(), consentAcceptedAt, consentVersion: CONSENT_VERSION });
        await saveUsers(users); setSession(res, username);
        return send(res, 201, { ok: true, username });
      }
      const user = users.find(u => u.username.toLowerCase() === username.toLowerCase());
      if (!user || !(await verifyPassword(password, user.passwordHash))) return send(res, 401, { error: 'اسم المستخدم أو كلمة المرور غير صحيحة.' });
      user.lastLoginAt = new Date().toISOString(); user.consentAcceptedAt = consentAcceptedAt; user.consentVersion = CONSENT_VERSION; await saveUsers(users); setSession(res, user.username);
      return send(res, 200, { ok: true, username: user.username });
    }
    if (req.method === 'POST' && url.pathname === '/api/logout') { clearSession(res); return send(res, 200, { ok: true }); }
    if (req.method === 'POST' && url.pathname === '/api/admin/login') {
      if (!ADMIN_PASSWORD || !SESSION_SECRET) return send(res, 503, { error: 'إعداد المدير غير مكتمل. راجع ملف README.' });
      const data = await body(req);
      const supplied = Buffer.from(String(data.password || ''));
      const expected = Buffer.from(ADMIN_PASSWORD);
      if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) return send(res, 401, { error: 'كلمة مرور المدير غير صحيحة.' });
      setSession(res, 'admin', true); return send(res, 200, { ok: true });
    }
    if (req.method === 'GET' && url.pathname === '/api/admin/users') {
      const session = getSession(req);
      if (!session?.admin) return send(res, 403, { error: 'غير مصرح.' });
      const users = await loadUsers();
      return send(res, 200, { users: users.map(({ username, createdAt, lastLoginAt, consentAcceptedAt, consentVersion }) => ({ username, createdAt, lastLoginAt, consentAcceptedAt, consentVersion })) });
    }
    return send(res, 404, { error: 'غير موجود.' });
  } catch (error) {
    const status = error.message === 'Request too large' ? 413 : 400;
    return send(res, status, { error: status === 413 ? 'الطلب كبير جداً.' : 'تعذر معالجة الطلب.' });
  }
});

if (process.env.NODE_ENV === 'production' && (!ADMIN_PASSWORD || !SESSION_SECRET)) {
  console.error('Production requires ADMIN_PASSWORD and SESSION_SECRET environment variables.'); process.exit(1);
}
server.listen(PORT, () => console.log(`Mono Login running at http://localhost:${PORT}`));
