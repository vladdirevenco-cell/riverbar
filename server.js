const http = require('node:http');
const fs = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');

const ROOT = __dirname;
const DATA_DIR = process.env.RIVER_DATA_DIR || ROOT;
const DATA_FILE = path.join(DATA_DIR, 'river-menu-data.json');
const SEED_FILE = path.join(ROOT, 'river-menu-data.json');
const PHOTO_DIR = process.env.RIVER_PHOTO_DIR || path.join(DATA_DIR, 'uploads');
const PORT = Number(process.env.PORT || 8080);
const HOST = process.env.HOST || '0.0.0.0';
const PASSWORD_SALT = Buffer.from('084ca5cd8ac40d5c1c5d1445230665a4', 'hex');
const PASSWORD_HASH = Buffer.from('ab3286cda7ef76027390df6c9e32205a8dee2ab959a28846b379c1b20e0683db', 'hex');
const sessions = new Map();
const attempts = new Map();

function send(res, status, value, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
  res.end(JSON.stringify(value));
}
function getCookies(req) {
  const result = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const [key, ...rest] = part.trim().split('=');
    if (key) result[key] = decodeURIComponent(rest.join('='));
  }
  return result;
}
function getSession(req) {
  const id = getCookies(req).river_session;
  const expires = id && sessions.get(id);
  if (!expires || expires < Date.now()) { if (id) sessions.delete(id); return null; }
  return id;
}
function checkOrigin(req) {
  const proto = String(req.headers['x-forwarded-proto'] || 'http').split(',')[0].trim();
  return req.headers.origin === `${proto}://${req.headers.host}`;
}
async function bodyJson(req, max = 18 * 1024 * 1024) {
  let raw = '', size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > max) throw Object.assign(new Error('Request too large'), { status: 413 });
    raw += chunk.toString('utf8');
  }
  return JSON.parse(raw || '{}');
}
async function readMenu() {
  try { return JSON.parse(await fs.readFile(DATA_FILE, 'utf8')); }
  catch (error) {
    if (error.code !== 'ENOENT') throw error;
    const seed = await fs.readFile(SEED_FILE, 'utf8');
    await fs.mkdir(DATA_DIR, { recursive: true });
    await writeAtomic(DATA_FILE, seed);
    return JSON.parse(seed);
  }
}
async function writeAtomic(file, contents) {
  const temp = `${file}.${process.pid}.tmp`;
  await fs.writeFile(temp, contents, { mode: 0o600 });
  await fs.rename(temp, file);
}
async function writeMenu(menu) {
  await fs.mkdir(DATA_DIR, { recursive: true });
  let previous = { items: [] };
  try { previous = JSON.parse(await fs.readFile(DATA_FILE, 'utf8')); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  await writeAtomic(DATA_FILE, JSON.stringify(menu, null, 2));
  const kept = new Set(menu.items.map(item => item.photo).filter(Boolean));
  const obsolete = new Set((previous.items || []).map(item => item.photo).filter(photo => photo && /^\/uploads\/[a-f0-9-]+\.jpg$/.test(photo) && !kept.has(photo)));
  await Promise.all([...obsolete].map(photo => fs.unlink(path.join(PHOTO_DIR, path.basename(photo))).catch(error => { if (error.code !== 'ENOENT') throw error; })));
}
function validMenu(data) {
  return data && Array.isArray(data.items) && Array.isArray(data.categories) && Array.isArray(data.offers)
    && data.items.length <= 500 && data.categories.length <= 100 && data.offers.length <= 100
    && data.items.every(item => !item.photo || (typeof item.photo === 'string' && /^\/uploads\/[a-f0-9-]+\.jpg$/.test(item.photo)));
}
function staticFile(res, filename, contentType) {
  fs.readFile(path.join(ROOT, filename)).then(body => {
    res.writeHead(200, { 'Content-Type': contentType, 'Cache-Control': 'no-cache', 'X-Content-Type-Options': 'nosniff' });
    res.end(body);
  }).catch(() => { res.writeHead(404); res.end('Not found'); });
}

http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  try {
    if (url.pathname === '/api/menu' && req.method === 'GET') return send(res, 200, await readMenu());
    if (['/api/login', '/api/logout', '/api/menu', '/api/photos'].includes(url.pathname) && !checkOrigin(req)) return send(res, 403, { error: 'Invalid origin' });

    if (url.pathname === '/api/login' && req.method === 'POST') {
      const ip = req.socket.remoteAddress || 'unknown';
      const state = attempts.get(ip) || { count: 0, blockedUntil: 0 };
      if (state.blockedUntil > Date.now()) return send(res, 429, { error: 'Too many attempts' });
      const body = await bodyJson(req, 2048);
      const candidate = crypto.pbkdf2Sync(String(body.password || ''), PASSWORD_SALT, 310000, 32, 'sha256');
      if (!crypto.timingSafeEqual(candidate, PASSWORD_HASH)) {
        state.count += 1;
        if (state.count >= 8) { state.count = 0; state.blockedUntil = Date.now() + 15 * 60 * 1000; }
        attempts.set(ip, state);
        return send(res, 401, { error: 'Invalid password' });
      }
      attempts.delete(ip);
      const id = crypto.randomBytes(32).toString('base64url');
      sessions.set(id, Date.now() + 8 * 60 * 60 * 1000);
      const secure = process.env.COOKIE_SECURE === '1' ? '; Secure' : '';
      return send(res, 200, { ok: true }, { 'Set-Cookie': `river_session=${id}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${secure}` });
    }
    if (url.pathname === '/api/logout' && req.method === 'POST') {
      const id = getSession(req); if (id) sessions.delete(id);
      return send(res, 200, { ok: true }, { 'Set-Cookie': 'river_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' });
    }
    if (url.pathname === '/api/photos' && req.method === 'POST') {
      if (!getSession(req)) return send(res, 401, { error: 'Sign in required' });
      const body = await bodyJson(req, 7 * 1024 * 1024);
      const match = /^data:image\/jpeg;base64,([A-Za-z0-9+/]+={0,2})$/.exec(String(body.image || ''));
      if (!match) return send(res, 400, { error: 'Only JPEG images are accepted' });
      const image = Buffer.from(match[1], 'base64');
      if (image.length < 4 || image.length > 5 * 1024 * 1024 || image[0] !== 0xff || image[1] !== 0xd8 || image[2] !== 0xff) {
        return send(res, 400, { error: 'Invalid image or image exceeds 5 MB' });
      }
      await fs.mkdir(PHOTO_DIR, { recursive: true });
      const filename = `${crypto.randomUUID()}.jpg`;
      await fs.writeFile(path.join(PHOTO_DIR, filename), image, { flag: 'wx', mode: 0o644 });
      return send(res, 201, { photo: `/uploads/${filename}` });
    }
    if (url.pathname === '/api/menu' && req.method === 'PUT') {
      if (!getSession(req)) return send(res, 401, { error: 'Sign in required' });
      const menu = await bodyJson(req);
      if (!validMenu(menu)) return send(res, 400, { error: 'Invalid menu data' });
      await writeMenu(menu);
      return send(res, 200, { ok: true });
    }
    const photoMatch = /^\/uploads\/([a-f0-9-]+\.jpg)$/.exec(url.pathname);
    if (photoMatch && req.method === 'GET') {
      const filename = photoMatch[1];
      const body = await fs.readFile(path.join(PHOTO_DIR, filename));
      res.writeHead(200, { 'Content-Type': 'image/jpeg', 'Cache-Control': 'public, max-age=31536000, immutable', 'X-Content-Type-Options': 'nosniff' });
      return res.end(body);
    }
    if (url.pathname === '/' || url.pathname === '/bar-menu.html') return staticFile(res, 'bar-menu.html', 'text/html; charset=utf-8');
    if (url.pathname === '/river-logo.jpg') return staticFile(res, 'river-logo.jpg', 'image/jpeg');
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, { error: 'Method not allowed' });
    res.writeHead(404); res.end('Not found');
  } catch (error) {
    send(res, error.status || (error.code === 'ENOENT' ? 404 : 500), { error: error.status ? error.message : 'Request failed' });
  }
}).listen(PORT, HOST, () => console.log(`RIVER menu listening on ${HOST}:${PORT}`));
