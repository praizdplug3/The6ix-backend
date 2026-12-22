'use strict';
/* THE 6IX backend: server + database + API + auth + business logic + file storage.
   Zero dependencies. Requires Node.js 22.13 or newer. Start with:  node server.js  */
const http = require('node:http'), fs = require('node:fs'), path = require('node:path'), crypto = require('node:crypto');
const { promisify } = require('node:util');
const { DatabaseSync } = require('node:sqlite');
const scrypt = promisify(crypto.scrypt);

/* ---------- config ---------- */
const env = process.env, PORT = Number(env.PORT) || 3000;
const ROOT = __dirname, BASE = env.DATA_DIR || ROOT, DATA = path.join(BASE, 'data'), UP = path.join(BASE, 'uploads'), PUB = path.join(ROOT, 'public'), SEED = path.join(ROOT, 'seed');
const CURRENCY = env.CURRENCY || '₦';
const DELIVERY_FEE = Number(env.DELIVERY_FEE ?? 2000);          // flat delivery fee
const FREE_OVER = Number(env.FREE_DELIVERY_OVER ?? 50000);     // free delivery from this subtotal (0 = never free)
const STATUSES = ['pending', 'confirmed', 'shipped', 'delivered', 'cancelled'];
[DATA, UP].forEach(d => fs.mkdirSync(d, { recursive: true }));
const secretFile = path.join(DATA, 'secret.key');
if (!env.SECRET && !fs.existsSync(secretFile)) fs.writeFileSync(secretFile, crypto.randomBytes(32).toString('hex'), { mode: 0o600 });
const SECRET = env.SECRET || fs.readFileSync(secretFile, 'utf8');

/* ---------- database ---------- */
const db = new DatabaseSync(path.join(DATA, 'the6ix.db'));
db.exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL, hash TEXT NOT NULL, salt TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'customer', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', price INTEGER NOT NULL CHECK(price>=0), images TEXT NOT NULL DEFAULT '[]', active INTEGER NOT NULL DEFAULT 1, sort INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS stock(product_id INTEGER NOT NULL REFERENCES products(id) ON DELETE CASCADE, size TEXT NOT NULL, qty INTEGER NOT NULL DEFAULT 0 CHECK(qty>=0), PRIMARY KEY(product_id,size));
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL, user_id INTEGER REFERENCES users(id), name TEXT NOT NULL, phone TEXT NOT NULL, address TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', subtotal INTEGER NOT NULL, delivery INTEGER NOT NULL, total INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS order_items(id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE, product_id INTEGER, name TEXT NOT NULL, size TEXT NOT NULL, qty INTEGER NOT NULL, price INTEGER NOT NULL);`);
function tx(fn) { db.exec('BEGIN IMMEDIATE'); try { const r = fn(); db.exec('COMMIT'); return r; } catch (e) { db.exec('ROLLBACK'); throw e; } }

/* ---------- helpers ---------- */
class HttpError extends Error { constructor(status, message) { super(message); this.status = status; } }
const clean = (v, max, optional) => { const s = typeof v === 'string' ? v.trim().replace(/[\u0000-\u001f\u007f]/g, ' ') : ''; if (!s && !optional) return ''; return s.slice(0, max); };
const digits = s => String(s || '').replace(/\D/g, '');
const randCode = n => Array.from({ length: n }, () => 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'[crypto.randomInt(32)]).join('');
const slugify = s => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'item';
const hits = new Map();
function limit(key, max, ms) { const now = Date.now(), a = (hits.get(key) || []).filter(t => now - t < ms); a.push(now); hits.set(key, a); if (a.length > max) throw new HttpError(429, 'Too many attempts. Please try again in a minute.'); }
setInterval(() => { const now = Date.now(); for (const [k, a] of hits) if (!a.some(t => now - t < 600000)) hits.delete(k); }, 300000).unref();

/* ---------- authentication ---------- */
const hmac = p => crypto.createHmac('sha256', SECRET).update(p).digest('base64url');
const signToken = u => { const p = Buffer.from(JSON.stringify({ uid: u.id, exp: Date.now() + 30 * 864e5 })).toString('base64url'); return p + '.' + hmac(p); };
function userFrom(req) {
  const h = req.headers.authorization || ''; if (!h.startsWith('Bearer ')) return null;
  const [p, s] = h.slice(7).split('.'); if (!p || !s) return null;
  const e = hmac(p); if (e.length !== s.length || !crypto.timingSafeEqual(Buffer.from(e), Buffer.from(s))) return null;
  let d; try { d = JSON.parse(Buffer.from(p, 'base64url')); } catch { return null; }
  if (!d.exp || d.exp < Date.now()) return null;
  return db.prepare('SELECT id,email,name,role FROM users WHERE id=?').get(d.uid) || null;
}
const hashPw = async (pw, salt) => (await scrypt(pw, salt, 64)).toString('hex');
async function createUser(name, email, pw, role) {
  const salt = crypto.randomBytes(16).toString('hex');
  const r = db.prepare('INSERT INTO users(email,name,hash,salt,role) VALUES(?,?,?,?,?)').run(email, name, await hashPw(pw, salt), salt, role);
  return { id: Number(r.lastInsertRowid), email, name, role };
}
const need = (c, role) => { if (!c.user) throw new HttpError(401, 'Please log in'); if (role && c.user.role !== role) throw new HttpError(403, 'Not allowed'); return c.user; };

/* ---------- products & stock ---------- */
const sizesOf = id => db.prepare('SELECT size,qty FROM stock WHERE product_id=? ORDER BY rowid').all(id);
const shape = r => ({ id: r.id, slug: r.slug, name: r.name, description: r.description, price: r.price, active: !!r.active, images: JSON.parse(r.images).map(f => '/uploads/' + f), sizes: sizesOf(r.id) });
const fileOf = u => path.basename(String(u)).replace(/[^\w.\-]/g, '');
function setStock(pid, stock) {
  if (!stock || typeof stock !== 'object') return;
  const keep = Object.keys(stock).map(s => clean(s, 10)).filter(Boolean);
  db.prepare(`DELETE FROM stock WHERE product_id=? AND size NOT IN (${keep.map(() => '?').join(',') || "''"})`).run(pid, ...keep);
  for (const s of keep) { const q = Math.max(0, Math.min(100000, parseInt(stock[s], 10) || 0)); db.prepare('INSERT INTO stock(product_id,size,qty) VALUES(?,?,?) ON CONFLICT(product_id,size) DO UPDATE SET qty=excluded.qty').run(pid, s, q); }
}
function saveProduct(b, id) {
  const cur = id ? db.prepare('SELECT * FROM products WHERE id=?').get(id) : null;
  if (id && !cur) throw new HttpError(404, 'Product not found');
  const name = b.name !== undefined ? clean(b.name, 80) : cur?.name;
  const price = b.price !== undefined ? Number(b.price) : cur?.price;
  if (!name) throw new HttpError(400, 'Name is required');
  if (!Number.isInteger(price) || price < 0) throw new HttpError(400, 'Price must be a whole number');
  const description = b.description !== undefined ? clean(b.description, 600, true) : cur?.description || '';
  const images = JSON.stringify(Array.isArray(b.images) ? b.images.slice(0, 8).map(fileOf).filter(Boolean) : JSON.parse(cur?.images || '[]'));
  const active = b.active !== undefined ? (b.active ? 1 : 0) : cur?.active ?? 1;
  return tx(() => {
    if (!id) {
      let slug = slugify(name); while (db.prepare('SELECT 1 FROM products WHERE slug=?').get(slug)) slug += '-' + randCode(2).toLowerCase();
      const sort = db.prepare('SELECT COALESCE(MAX(sort),0)+1 AS n FROM products').get().n;
      id = Number(db.prepare('INSERT INTO products(slug,name,description,price,images,active,sort) VALUES(?,?,?,?,?,?,?)').run(slug, name, description, price, images, active, sort).lastInsertRowid);
    } else db.prepare('UPDATE products SET name=?,description=?,price=?,images=?,active=? WHERE id=?').run(name, description, price, images, active, id);
    setStock(id, b.stock);
    return shape(db.prepare('SELECT * FROM products WHERE id=?').get(id));
  });
}

/* ---------- business logic: placing an order ---------- */
function placeOrder(b, userId) {
  const name = clean(b.name, 80), phone = clean(b.phone, 20), address = clean(b.address, 300), note = clean(b.note, 200, true);
  if (!name || !address) throw new HttpError(400, 'Name and delivery address are required');
  if (digits(phone).length < 7 || digits(phone).length > 15) throw new HttpError(400, 'Enter a valid phone number');
  if (!Array.isArray(b.items) || !b.items.length || b.items.length > 20) throw new HttpError(400, 'Your bag is empty');
  const merged = new Map();
  for (const it of b.items) {
    const pid = Number(it?.productId), size = clean(it?.size, 10), qty = Number(it?.qty);
    if (!Number.isInteger(pid) || !size || !Number.isInteger(qty) || qty < 1 || qty > 10) throw new HttpError(400, 'Invalid item in your bag');
    const k = pid + '|' + size; merged.set(k, { pid, size, qty: (merged.get(k)?.qty || 0) + qty });
  }
  return tx(() => {
    let subtotal = 0; const lines = [];
    for (const { pid, size, qty } of merged.values()) {
      const p = db.prepare('SELECT * FROM products WHERE id=? AND active=1').get(pid);
      if (!p) throw new HttpError(409, 'An item in your bag is no longer available');
      const st = db.prepare('SELECT qty FROM stock WHERE product_id=? AND size=?').get(pid, size);
      if (!st) throw new HttpError(409, `${p.name} is not available in size ${size}`);
      if (st.qty < qty) throw new HttpError(409, st.qty === 0 ? `${p.name} (${size}) is sold out` : `Only ${st.qty} left of ${p.name} (${size})`);
      if (db.prepare('UPDATE stock SET qty=qty-? WHERE product_id=? AND size=? AND qty>=?').run(qty, pid, size, qty).changes !== 1) throw new HttpError(409, `${p.name} (${size}) just sold out`);
      subtotal += p.price * qty; lines.push({ pid, name: p.name, size, qty, price: p.price });
    }
    const delivery = FREE_OVER > 0 && subtotal >= FREE_OVER ? 0 : DELIVERY_FEE, total = subtotal + delivery;
    let code; do { code = '6IX-' + randCode(6); } while (db.prepare('SELECT 1 FROM orders WHERE code=?').get(code));
    const oid = Number(db.prepare('INSERT INTO orders(code,user_id,name,phone,address,note,subtotal,delivery,total) VALUES(?,?,?,?,?,?,?,?,?)').run(code, userId || null, name, phone, address, note, subtotal, delivery, total).lastInsertRowid);
    const ins = db.prepare('INSERT INTO order_items(order_id,product_id,name,size,qty,price) VALUES(?,?,?,?,?,?)');
    lines.forEach(l => ins.run(oid, l.pid, l.name, l.size, l.qty, l.price));
    return { code, status: 'pending', subtotal, delivery, total, items: lines.map(l => ({ name: l.name, size: l.size, qty: l.qty, price: l.price })) };
  });
}
const withItems = o => ({ ...o, items: db.prepare('SELECT name,size,qty,price FROM order_items WHERE order_id=?').all(o.id) });

/* ---------- API routes ---------- */
const routes = [];
const route = (m, p, h) => routes.push({ m, re: new RegExp('^' + p.replace(/:(\w+)/g, '(?<$1>[^/]+)') + '$'), h });
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,}$/;

route('GET', '/api/health', () => ({ ok: true, app: 'the6ix' }));
route('GET', '/api/config', () => ({ currency: CURRENCY, deliveryFee: DELIVERY_FEE, freeOver: FREE_OVER }));
route('GET', '/api/products', () => db.prepare('SELECT * FROM products WHERE active=1 ORDER BY sort,id').all().map(shape));

route('POST', '/api/auth/signup', async c => {
  limit('auth:' + c.ip, 10, 60000);
  const b = await c.json(), name = clean(b.name, 60), email = clean(b.email, 254).toLowerCase(), pw = typeof b.password === 'string' ? b.password : '';
  if (!name) throw new HttpError(400, 'Please enter your name');
  if (!EMAIL.test(email)) throw new HttpError(400, 'Enter a valid email address');
  if (pw.length < 8 || pw.length > 200) throw new HttpError(400, 'Password must be at least 8 characters');
  if (db.prepare('SELECT 1 FROM users WHERE email=?').get(email)) throw new HttpError(409, 'An account with this email already exists');
  const user = await createUser(name, email, pw, 'customer'); return { status: 201, body: { token: signToken(user), user } };
});
route('POST', '/api/auth/login', async c => {
  limit('auth:' + c.ip, 10, 60000);
  const b = await c.json(), email = clean(b.email, 254).toLowerCase(), pw = typeof b.password === 'string' ? b.password : '';
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  const ok = u && crypto.timingSafeEqual(Buffer.from(await hashPw(pw, u.salt)), Buffer.from(u.hash));
  if (!ok) throw new HttpError(401, 'Wrong email or password');
  const user = { id: u.id, email: u.email, name: u.name, role: u.role }; return { token: signToken(user), user };
});
route('GET', '/api/auth/me', c => ({ user: need(c) }));

route('POST', '/api/orders', async c => { limit('order:' + c.ip, 15, 60000); return { status: 201, body: placeOrder(await c.json(), c.user?.id) }; });
route('GET', '/api/orders/mine', c => db.prepare('SELECT * FROM orders WHERE user_id=? ORDER BY id DESC LIMIT 50').all(need(c).id).map(withItems).map(({ id, user_id, ...o }) => o));
route('GET', '/api/orders/track', c => {
  limit('track:' + c.ip, 20, 60000);
  const o = db.prepare('SELECT * FROM orders WHERE code=?').get(clean(c.q.get('code') || '', 20).toUpperCase());
  const p = digits(c.q.get('phone')); if (!o || !p || digits(o.phone).slice(-7) !== p.slice(-7)) throw new HttpError(404, 'No order found for that code and phone number');
  const { id, user_id, address, phone, ...rest } = withItems(o); return rest;
});

route('GET', '/api/admin/stats', c => {
  need(c, 'admin');
  return {
    revenue: db.prepare("SELECT COALESCE(SUM(total),0) AS n FROM orders WHERE status!='cancelled'").get().n,
    byStatus: db.prepare('SELECT status,COUNT(*) AS n FROM orders GROUP BY status').all(),
    lowStock: db.prepare('SELECT p.name,s.size,s.qty FROM stock s JOIN products p ON p.id=s.product_id WHERE p.active=1 AND s.qty<=3 ORDER BY s.qty,p.name').all()
  };
});
route('GET', '/api/admin/orders', c => {
  need(c, 'admin'); const st = c.q.get('status');
  return (st ? db.prepare('SELECT * FROM orders WHERE status=? ORDER BY id DESC LIMIT 200').all(st) : db.prepare('SELECT * FROM orders ORDER BY id DESC LIMIT 200').all()).map(withItems);
});
route('PATCH', '/api/admin/orders/:id', async c => {
  need(c, 'admin'); const status = (await c.json()).status;
  if (!STATUSES.includes(status)) throw new HttpError(400, 'Invalid status');
  return tx(() => {
    const o = db.prepare('SELECT * FROM orders WHERE id=?').get(Number(c.params.id)); if (!o) throw new HttpError(404, 'Order not found');
    if (o.status === 'cancelled') throw new HttpError(409, 'A cancelled order cannot be changed');
    if (status === 'cancelled') for (const i of db.prepare('SELECT * FROM order_items WHERE order_id=?').all(o.id)) db.prepare('UPDATE stock SET qty=qty+? WHERE product_id=? AND size=?').run(i.qty, i.product_id, i.size);
    db.prepare('UPDATE orders SET status=? WHERE id=?').run(status, o.id); return { code: o.code, status };
  });
});
route('GET', '/api/admin/products', c => { need(c, 'admin'); return db.prepare('SELECT * FROM products ORDER BY sort,id').all().map(shape); });
route('POST', '/api/admin/products', async c => { need(c, 'admin'); return { status: 201, body: saveProduct(await c.json(), null) }; });
route('PUT', '/api/admin/products/:id', async c => { need(c, 'admin'); return saveProduct(await c.json(), Number(c.params.id)); });
route('DELETE', '/api/admin/products/:id', c => { need(c, 'admin'); db.prepare('UPDATE products SET active=0 WHERE id=?').run(Number(c.params.id)); return { ok: true }; });

/* file storage: raw upload, type checked by header AND file signature */
const MAGIC = {
  'image/jpeg': b => b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff, 'image/png': b => b.subarray(0, 4).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47])),
  'image/gif': b => b.subarray(0, 4).toString() === 'GIF8', 'image/webp': b => b.subarray(0, 4).toString() === 'RIFF' && b.subarray(8, 12).toString() === 'WEBP',
  'video/mp4': b => b.subarray(4, 8).toString() === 'ftyp', 'video/webm': b => b.subarray(0, 4).equals(Buffer.from([0x1a, 0x45, 0xdf, 0xa3]))
};
const EXT = { 'image/jpeg': '.jpg', 'image/png': '.png', 'image/gif': '.gif', 'image/webp': '.webp', 'video/mp4': '.mp4', 'video/webm': '.webm' };
route('POST', '/api/admin/upload', async c => {
  need(c, 'admin'); const type = (c.req.headers['content-type'] || '').split(';')[0].trim();
  if (!EXT[type]) throw new HttpError(415, 'Only JPG, PNG, WEBP, GIF, MP4 or WEBM files are allowed');
  const buf = await c.raw(type.startsWith('video') ? 40e6 : 8e6);
  if (!buf.length || !MAGIC[type](buf)) throw new HttpError(400, 'The file content does not match its type');
  const file = crypto.randomBytes(12).toString('hex') + EXT[type]; fs.writeFileSync(path.join(UP, file), buf);
  return { status: 201, body: { file, url: '/uploads/' + file } };
});

/* ---------- HTTP server ---------- */
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.jpg': 'image/jpeg', '.png': 'image/png', '.gif': 'image/gif', '.webp': 'image/webp', '.svg': 'image/svg+xml', '.mp4': 'video/mp4', '.webm': 'video/webm', '.ico': 'image/x-icon' };
function readRaw(req, limitBytes) {
  return new Promise((ok, no) => {
    const chunks = []; let n = 0;
    req.on('data', d => { n += d.length; if (n > limitBytes) { no(new HttpError(413, 'File or request is too large')); req.destroy(); } else chunks.push(d); });
    req.on('end', () => ok(Buffer.concat(chunks))); req.on('error', no);
  });
}
function serve(res, base, rel) {
  const fp = path.resolve(base, '.' + path.sep + rel);
  if (fp !== base && !fp.startsWith(base + path.sep)) throw new HttpError(404, 'Not found');
  let st; try { st = fs.statSync(fp); } catch { throw new HttpError(404, 'Not found'); }
  if (!st.isFile()) throw new HttpError(404, 'Not found');
  const ext = path.extname(fp).toLowerCase(); if (!MIME[ext]) throw new HttpError(404, 'Not found');
  res.writeHead(200, { 'Content-Type': MIME[ext], 'Content-Length': st.size, 'Cache-Control': base === UP ? 'public, max-age=2592000, immutable' : 'no-cache' });
  fs.createReadStream(fp).pipe(res);
}
const send = (res, status, body) => { const s = JSON.stringify(body); res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(s); };

http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff'); res.setHeader('Referrer-Policy', 'same-origin'); res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Content-Security-Policy', "default-src 'self'; img-src 'self' data: blob:; media-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
  try {
    const url = new URL(req.url, 'http://x'); let pn; try { pn = decodeURIComponent(url.pathname); } catch { throw new HttpError(400, 'Bad request'); }
    if (pn.startsWith('/api/')) {
      const hit = routes.map(r => ({ r, m: r.m === req.method && r.re.exec(pn) })).find(x => x.m);
      if (!hit) { if (routes.some(r => r.re.test(pn))) throw new HttpError(405, 'Method not allowed'); throw new HttpError(404, 'Not found'); }
      const c = { req, q: url.searchParams, params: hit.m.groups || {}, user: userFrom(req), ip: (env.TRUST_PROXY && req.headers['x-forwarded-for']?.split(',')[0].trim()) || req.socket.remoteAddress,
        raw: n => readRaw(req, n), json: async () => { const b = await readRaw(req, 1e6); try { const j = JSON.parse(b.toString() || '{}'); if (!j || typeof j !== 'object') throw 0; return j; } catch { throw new HttpError(400, 'Invalid JSON'); } } };
      const out = await hit.r.h(c); return out && typeof out.status === 'number' && 'body' in out ? send(res, out.status, out.body) : send(res, 200, out);
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') throw new HttpError(405, 'Method not allowed');
    if (pn === '/' ) return serve(res, PUB, 'index.html');
    if (pn === '/admin') return serve(res, PUB, 'admin.html');
    if (pn.startsWith('/uploads/')) return serve(res, UP, pn.slice(9));
    return serve(res, PUB, pn.slice(1));
  } catch (e) {
    if (e instanceof HttpError) return send(res, e.status, { error: e.message });
    console.error(e); send(res, 500, { error: 'Something went wrong on our side' });
  }
}).listen(PORT, () => console.log(`THE 6IX is running on http://localhost:${PORT}   (admin: /admin)`));

/* ---------- first-run setup ---------- */
(async () => {
  if (!db.prepare('SELECT 1 FROM products LIMIT 1').get() && fs.existsSync(SEED)) {
    const items = [
      ['Oversized Tee', 11000, ['S', 'M', 'L', 'XL', 'XXL'], 'Heavyweight cotton. Dropped shoulders, relaxed boxy fit. Small mark on the chest, large print on the back.', ['tee_front', 'tee_back']],
      ['Crop Zip Shirt', 13500, ['S', 'M', 'L', 'XL'], 'Textured ribbed knit. Zip front, double flap pockets, cropped length.', ['shirt']],
      ['Wide Joggers', 15000, ['S', 'M', 'L', 'XL'], 'Wide-leg cut with drawstring waist and side stripes. Mark on the thigh.', ['joggers']],
      ['Hoodie Vest', 12000, ['S', 'M', 'L', 'XL'], 'Sleeveless hood with drawcord and a clean split hem.', ['hoodie']],
      ['Vest', 10000, ['S', 'M', 'L', 'XL'], 'Waffle-knit sleeveless top with a relaxed fit. Mark on the chest.', ['vest']]
    ];
    for (const [name, price, sizes, description, imgs] of items) {
      const images = imgs.map(i => { fs.copyFileSync(path.join(SEED, i + '.jpg'), path.join(UP, 'seed-' + i + '.jpg')); return 'seed-' + i + '.jpg'; });
      saveProduct({ name, price, description, images, stock: Object.fromEntries(sizes.map(s => [s, 20])) }, null);
    }
    console.log('Added the starter collection (5 products, 20 of each size).');
  }
  if (!db.prepare("SELECT 1 FROM users WHERE role='admin'").get()) {
    const email = (env.ADMIN_EMAIL || 'admin@the6ix.local').toLowerCase(), pw = env.ADMIN_PASSWORD || randCode(12);
    if (!db.prepare('SELECT 1 FROM users WHERE email=?').get(email)) await createUser('Admin', email, pw, 'admin');
    console.log(`\nAdmin account created\n  email:    ${email}\n  password: ${env.ADMIN_PASSWORD ? '(from ADMIN_PASSWORD)' : pw}\n  ${env.ADMIN_PASSWORD ? '' : 'Save this password now. It is shown only once.'}\n`);
  }
})();
