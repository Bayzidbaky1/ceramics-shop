const express = require('express');
const { pool, init } = require('./db');
const app = express();
// The restore file can be large, so this one route accepts a bigger body (the admin key is checked first).
app.use('/api/admin/restore', (q, r, n) => q.get('x-admin-key') === (process.env.ADMIN_KEY || 'admin') ? n() : r.status(401).json({ error: 'Wrong admin key' }), express.json({ limit: '30mb' }));
app.use(express.json({ limit: '2mb' }));
app.use(express.static('public'));

// A product is fragile when it is flagged, or when its category is a ceramic one
const FRAG = (t = '') => `(${t}fragile OR ${t}artisan ILIKE '%ceramic%')`;
const httpErr = (status, message) => Object.assign(new Error(message), { status });
const wrap = f => (q, r, n) => f(q, r, n).catch(n);
async function tx(fn) {
  const c = await pool.connect();
  try { await c.query('BEGIN'); const r = await fn(c); await c.query('COMMIT'); return r; }
  catch (e) { await c.query('ROLLBACK'); throw e; }
  finally { c.release(); }
}

// Expired holds go back into stock. Runs inside add/checkout, on a timer, and (throttled) on reads.
const releaseExpired = c => c.query(`
  WITH e AS (DELETE FROM holds WHERE expires_at < now() RETURNING product_id)
  UPDATE products p SET stock = p.stock + s.n
  FROM (SELECT product_id, count(*)::int n FROM e GROUP BY 1) s WHERE p.id = s.product_id`);
let last = 0;
const sweep = async () => { if (Date.now() - last < 5000) return; last = Date.now(); await tx(releaseExpired); };

const admin = (q, r, n) => q.get('x-admin-key') === (process.env.ADMIN_KEY || 'admin') ? n() : r.status(401).json({ error: 'Wrong admin key' });

const A = require('./auth');
app.set('trust proxy', 1);
app.use(wrap(async (q, r, n) => {
  const t = A.cookies(q).sid;
  q.user = null;
  if (t) q.user = (await pool.query('SELECT u.id, u.name, u.email FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = $1 AND s.expires_at > now()', [A.sha(t)])).rows[0] || null;
  n();
}));
const needUser = (q, r, n) => q.user ? n() : r.status(401).json({ error: 'Please sign in' });
// A signed-in shopper's cart is called u-<id>. Nobody else may open it.
app.param('cart', (q, r, n, v) => (v.startsWith('u-') && !(q.user && v === 'u-' + q.user.id)) ? r.status(403).json({ error: 'Please sign in to use this cart' }) : n());

async function startSession(q, r, userId, guestCart) {
  const t = require('crypto').randomBytes(32).toString('hex');
  await pool.query(`INSERT INTO sessions(token_hash, user_id, expires_at) VALUES ($1, $2, now() + interval '14 days')`, [A.sha(t), userId]);
  const secure = q.secure || q.get('x-forwarded-proto') === 'https';
  r.setHeader('Set-Cookie', `sid=${t}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${14 * 86400}${secure ? '; Secure' : ''}`);
  // Items added as a guest move into the account's cart
  if (typeof guestCart === 'string' && guestCart && !guestCart.startsWith('u-'))
    await pool.query('UPDATE holds SET cart_id = $1 WHERE cart_id = $2 AND expires_at > now()', ['u-' + userId, guestCart]);
}

app.post('/api/auth/signup', wrap(async (q, r) => {
  const name = String(q.body.name || '').trim().slice(0, 80), email = String(q.body.email || '').trim().toLowerCase().slice(0, 120), pw = String(q.body.password || '');
  if (!name || !/^\S+@\S+\.\S+$/.test(email)) throw httpErr(400, 'Enter your name and a valid email');
  if (pw.length < 8 || pw.length > 200) throw httpErr(400, 'Your password must be 8 to 200 characters');
  let u;
  try { u = (await pool.query('INSERT INTO users(name, email, password_hash) VALUES ($1, $2, $3) RETURNING id, name, email', [name, email, await A.hashPw(pw)])).rows[0]; }
  catch (e) { if (e.code === '23505') throw httpErr(409, 'An account with this email already exists'); throw e; }
  await startSession(q, r, u.id, q.body.cartId);
  r.json({ user: u });
}));

app.post('/api/auth/login', wrap(async (q, r) => {
  const email = String(q.body.email || '').trim().toLowerCase().slice(0, 120), pw = String(q.body.password || '').slice(0, 200), key = q.ip + '|' + email;
  if (A.limited(key)) throw httpErr(429, 'Too many attempts. Please try again in 15 minutes.');
  const u = (await pool.query('SELECT id, name, email, password_hash FROM users WHERE email = $1', [email])).rows[0];
  const ok = u ? await A.checkPw(pw, u.password_hash) : (await A.checkPw(pw, '00:00'), false);
  if (!ok) { A.fail(key); throw httpErr(401, 'Wrong email or password'); }
  await startSession(q, r, u.id, q.body.cartId);
  r.json({ user: { id: u.id, name: u.name, email: u.email } });
}));

app.post('/api/auth/logout', wrap(async (q, r) => {
  const t = A.cookies(q).sid;
  if (t) await pool.query('DELETE FROM sessions WHERE token_hash = $1', [A.sha(t)]);
  r.setHeader('Set-Cookie', 'sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
  r.json({ ok: true });
}));

app.get('/api/auth/me', (q, r) => r.json({ user: q.user }));

app.get('/api/me/orders', needUser, wrap(async (q, r) => {
  const o = (await pool.query('SELECT id, status, total_cents, created_at, payment_method, payment_status, card_brand, card_last4, delivery_method FROM orders WHERE user_id = $1 ORDER BY id DESC', [q.user.id])).rows;
  const it = o.length ? (await pool.query('SELECT oi.order_id, p.name, oi.qty, oi.price_cents FROM order_items oi JOIN products p ON p.id = oi.product_id WHERE oi.order_id = ANY($1)', [o.map(x => x.id)])).rows : [];
  r.json(o.map(x => ({ ...x, items: it.filter(i => i.order_id === x.id) })));
}));

app.get('/api/health', (q, r) => r.json({ ok: true }));

app.get('/api/drops', wrap(async (q, r) => {
  await sweep();
  const d = await pool.query('SELECT * FROM drops ORDER BY starts_at DESC');
  const p = await pool.query(`SELECT id, drop_id, name, artisan, price_cents, stock, ${FRAG()} AS fragile FROM products WHERE NOT EXISTS (SELECT 1 FROM categories c WHERE c.name = products.artisan AND c.hidden) ORDER BY id`);
  r.json(d.rows.map(x => ({ ...x, products: p.rows.filter(y => y.drop_id === x.id) })));
}));

// Reserve one unit for a cart. This single UPDATE is what makes overselling impossible: it only succeeds while stock is above 0.
async function addHold(c, cart, productId, allowHidden = false) {
  const u = await c.query(`UPDATE products SET stock = stock - 1
    WHERE id = $1 AND stock > 0 AND drop_id IN (SELECT id FROM drops WHERE starts_at <= now())
      AND ($2 OR NOT EXISTS (SELECT 1 FROM categories c WHERE c.name = products.artisan AND c.hidden))`, [productId, allowHidden]);
  if (!u.rowCount) throw httpErr(409, 'Sold out, or this drop has not opened yet');
  await c.query(`INSERT INTO holds(cart_id, product_id, expires_at) VALUES ($1, $2, now() + interval '10 minutes')`, [cart, productId]);
}

// Add one unit to a cart. Stock drops atomically, so two buyers can never get the last item.
app.post('/api/cart/:cart/add', wrap(async (q, r) => {
  const productId = q.body.productId;
  if (!Number.isInteger(productId)) throw httpErr(400, 'Invalid product');
  await tx(async c => { await releaseExpired(c); await addHold(c, q.params.cart, productId); });
  r.json({ ok: true });
}));

// Take units out of a cart: one at a time, or every unit of a product. The stock goes back on sale straight away.
app.post('/api/cart/:cart/remove', wrap(async (q, r) => {
  const productId = q.body.productId, count = q.body.all ? 1000 : 1;
  if (!Number.isInteger(productId)) throw httpErr(400, 'Invalid product');
  const removed = await tx(async c => {
    await releaseExpired(c);
    const d = await c.query(`DELETE FROM holds WHERE id IN (
      SELECT id FROM holds WHERE cart_id = $1 AND product_id = $2 AND expires_at > now() ORDER BY expires_at LIMIT $3 FOR UPDATE SKIP LOCKED) RETURNING id`, [q.params.cart, productId, count]);
    if (d.rowCount) await c.query('UPDATE products SET stock = stock + $1 WHERE id = $2', [d.rowCount, productId]);
    return d.rowCount;
  });
  r.json({ removed });
}));

app.get('/api/cart/:cart', wrap(async (q, r) => {
  await tx(releaseExpired);
  const x = await pool.query(`SELECT p.id product_id, p.name, p.price_cents, p.stock, ${FRAG('p.')} AS fragile, count(*)::int qty, min(h.expires_at) expires_at
    FROM holds h JOIN products p ON p.id = h.product_id WHERE h.cart_id = $1 GROUP BY p.id`, [q.params.cart]);
  r.json({ items: x.rows, total_cents: x.rows.reduce((s, i) => s + i.price_cents * i.qty, 0) });
}));

app.post('/api/checkout', wrap(async (q, r) => {
  const { cartId } = q.body;
  const name = q.user ? q.user.name : String(q.body.name || '').trim().slice(0, 80);
  const email = q.user ? q.user.email : String(q.body.email || '').trim().slice(0, 120);
  if (typeof cartId !== 'string' || !cartId || !name || !/^\S+@\S+$/.test(email)) throw httpErr(400, 'Enter your name and a valid email');
  if (cartId.startsWith('u-') && !(q.user && cartId === 'u-' + q.user.id)) throw httpErr(403, 'Please sign in to check out with this cart');
  const pay = A.parsePayment(q.body.payment);
  const orderId = await tx(async c => {
    await releaseExpired(c);
    // Taking the holds and deleting them is one step, so an expiring hold cannot be sold twice.
    const held = (await c.query('DELETE FROM holds WHERE cart_id = $1 AND expires_at > now() RETURNING product_id', [cartId])).rows;
    if (!held.length) throw httpErr(400, 'Your cart is empty or the hold has expired');
    const qty = {}; held.forEach(h => qty[h.product_id] = (qty[h.product_id] || 0) + 1);
    const prices = (await c.query(`SELECT id, price_cents, ${FRAG()} AS fragile FROM products WHERE id = ANY($1)`, [Object.keys(qty).map(Number)])).rows;
    // Extra care delivery can only be chosen when the cart holds a fragile (ceramic) item
    const delivery = prices.some(p => p.fragile) && q.body.delivery === 'extra_care' ? 'extra_care' : 'normal';
    const total = prices.reduce((s, p) => s + p.price_cents * qty[p.id], 0);
    const cu = (await c.query('INSERT INTO customers(name, email) VALUES ($1, $2) ON CONFLICT (email) DO UPDATE SET name = EXCLUDED.name RETURNING id', [name, email])).rows[0].id;
    const o = (await c.query('INSERT INTO orders(customer_id, total_cents, user_id, payment_method, payment_status, card_brand, card_last4, delivery_method) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id', [cu, total, q.user ? q.user.id : null, pay.method, pay.status, pay.brand, pay.last4, delivery])).rows[0].id;
    for (const p of prices) await c.query('INSERT INTO order_items(order_id, product_id, qty, price_cents) VALUES ($1, $2, $3, $4)', [o, p.id, qty[p.id], p.price_cents]);
    return o;
  });
  r.json({ orderId });
}));

app.get('/api/orders/:id', wrap(async (q, r) => {
  const id = +q.params.id;
  if (!Number.isInteger(id)) throw httpErr(404, 'Order not found');
  const o = (await pool.query('SELECT o.id, o.status, o.total_cents, o.user_id, o.payment_method, o.payment_status, o.card_brand, o.card_last4, o.delivery_method, o.created_at, c.name, c.email FROM orders o JOIN customers c ON c.id = o.customer_id WHERE o.id = $1', [id])).rows[0];
  if (!o || (o.user_id && (!q.user || q.user.id !== o.user_id))) throw httpErr(404, 'Order not found');
  delete o.user_id;
  o.email_hint = String(o.email).replace(/^(.).*(@.*)$/, '$1***$2'); delete o.email;
  o.items = (await pool.query('SELECT p.name, oi.qty, oi.price_cents FROM order_items oi JOIN products p ON p.id = oi.product_id WHERE oi.order_id = $1', [id])).rows;
  r.json(o);
}));

app.get('/api/admin/summary', admin, wrap(async (q, r) => {
  await sweep();
  const drops = await pool.query(`SELECT d.id, d.name, d.starts_at, COALESCE(SUM(oi.qty), 0)::int units, COALESCE(SUM(oi.qty * oi.price_cents), 0)::int revenue_cents
    FROM drops d LEFT JOIN products p ON p.drop_id = d.id LEFT JOIN order_items oi ON oi.product_id = p.id GROUP BY d.id ORDER BY d.starts_at DESC`);
  const products = await pool.query(`SELECT p.id, p.name, p.stock, p.price_cents, p.artisan AS category, ${FRAG('p.')} AS fragile, d.name AS drop, p.drop_id, COALESCE((SELECT SUM(qty) FROM order_items WHERE product_id = p.id), 0)::int AS sold, (SELECT count(*) FROM holds WHERE product_id = p.id AND expires_at > now())::int AS held FROM products p JOIN drops d ON d.id = p.drop_id ORDER BY d.starts_at DESC, p.id`);
  const orders = await pool.query(`SELECT o.id, o.status, o.total_cents, o.created_at, o.payment_status, o.delivery_method, c.email,
    (SELECT string_agg(DISTINCT d.name, ', ') FROM order_items oi JOIN products p ON p.id = oi.product_id JOIN drops d ON d.id = p.drop_id WHERE oi.order_id = o.id) AS drops,
    (SELECT string_agg(oi.qty || ' x ' || p.name, ', ') FROM order_items oi JOIN products p ON p.id = oi.product_id WHERE oi.order_id = o.id) AS items
    FROM orders o JOIN customers c ON c.id = o.customer_id ORDER BY o.id DESC LIMIT 30`);
  // Estimate only: monthly bill divided by drops per month. Set both on the server.
  const cost = (+process.env.MONTHLY_COST_USD || 86) / (+process.env.DROPS_PER_MONTH || 4);
  const categories = (await pool.query('SELECT n.name, count(p.id)::int AS products, COALESCE(bool_or(cc.hidden), false) AS hidden FROM (SELECT name FROM categories UNION SELECT artisan FROM products) n LEFT JOIN categories cc ON cc.name = n.name LEFT JOIN products p ON p.artisan = n.name GROUP BY n.name ORDER BY n.name')).rows;
  r.json({ drops: drops.rows, products: products.rows, categories, orders: orders.rows, cost_per_drop_cents: Math.round(cost * 100) });
}));

app.patch('/api/admin/products/:id', admin, wrap(async (q, r) => {
  const stock = q.body.stock;
  if (!Number.isInteger(stock) || stock < 0) throw httpErr(400, 'Stock must be 0 or more');
  await pool.query('UPDATE products SET stock = $1 WHERE id = $2', [stock, q.params.id]);
  r.json({ ok: true });
}));

app.patch('/api/admin/orders/:id', admin, wrap(async (q, r) => {
  if (!['confirmed', 'packed', 'shipped'].includes(q.body.status)) throw httpErr(400, 'Unknown status');
  await pool.query('UPDATE orders SET status = $1 WHERE id = $2', [q.body.status, q.params.id]);
  r.json({ ok: true });
}));

// Product photos added in the admin are stored in the database and served from /img/<name>.jpg
// (photos that ship with the site are found by express.static first).
const SLUG = "trim(both '-' from regexp_replace(lower(name), '[^a-z0-9]+', '-', 'g'))";
app.get('/img/:slug.jpg', wrap(async (q, r) => {
  const x = (await pool.query(`SELECT image, image_type FROM products WHERE image IS NOT NULL AND ${SLUG} = $1 LIMIT 1`, [q.params.slug])).rows[0];
  if (!x) return r.status(404).end();
  r.set({ 'Content-Type': x.image_type, 'Cache-Control': 'public, max-age=300', 'X-Content-Type-Options': 'nosniff' });
  r.send(x.image);
}));

app.post('/api/admin/drops', admin, wrap(async (q, r) => {
  const name = String(q.body.name || '').trim().slice(0, 80), t = new Date(q.body.starts_at);
  if (!name || isNaN(t)) throw httpErr(400, 'Enter a launch name and when it opens');
  try { r.json({ id: (await pool.query('INSERT INTO drops(name, starts_at) VALUES ($1, $2) RETURNING id', [name, t.toISOString()])).rows[0].id }); }
  catch (e) { if (e.code === '23505') throw httpErr(409, 'A launch with this name already exists'); throw e; }
}));

app.post('/api/admin/products', admin, wrap(async (q, r) => {
  const name = String(q.body.name || '').trim().slice(0, 100), category0 = catName(q.body.category);
  const price = Math.round(parseFloat(q.body.price) * 100), stock = Number(q.body.stock), dropId = Number(q.body.drop_id);
  if (!A.slugOf(name)) throw httpErr(400, 'Enter a product title with letters or numbers');
  if (!category0) throw httpErr(400, 'Enter a category');
  const category = (await catNames()).find(n => n.toLowerCase() === category0.toLowerCase()) || category0;
  if (!Number.isFinite(price) || price <= 0 || price > 10000000) throw httpErr(400, 'Enter a price above 0');
  if (!Number.isInteger(stock) || stock < 0 || stock > 100000) throw httpErr(400, 'Stock must be a whole number, 0 or more');
  if (!Number.isInteger(dropId)) throw httpErr(400, 'Choose a launch');
  const img = A.readImage(q.body.image);
  if ((await pool.query(`SELECT 1 FROM products WHERE ${SLUG} = $1`, [A.slugOf(name)])).rowCount) throw httpErr(409, 'A product with this title already exists');
  try {
    const x = await pool.query('INSERT INTO products(drop_id, name, artisan, price_cents, stock, image, image_type, fragile) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id', [dropId, name, category, price, stock, img.buf, img.type, q.body.fragile === true]);
    await pool.query('INSERT INTO categories(name) VALUES ($1) ON CONFLICT DO NOTHING', [category]);
    r.json({ id: x.rows[0].id });
  } catch (e) { if (e.code === '23503') throw httpErr(400, 'That launch does not exist'); throw e; }
}));

app.delete('/api/admin/products/:id', admin, wrap(async (q, r) => {
  const id = Number(q.params.id);
  if (!Number.isInteger(id)) throw httpErr(404, 'Product not found');
  try { await tx(async c => { await c.query('DELETE FROM holds WHERE product_id = $1', [id]); await c.query('DELETE FROM products WHERE id = $1', [id]); }); }
  catch (e) { if (e.code === '23503') throw httpErr(409, 'This product has orders, so it cannot be deleted. Set its stock to 0 instead.'); throw e; }
  r.json({ ok: true });
}));

// ---- shop assistant (live chat) ----
const Chat = require('./chat');
app.post('/api/chat', wrap(async (q, r) => {
  const text = String(q.body.message || '').trim().slice(0, 400);
  if (!text) throw httpErr(400, 'Type a message first');
  r.json(await Chat.respond(pool, text, q.body.history, q.ip));
}));

// ---- backup and restore (admin) ----
const { makeBackup, restoreBackup } = require('./backup');
app.get('/api/admin/backup', admin, wrap(async (q, r) => {
  const b = await makeBackup(pool);
  r.set({ 'Content-Disposition': `attachment; filename="fasco-backup-${new Date().toISOString().slice(0, 10)}.json"`, 'Cache-Control': 'no-store' });
  r.type('application/json').send(JSON.stringify(b));
}));
app.post('/api/admin/restore', admin, wrap(async (q, r) => r.json({ restored: await restoreBackup(pool, q.body) })));

// ---- categories (admin) ----
const catName = v => String(v || '').trim().replace(/\s+/g, ' ').slice(0, 60);
const catNames = async c => (await (c || pool).query('SELECT name FROM categories UNION SELECT artisan FROM products')).rows.map(x => x.name);

app.post('/api/admin/categories', admin, wrap(async (q, r) => {
  const name = catName(q.body.name);
  if (!name) throw httpErr(400, 'Enter a category name');
  if ((await catNames()).some(n => n.toLowerCase() === name.toLowerCase())) throw httpErr(409, 'This category already exists');
  await pool.query('INSERT INTO categories(name) VALUES ($1)', [name]);
  r.json({ ok: true });
}));

// Rename: products that use the old name move to the new one
app.patch('/api/admin/categories', admin, wrap(async (q, r) => {
  const from = String(q.body.from || ''), to = catName(q.body.to);
  if (!to) throw httpErr(400, 'Enter a category name');
  await tx(async c => {
    const all = await catNames(c);
    if (!all.includes(from)) throw httpErr(404, 'Category not found');
    if (all.some(n => n !== from && n.toLowerCase() === to.toLowerCase())) throw httpErr(409, 'Another category already has this name');
    await c.query('INSERT INTO categories(name, hidden) VALUES ($1, COALESCE((SELECT hidden FROM categories WHERE name = $2), false)) ON CONFLICT DO NOTHING', [to, from]);
    await c.query('UPDATE products SET artisan = $1 WHERE artisan = $2', [to, from]);
    if (to !== from) await c.query('DELETE FROM categories WHERE name = $1', [from]);
  });
  r.json({ ok: true });
}));

// Move a launch to another time, to rehearse a drop (for example "opens in 2 minutes")
app.patch('/api/admin/drops/:id', admin, wrap(async (q, r) => {
  const id = Number(q.params.id), t = new Date(q.body.starts_at);
  if (!Number.isInteger(id) || isNaN(t)) throw httpErr(400, 'Choose a valid date and time');
  if (!(await pool.query('UPDATE drops SET starts_at = $1 WHERE id = $2', [t.toISOString(), id])).rowCount) throw httpErr(404, 'Launch not found');
  r.json({ ok: true });
}));

app.patch('/api/admin/products/:id/launch', admin, wrap(async (q, r) => {
  const id = Number(q.params.id), drop = Number(q.body.drop_id);
  if (!Number.isInteger(id) || !Number.isInteger(drop)) throw httpErr(400, 'Invalid request');
  try { if (!(await pool.query('UPDATE products SET drop_id = $1 WHERE id = $2', [drop, id])).rowCount) throw httpErr(404, 'Product not found'); }
  catch (e) { if (e.code === '23503') throw httpErr(400, 'That launch does not exist'); if (e.code === '23505') throw httpErr(409, 'That launch already has a product with this name'); throw e; }
  r.json({ ok: true });
}));

// Oversell test: many shoppers try to take the same few units at once, through the real add-to-cart code
app.post('/api/admin/selftest', admin, wrap(async (q, r) => {
  const stock = 5, buyers = 100, tag = 'selftest-' + Date.now() + '-', t0 = Date.now();
  const { d, p } = await tx(async c => {
    await c.query(`INSERT INTO categories(name, hidden) VALUES ('zz-selftest', true) ON CONFLICT (name) DO UPDATE SET hidden = true`);
    const d = (await c.query(`INSERT INTO drops(name, starts_at) VALUES ('Self-test ' || floor(random() * 1e9)::text, now() - interval '1 minute') RETURNING id`)).rows[0].id;
    const p = (await c.query(`INSERT INTO products(drop_id, name, artisan, price_cents, stock) VALUES ($1, 'Self-test item', 'zz-selftest', 100, $2) RETURNING id`, [d, stock])).rows[0].id;
    return { d, p };
  });
  try {
    const res = await Promise.all(Array.from({ length: buyers }, (_, i) => tx(c => addHold(c, tag + i, p, true)).then(() => 'bought', e => e.status === 409 ? 'soldOut' : 'error')));
    const bought = res.filter(x => x === 'bought').length;
    const after = (await pool.query('SELECT stock FROM products WHERE id = $1', [p])).rows[0].stock;
    r.json({ stock, buyers, bought, soldOut: res.filter(x => x === 'soldOut').length, errors: res.filter(x => x === 'error').length, stockAfter: after, oversold: Math.max(0, bought - stock), ms: Date.now() - t0 });
  } finally {
    await pool.query('DELETE FROM holds WHERE product_id = $1', [p]);
    await pool.query('DELETE FROM products WHERE id = $1', [p]);
    await pool.query('DELETE FROM drops WHERE id = $1', [d]);
    await pool.query(`DELETE FROM categories WHERE name = 'zz-selftest'`);
  }
}));

// Show or hide a whole category in the store (hidden products stay in the database with their orders)
app.patch('/api/admin/categories/visibility', admin, wrap(async (q, r) => {
  const name = catName(q.body.name);
  if (!name || typeof q.body.hidden !== 'boolean') throw httpErr(400, 'Invalid request');
  if (!(await catNames()).includes(name)) throw httpErr(404, 'Category not found');
  await pool.query('INSERT INTO categories(name, hidden) VALUES ($1, $2) ON CONFLICT (name) DO UPDATE SET hidden = EXCLUDED.hidden', [name, q.body.hidden]);
  r.json({ ok: true });
}));

// One click: add the sample ceramics and textiles (pictures ship with the site). Safe to press again.
app.post('/api/admin/sample-catalog', admin, wrap(async (q, r) => {
  const cat = JSON.parse(require('fs').readFileSync(require('path').join(__dirname, 'data', 'sample-catalog.json'), 'utf8'));
  const added = await tx(async c => {
    const ids = {};
    for (const l of cat.launches) ids[l.name] = (await c.query('INSERT INTO drops(name, starts_at) VALUES ($1, $2) ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id', [l.name, l.starts_at])).rows[0].id;
    let n = 0;
    for (const p of cat.products) {
      await c.query('INSERT INTO categories(name) VALUES ($1) ON CONFLICT DO NOTHING', [p.category]);
      if ((await c.query(`SELECT 1 FROM products WHERE ${SLUG} = $1`, [A.slugOf(p.name)])).rowCount) continue;
      await c.query('INSERT INTO products(drop_id, name, artisan, price_cents, stock, fragile) VALUES ($1, $2, $3, $4, $5, $6)', [ids[p.launch], p.name, p.category, Math.round(p.price * 100), p.stock, !!p.fragile]);
      n++;
    }
    return n;
  });
  r.json({ added });
}));

app.post('/api/admin/categories/delete', admin, wrap(async (q, r) => {
  const name = String(q.body.name || '');
  const n = (await pool.query('SELECT count(*)::int AS n FROM products WHERE artisan = $1', [name])).rows[0].n;
  if (n) throw httpErr(409, `${n} product${n > 1 ? 's use' : ' uses'} this category. Move ${n > 1 ? 'them' : 'it'} to another category first.`);
  await pool.query('DELETE FROM categories WHERE name = $1', [name]);
  r.json({ ok: true });
}));

app.patch('/api/admin/products/:id/fragile', admin, wrap(async (q, r) => {
  const id = Number(q.params.id);
  if (!Number.isInteger(id) || typeof q.body.fragile !== 'boolean') throw httpErr(400, 'Invalid request');
  await pool.query('UPDATE products SET fragile = $1 WHERE id = $2', [q.body.fragile, id]);
  r.json({ ok: true });
}));

app.patch('/api/admin/products/:id/category', admin, wrap(async (q, r) => {
  const cat = catName(q.body.category), id = Number(q.params.id);
  if (!cat || !Number.isInteger(id)) throw httpErr(400, 'Choose a category');
  if (!(await catNames()).includes(cat)) throw httpErr(400, 'That category does not exist');
  await pool.query('UPDATE products SET artisan = $1 WHERE id = $2', [cat, id]);
  r.json({ ok: true });
}));

app.use((e, q, r, n) => {
  if (!e.status) console.error(e);
  r.status(e.status || 500).json({ error: e.status ? e.message : 'Server error' });
});

init().then(async () => {
  if (process.env.RESET_DATA === '1') {
    console.log('RESET_DATA=1: clearing shop data');
    await pool.query('TRUNCATE order_items, orders, holds, products, drops, customers, categories RESTART IDENTITY CASCADE');
  }
  // First start on an empty database: load the sample data from data/*.csv
  const { rows: [{ n }] } = await pool.query('SELECT count(*)::int n FROM drops');
  if (!n) await require('./import').run();
  setInterval(() => { tx(releaseExpired).catch(console.error); pool.query('DELETE FROM sessions WHERE expires_at < now()').catch(console.error); }, 30000);
  app.listen(process.env.PORT || 3000, () => console.log('Shop running on port ' + (process.env.PORT || 3000)));
}).catch(e => { console.error('Database setup failed:', e.message); process.exit(1); });
