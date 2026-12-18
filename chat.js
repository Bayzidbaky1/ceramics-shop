// The shop assistant. It answers from the shop's own data (drops, stock, orders).
// If ANTHROPIC_API_KEY is set on the server, other questions are answered by Claude; otherwise automatic answers are used.
const money = c => '$' + (c / 100).toFixed(2);
const korea = iso => new Date(iso).toLocaleString('en-GB', { timeZone: 'Asia/Seoul', weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }) + ' (Korea time)';
const CHIPS = ['When is the next drop?', 'Check my order', 'Extra care delivery', 'How does payment work?', 'How long is my cart held?'];
const STOP = new Set('the are you have has stock left how many what price cost much this that item items piece pieces and for with any there your can about tell does available buy get got one set'.split(' '));
const words = t => (t.toLowerCase().match(/[a-z0-9]+/g) || []);

const visible = pool => pool.query(`SELECT p.id, p.name, p.artisan AS category, p.price_cents, p.stock, d.name AS drop, d.starts_at, (p.fragile OR p.artisan ILIKE '%ceramic%') AS fragile
  FROM products p JOIN drops d ON d.id = p.drop_id WHERE NOT EXISTS (SELECT 1 FROM categories c WHERE c.name = p.artisan AND c.hidden) ORDER BY p.id`).then(r => r.rows);

async function ruleReply(pool, text) {
  const t = text.toLowerCase(), w = new Set(words(t));
  const has = (...k) => k.some(x => t.includes(x));
  // 1. an order number
  const om = /(?:order|#)\s*#?\s*(\d{1,9})\b/.exec(t);
  if (om) {
    const o = (await pool.query('SELECT id, status, total_cents, user_id, payment_status, delivery_method FROM orders WHERE id = $1', [+om[1]])).rows[0];
    if (!o) return { reply: `I could not find order #${om[1]}. Please check the number and try again.` };
    if (o.user_id) return { reply: `Order #${o.id} belongs to an account. Please sign in and open My Account to see its status.` };
    return { reply: `Order #${o.id} is ${o.status}. Payment: ${o.payment_status || 'not recorded'}. Delivery: ${o.delivery_method === 'extra_care' ? 'extra care' : 'normal'}. Total ${money(o.total_cents)}. The status goes confirmed, packed, then shipped.` };
  }
  if (has('check my order', 'my order', 'order status', 'track')) return { reply: 'Send me your order number, for example "order 12". You can also use Support, Check your order.' };
  // 2. the next drop
  if (/(next|upcoming|when).*(drop|launch|release)|(drop|launch).*(when|time|open|start)/.test(t)) {
    const d = (await pool.query('SELECT name, starts_at FROM drops WHERE starts_at > now() ORDER BY starts_at LIMIT 1')).rows[0];
    return { reply: d ? `The next drop is "${d.name}". It opens ${korea(d.starts_at)}. Come back at the start time, because pieces sell out.` : 'There is no drop scheduled right now. New drops usually open on Saturdays at 7 pm.' };
  }
  // 3. a product: availability or price
  const prods = await visible(pool), q = [...w].filter(x => x.length > 2 && !STOP.has(x));
  const scored = prods.map(p => ({ p, s: words(p.name).filter(x => x.length > 2 && !STOP.has(x) && q.includes(x)).length })).filter(x => x.s > 0).sort((a, b) => b.s - a.s).slice(0, 3);
  if (scored.length && (has('stock', 'available', 'left', 'price', 'cost', 'how much', 'buy', 'have', 'sold') || scored[0].s >= 2)) {
    const lines = scored.map(({ p }) => `${p.name} (${p.category}): ${money(p.price_cents)}, ${new Date(p.starts_at) > new Date() ? 'opens ' + korea(p.starts_at) : p.stock > 0 ? p.stock + ' left' : 'sold out'}${p.fragile ? ', fragile' : ''}`);
    return { reply: lines.join('\n') };
  }
  // 4. how things work
  if (has('extra care', 'fragile', 'ceramic', 'pack', 'delivery', 'shipping', 'deliver')) return { reply: 'Ceramic items are fragile, so we pack them with care. When you order a ceramic item, tick "Extra care delivery" on the product page, in the cart or at checkout. We then use extra padding and careful handling. Other items go with normal delivery.' };
  if (has('pay', 'card', 'cash', 'money', 'refund')) return { reply: 'This is a demo shop, so no real payment is taken. At checkout choose a test card (4242 4242 4242 4242, any future date and any 3-digit code) or pay on delivery. Real cards are not accepted.' };
  if (has('hold', 'held', 'cart', '10 min', 'minutes', 'timer', 'expire')) return { reply: 'When you add an item to your cart we hold it for you for 10 minutes. If you do not check out in time, it goes back on sale. You can cancel an item in the cart any time.' };
  if (has('account', 'login', 'log in', 'sign in', 'sign up', 'password', 'register')) return { reply: 'You can shop as a guest or create an account with Sign Up. With an account you can see your cart and all your orders in My Account. Passwords are never stored as plain text.' };
  if (has('drop', 'launch', 'saturday')) return { reply: 'We release limited pieces in drops, usually on Saturdays at 7 pm. You can only add an item once its drop has opened. See the Drop Calendar to plan ahead.' };
  if (has('human', 'agent', 'person', 'staff', 'owner', 'phone', 'email')) return { reply: 'I am an automatic assistant and there is no live person on this demo shop. Try Support, Check your order, or ask me about drops, stock, delivery or an order number.' };
  if (/^(hi|hello|hey|hola|good (morning|evening|afternoon))\b/.test(t) || has('annyeong')) return { reply: 'Hello! I can help with the next drop, stock and prices, delivery, payment, and order status.' };
  if (has('thank')) return { reply: 'You are welcome! Is there anything else I can help with?' };
  return null;
}

const bucket = new Map();
const limited = ip => { const now = Date.now(), a = (bucket.get(ip) || []).filter(x => now - x < 10 * 60e3); a.push(now); bucket.set(ip, a); if (bucket.size > 3000) bucket.clear(); return a.length > 30; };

async function aiReply(pool, text, history) {
  const key = process.env.ANTHROPIC_API_KEY; if (!key) return null;
  const prods = await visible(pool), next = (await pool.query('SELECT name, starts_at FROM drops WHERE starts_at > now() ORDER BY starts_at LIMIT 1')).rows[0];
  const system = `You are the assistant of FASCO, an online shop for handmade ceramics and textiles, sold in limited drops (usually Saturdays at 7 pm). Rules of the shop: an item added to the cart is held for 10 minutes; ceramics are fragile and customers can tick "Extra care delivery"; this is a demo, so no real payment is taken (test card 4242 4242 4242 4242); order status is on the Support page. Next drop: ${next ? next.name + ', ' + korea(next.starts_at) : 'none scheduled'}. Products now: ${prods.slice(0, 40).map(p => `${p.name} (${p.category}, ${money(p.price_cents)}, ${p.stock} left)`).join('; ')}. Answer in the customer's language, in at most 4 short sentences. Never invent products, prices or policies. If you do not know, say so and suggest the Support page. You cannot see personal data or orders.`;
  const msgs = [...history.slice(-6).filter(m => m && ['user', 'assistant'].includes(m.role) && typeof m.text === 'string' && m.text).map(m => ({ role: m.role, content: m.text.slice(0, 400) })), { role: 'user', content: text }];
  while (msgs.length && msgs[0].role !== 'user') msgs.shift();
  const ctl = new AbortController(), timer = setTimeout(() => ctl.abort(), 9000);
  try {
    const r = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST', signal: ctl.signal, headers: { 'content-type': 'application/json', 'x-api-key': key, 'anthropic-version': '2023-06-01' }, body: JSON.stringify({ model: process.env.CHAT_MODEL || 'claude-haiku-5-5', max_tokens: 300, system, messages: msgs }) });
    if (!r.ok) return null;
    const j = await r.json(); return (j.content || []).filter(c => c.type === 'text').map(c => c.text).join('').trim() || null;
  } catch { return null; } finally { clearTimeout(timer); }
}

async function respond(pool, text, history = [], ip = '') {
  if (limited(ip)) return { reply: 'You are sending messages very fast. Please wait a few minutes and try again.', mode: 'auto' };
  const rule = await ruleReply(pool, text);
  if (rule) return { ...rule, mode: 'auto', chips: rule.chips || [] };
  const ai = await aiReply(pool, text, Array.isArray(history) ? history : []);
  if (ai) return { reply: ai, mode: 'ai', chips: [] };
  return { reply: 'I am not sure about that one. I can help with the next drop, stock and prices, delivery, payment, your cart, and order status. Try one of these:', chips: CHIPS, mode: 'auto' };
}
module.exports = { respond, ruleReply, CHIPS };
