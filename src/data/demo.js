// The offline demo: "shop", a small TypeScript web shop (Express API + browser UI) with 16 months of history.
// Everything is generated locally and deterministically. The code contains, on purpose, the kinds of problems
// CodeCity is built to find: a SQL query and a shell command built from request data, HTML built from the URL,
// a committed secret, an import cycle, a very complex function and an empty catch.
import { DAY } from '../ui/dom.js';

const AUTHORS = ['maya-chen', 'jonas-weber', 'priya-raman', 'leo-okafor', 'sam-lindqvist'];

// ------------------------------------------------------------------ source files
const SRC = {
  'README.md': `# shop

A small web shop: product catalogue, cart, checkout and an admin area.

## Run it

    npm install
    cp .env.example .env
    npm run dev

## Layout

- \`src/api\`: HTTP routes (Express)
- \`src/services\`: business logic (cart, pricing, payments, email)
- \`src/db\`: database access
- \`src/auth\`: sessions and passwords
- \`src/ui\`: the browser app
`,
  'CONTRIBUTING.md': `# Contributing

1. Create a branch from \`main\`.
2. Add or update tests in \`tests/\`.
3. Run \`npm test\` and \`npm run lint\` before opening a pull request.
4. Ask a maintainer of the area for review (see the Team tab in CodeCity).
`,
  'package.json': JSON.stringify({ name: 'shop', version: '2.4.0', private: true, scripts: { dev: 'ts-node src/server.ts', test: 'jest', lint: 'eslint src' },
    dependencies: { express: '4.16.0', lodash: '4.17.15', mysql2: '3.6.0', nodemailer: '6.9.4', stripe: '13.2.0' }, devDependencies: { jest: '29.7.0', typescript: '5.2.2' } }, null, 2) + '\n',
  '.env': 'PORT=3000\nDATABASE_URL=mysql://shop:Sh0pAdm1n!2023@db.internal:3306/shop\nSMTP_HOST=smtp.internal\n',
  '.gitignore': 'node_modules/\ndist/\n',
  'tsconfig.json': JSON.stringify({ compilerOptions: { target: 'ES2020', module: 'commonjs', strict: true, outDir: 'dist' } }, null, 2) + '\n',

  'src/server.ts': `import express from 'express';
import { ordersRouter } from './api/orders';
import { productsRouter } from './api/products';
import { usersRouter } from './api/users';
import { adminRouter } from './api/admin';
import { sessionMiddleware } from './auth/session';
import { logger } from './util/logger';

const app = express();
app.use(express.json());
app.use(sessionMiddleware);
app.use('/api/orders', ordersRouter);
app.use('/api/products', productsRouter);
app.use('/api/users', usersRouter);
app.use('/admin', adminRouter);

app.listen(process.env.PORT || 3000, () => logger.info('shop listening'));
`,

  'src/api/orders.ts': `import { Router } from 'express';
import { db } from '../db/client';
import { cartTotal } from '../services/pricing';
import { getCart, clearCart } from '../services/cart';
import { charge } from '../services/payments';
import { sendReceipt } from '../services/email';
import { requireUser } from '../auth/session';
import { logger } from '../util/logger';

export const ordersRouter = Router();

// GET /api/orders/:id
ordersRouter.get('/:id', requireUser, async (req, res) => {
  const orderId = req.params.id;
  const sql = "SELECT * FROM orders WHERE id = " + orderId + " AND user_id = " + req.user.id;
  const rows = await db.query(sql);
  if (!rows.length) return res.status(404).json({ error: 'not found' });
  res.json(rows[0]);
});

// POST /api/orders/checkout
ordersRouter.post('/checkout', requireUser, async (req, res) => {
  try {
    const order = await checkout(req.user, req.body);
    res.json(order);
  } catch (e) {
    logger.error('checkout failed', e);
    res.status(400).json({ error: String(e) });
  }
});

export async function checkout(user, body) {
  const cart = await getCart(user.id);
  if (!cart || cart.items.length === 0) throw new Error('cart is empty');
  let total = cartTotal(cart);
  if (body.coupon) {
    const c = await db.query('SELECT * FROM coupons WHERE code = ?', [body.coupon]);
    if (!c.length) throw new Error('unknown coupon');
    if (c[0].expires && c[0].expires < Date.now()) throw new Error('coupon expired');
    if (c[0].minTotal && total < c[0].minTotal) throw new Error('order too small for coupon');
    total = c[0].percent ? total * (1 - c[0].percent / 100) : Math.max(0, total - c[0].amount);
  }
  for (const item of cart.items) {
    if (item.stock !== undefined && item.qty > item.stock) throw new Error(item.name + ' is out of stock');
    if (item.maxPerOrder && item.qty > item.maxPerOrder) throw new Error('too many ' + item.name);
  }
  const shipping = body.express ? 15 : total > 50 ? 0 : body.country && body.country !== 'DE' ? 12 : 5;
  if (user.isStaff || (body.giftCard && body.giftCard.balance >= total + shipping)) {
    total = user.isStaff ? total * 0.8 : 0;
  }
  const payment = await charge(user, total + shipping, body.paymentMethod);
  if (!payment.ok) {
    if (payment.retryable && !body.retried) return checkout(user, { ...body, retried: true });
    throw new Error(payment.message || 'payment failed');
  }
  const order = await db.query('INSERT INTO orders (user_id, total) VALUES (?, ?)', [user.id, total + shipping]);
  await clearCart(user.id);
  if (user.email && !body.noReceipt) await sendReceipt(user.email, order);
  return order;
}
`,

  'src/api/admin.ts': `import { Router } from 'express';
import { exec } from 'child_process';
import { requireAdmin } from '../auth/session';
import { db } from '../db/client';

export const adminRouter = Router();

// Download a backup of the uploads folder
adminRouter.get('/backup', requireAdmin, (req, res) => {
  const name = req.query.name;
  exec('tar czf /backups/' + name + '.tgz uploads/', (err) => {
    if (err) return res.status(500).send('backup failed');
    res.download('/backups/' + name + '.tgz');
  });
});

adminRouter.get('/stats', requireAdmin, async (req, res) => {
  const rows = await db.query('SELECT COUNT(*) AS orders, SUM(total) AS revenue FROM orders');
  res.json(rows[0]);
});
`,

  'src/auth/session.ts': `import crypto from 'crypto';
import { db } from '../db/client';
import { verifyPassword } from './password';

const SECRET_KEY = "shop-prod-7f3a9c2e5b8d41";

export function newSessionToken() {
  const token = Math.random().toString(36).slice(2) + Date.now();
  return token;
}

export function sign(value) {
  return crypto.createHmac('sha256', SECRET_KEY).update(value).digest('hex');
}

export async function login(email, password) {
  const user = (await db.query('SELECT * FROM users WHERE email = ?', [email]))[0];
  if (!user || !(await verifyPassword(password, user.hash))) return null;
  const token = newSessionToken();
  await db.query('INSERT INTO sessions (token, user_id) VALUES (?, ?)', [token, user.id]);
  return { token: token + '.' + sign(token), user };
}

export async function sessionMiddleware(req, res, next) {
  const raw = req.headers.cookie?.match(/sid=([^;]+)/)?.[1];
  if (raw) {
    const [token, sig] = raw.split('.');
    if (sig == sign(token)) req.user = (await db.query('SELECT u.* FROM users u JOIN sessions s ON s.user_id = u.id WHERE s.token = ?', [token]))[0];
  }
  next();
}

export const requireUser = (req, res, next) => (req.user ? next() : res.status(401).end());
export const requireAdmin = (req, res, next) => (req.user?.role === 'admin' ? next() : res.status(403).end());
`,

  'src/auth/password.ts': `import bcrypt from 'bcrypt';

export const hashPassword = (plain) => bcrypt.hash(plain, 12);
export const verifyPassword = (plain, hash) => bcrypt.compare(plain, hash);
`,

  'src/db/client.ts': `import mysql from 'mysql2/promise';
import { logger } from '../util/logger';

const pool = mysql.createPool(process.env.DATABASE_URL);

export const db = {
  async query(sql, params = []) {
    const started = Date.now();
    try {
      const [rows] = await pool.query(sql, params);
      return rows;
    } finally {
      if (Date.now() - started > 500) logger.warn('slow query', sql.slice(0, 80));
    }
  },
  async close() {
    try { await pool.end(); } catch (e) {}
  },
};
`,

  'src/services/cart.ts': `import { db } from '../db/client';
import { applyDiscounts } from './pricing';

export async function getCart(userId) {
  const items = await db.query('SELECT i.*, p.name, p.price, p.stock FROM cart_items i JOIN products p ON p.id = i.product_id WHERE i.user_id = ?', [userId]);
  return { userId, items: applyDiscounts(items) };
}

export async function addItem(userId, productId, qty = 1) {
  await db.query('INSERT INTO cart_items (user_id, product_id, qty) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE qty = qty + ?', [userId, productId, qty, qty]);
}

export const clearCart = (userId) => db.query('DELETE FROM cart_items WHERE user_id = ?', [userId]);
`,

  'src/services/pricing.ts': `import { getCart } from './cart';
import { round2 } from '../util/format';

export function applyDiscounts(items) {
  return items.map((i) => (i.qty >= 10 ? { ...i, price: i.price * 0.9 } : i));
}

export function cartTotal(cart) {
  return round2(cart.items.reduce((sum, i) => sum + i.price * i.qty, 0));
}

export async function quote(userId) {
  return cartTotal(await getCart(userId));
}
`,

  'src/ui/search.ts': `import { formatPrice } from '../util/format';

// Search page: shows what the user typed and the matching products
const params = new URLSearchParams(location.search);
const term = params.get('q') || '';
document.getElementById('search-title').innerHTML = 'Results for “' + term + '”';

export async function runSearch() {
  const res = await fetch('/api/products?q=' + encodeURIComponent(term));
  const items = await res.json();
  const list = document.getElementById('results');
  list.textContent = '';
  for (const p of items) {
    const li = document.createElement('li');
    li.textContent = p.name + ' · ' + formatPrice(p.price);
    list.appendChild(li);
  }
}
`,

  'src/util/format.ts': `export const round2 = (n) => Math.round(n * 100) / 100;
export const formatPrice = (n, currency = 'EUR') => new Intl.NumberFormat('de-DE', { style: 'currency', currency }).format(n);
export const formatDate = (t) => new Date(t).toISOString().slice(0, 10);
`,

  'src/util/logger.ts': `const level = process.env.LOG_LEVEL || 'info';
const write = (lvl, args) => console[lvl === 'error' ? 'error' : 'log'](new Date().toISOString(), lvl.toUpperCase(), ...args);
export const logger = {
  info: (...a) => level !== 'error' && write('info', a),
  warn: (...a) => write('warn', a),
  error: (...a) => write('error', a),
};
`,

  'scripts/deploy.sh': `#!/bin/sh
set -e
npm ci
npm run build
rsync -a dist/ deploy@shop-prod:/srv/shop/
ssh deploy@shop-prod 'systemctl restart shop'
`,
  '.github/workflows/ci.yml': `name: CI
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 20 }
      - run: npm ci
      - run: npm test
`,
  'docs/api.md': '# API\n\n- `GET /api/products`: list products (`?q=` to search)\n- `GET /api/orders/:id`: one of your orders\n- `POST /api/orders/checkout`: place an order\n',
  'docs/deploy.md': '# Deploying\n\nMerges to `main` are deployed by `scripts/deploy.sh`. Database migrations run first.\n',
};

// Smaller files, generated from what they import and export (enough for structure, history and metrics).
const GEN = {
  'src/api/products.ts': [['../db/client', 'db'], ['../util/format', 'formatPrice']],
  'src/api/users.ts': [['../db/client', 'db'], ['../auth/password', 'hashPassword'], ['../auth/session', 'login']],
  'src/services/payments.ts': [['../util/logger', 'logger'], ['../db/client', 'db']],
  'src/services/email.ts': [['../util/format', 'formatPrice'], ['../util/logger', 'logger']],
  'src/services/inventory.ts': [['../db/client', 'db'], ['./email', 'sendLowStockAlert']],
  'src/db/migrations.ts': [['./client', 'db']],
  'src/db/models.ts': [],
  'src/util/validate.ts': [],
  'src/ui/App.tsx': [['./Header', 'Header'], ['./ProductList', 'ProductList'], ['./Cart', 'Cart'], ['./hooks/useAuth', 'useAuth']],
  'src/ui/Header.tsx': [['./hooks/useAuth', 'useAuth'], ['./hooks/useCart', 'useCart']],
  'src/ui/ProductList.tsx': [['../util/format', 'formatPrice'], ['./hooks/useCart', 'useCart']],
  'src/ui/Cart.tsx': [['./hooks/useCart', 'useCart'], ['../util/format', 'formatPrice']],
  'src/ui/Checkout.tsx': [['./hooks/useCart', 'useCart'], ['./hooks/useAuth', 'useAuth'], ['../util/validate', 'isEmail']],
  'src/ui/hooks/useCart.ts': [],
  'src/ui/hooks/useAuth.ts': [],
  'scripts/seed.ts': [['../src/db/client', 'db']],
  'tests/orders.test.ts': [['../src/api/orders', 'checkout']],
  'tests/pricing.test.ts': [['../src/services/pricing', 'cartTotal']],
  'tests/format.test.ts': [['../src/util/format', 'formatPrice']],
  'tests/cart.test.ts': [['../src/services/cart', 'getCart']],
};
function generated(path, imports) {
  const base = path.split('/').pop().replace(/\.(tsx?|ts)$/, '').replace(/\.test$/, '');
  const Name = base[0].toUpperCase() + base.slice(1);
  const head = imports.map(([from, name]) => `import { ${name} } from '${from}';`).join('\n');
  if (path.startsWith('tests/')) {
    return `${head}\n\ndescribe('${base}', () => {\n  it('handles the normal case', async () => {\n    expect(${imports[0][1]}).toBeDefined();\n  });\n  it('rejects bad input', async () => {\n    await expect(async () => ${imports[0][1]}(null)).rejects.toThrow();\n  });\n});\n`;
  }
  if (path.endsWith('.tsx')) {
    return `${head}\n\nexport function ${Name}(props) {\n  ${imports.some((i) => i[1] === 'useCart') ? 'const { items } = useCart();\n  ' : ''}if (props.loading) return <p className="muted">Loading…</p>;\n  return (\n    <section className="${base.toLowerCase()}">\n      <h2>${Name}</h2>\n      {props.children}\n    </section>\n  );\n}\n`;
  }
  return `${head}\n\n// ${Name}\nexport async function ${base}Get(id) {\n  if (!id) throw new Error('${base}: id required');\n  ${imports.some((i) => i[1] === 'db') ? `const rows = await db.query('SELECT * FROM ${base} WHERE id = ?', [id]);\n  return rows[0] || null;` : 'return { id };'}\n}\n\nexport function ${base}List(items = [], limit = 20) {\n  const out = [];\n  for (const it of items) {\n    if (out.length >= limit) break;\n    if (it && !it.deleted) out.push(it);\n  }\n  return out;\n}\n`;
}
const TEXT = { ...SRC };
for (const [p, imp] of Object.entries(GEN)) TEXT[p] = generated(p, imp);

// ------------------------------------------------------------------ history
// What each kind of change touches, who usually does it, and how its commits are worded.
const AREAS = [
  { w: 9, files: ['src/api/orders.ts', 'src/services/pricing.ts', 'tests/orders.test.ts'], who: [0, 0, 0, 1], fix: 0.5,
    feat: ['Add coupon codes to checkout', 'Support express shipping', 'Show order history', 'Add gift cards at checkout', 'Limit quantity per order', 'Free shipping over 50 EUR'],
    bug: ['Fix double charge when payment times out', 'Fix coupon applied twice on retry', 'Fix wrong total with expired coupon', 'Fix crash when cart is empty', 'Fix shipping cost for non-DE countries', 'Fix rounding error in order total'] },
  { w: 6, files: ['src/services/cart.ts', 'src/services/pricing.ts', 'tests/cart.test.ts', 'tests/pricing.test.ts'], who: [0, 1, 1], fix: 0.4,
    feat: ['Bulk discount for 10+ items', 'Keep cart between sessions', 'Recalculate prices when the cart changes'],
    bug: ['Fix cart total not updating after removing an item', 'Fix discount applied to gift cards', 'Fix race when adding the same item twice'] },
  { w: 5, files: ['src/auth/session.ts', 'src/auth/password.ts', 'src/api/users.ts'], who: [3, 3, 3, 1], fix: 0.45,
    feat: ['Add password reset', 'Remember me on login', 'Rate-limit login attempts', 'Sign session cookies'],
    bug: ['Fix session not cleared on logout', 'Fix login error for emails with capitals', 'Fix crash when the session cookie is malformed'] },
  { w: 7, files: ['src/ui/Cart.tsx', 'src/ui/Checkout.tsx', 'src/ui/hooks/useCart.ts', 'src/ui/ProductList.tsx', 'src/ui/Header.tsx', 'src/ui/App.tsx', 'src/ui/search.ts', 'src/ui/hooks/useAuth.ts'], who: [2, 2, 2, 4], fix: 0.2,
    feat: ['New checkout layout', 'Show cart badge in header', 'Add product search page', 'Responsive product grid', 'Dark mode', 'Show delivery estimate'],
    bug: ['Fix cart badge count after login', 'Fix layout on small screens', 'Fix search results flicker'] },
  { w: 3, files: ['src/db/client.ts', 'src/db/migrations.ts', 'src/db/models.ts', 'scripts/seed.ts'], who: [1, 1, 4], fix: 0.3,
    feat: ['Add connection pool', 'Migration for coupons table', 'Log slow queries', 'Seed script for local development'],
    bug: ['Fix connection leak on error', 'Fix migration order'] },
  { w: 3, files: ['src/services/payments.ts', 'src/services/email.ts', 'src/services/inventory.ts'], who: [1, 4, 0], fix: 0.35,
    feat: ['Send receipt emails', 'Retry failed payments once', 'Low stock alerts', 'Switch to Stripe payment intents'],
    bug: ['Fix receipt email sent twice', 'Fix payment error message lost', 'Fix stock going negative'] },
  { w: 2, files: ['src/api/admin.ts', 'src/api/products.ts', 'src/server.ts'], who: [4, 4, 1], fix: 0.25,
    feat: ['Admin backup download', 'Admin sales stats', 'Product search endpoint', 'Pagination for products'],
    bug: ['Fix products endpoint ignoring limit'] },
  { w: 2, files: ['src/util/format.ts', 'src/util/logger.ts', 'src/util/validate.ts', 'tests/format.test.ts'], who: [2, 4, 1], fix: 0.15,
    feat: ['Format prices per locale', 'Structured log output', 'Validate email addresses'], bug: ['Fix date format in receipts'] },
  { w: 2, files: ['README.md', 'CONTRIBUTING.md', 'docs/api.md', 'docs/deploy.md', '.github/workflows/ci.yml', 'scripts/deploy.sh', 'package.json', 'tsconfig.json', '.gitignore', '.env'], who: [4, 1, 0], fix: 0,
    feat: ['Update README', 'Document the API', 'Run tests in CI', 'Bump dependencies', 'Deploy script', 'Contributing guide'], bug: [] },
];

export function demoData() {
  let seed = 11; const rnd = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
  const pick = (a) => a[(rnd() * a.length) | 0];
  const files = Object.entries(TEXT).map(([path, t]) => ({ path, size: t.length }));
  const total = AREAS.reduce((s, a) => s + a.w, 0), commits = [], seen = new Set(), now = Date.now(), N = 240;
  for (let i = 0; i < N; i++) {
    let r = rnd() * total, area = AREAS[0];
    for (const a of AREAS) { if ((r -= a.w) < 0) { area = a; break; } }
    const isBug = area.bug.length && rnd() < area.fix;
    const main = area.files[(rnd() ** 1.6 * area.files.length) | 0];
    const set = new Set([main]);
    if (rnd() < 0.55) set.add(pick(area.files));
    if (main === 'src/api/orders.ts' && rnd() < 0.6) set.add('src/services/pricing.ts');
    if (main === 'src/services/cart.ts' && rnd() < 0.5) set.add('src/services/pricing.ts');
    const date = now - (N - i) * 2 * DAY - rnd() * DAY;
    commits.push({ sha: (0x5a1c3e0 + i * 7919).toString(16).slice(-7), author: AUTHORS[pick(area.who)], date, msg: `${isBug ? pick(area.bug) : pick(area.feat)}${rnd() < 0.7 ? ` (#${100 + i * 2 + ((rnd() * 2) | 0)})` : ''}`,
      files: [...set].map((p) => ({ path: p, ch: 2 + ((rnd() ** 2) * (isBug ? 30 : 120) | 0), st: seen.has(p) ? 'modified' : (seen.add(p), 'added') })) });
  }
  return { name: 'demo/shop', branch: 'main', prefix: '', files, commits, truncated: false };
}
export const demoText = (path) => TEXT[path] ?? '';
