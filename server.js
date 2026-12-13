'use strict';
require('dotenv').config();
const express = require('express');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const mysql = require('mysql2/promise');
const { OAuth2Client } = require('google-auth-library');

const PORT = parseInt(process.env.PORT || '3000', 10);
const JWT_SECRET = process.env.JWT_SECRET || '';
const GOOGLE_IDS = (process.env.GOOGLE_WEB_CLIENT_ID || '').split(',').map((s) => s.trim()).filter(Boolean);
const CONTACT_EMAIL = process.env.CONTACT_EMAIL || '';

if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required');
if (JWT_SECRET.length < 32) throw new Error('JWT_SECRET must be at least 32 characters');
if (GOOGLE_IDS.length === 0) throw new Error('GOOGLE_WEB_CLIENT_ID is required');

const pool = mysql.createPool({
  uri: process.env.DATABASE_URL,
  charset: 'utf8mb4',
  waitForConnections: true,
  connectionLimit: 10,
});
const googleClient = new OAuth2Client();

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS users (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    google_sub VARCHAR(64) NOT NULL UNIQUE,
    email VARCHAR(320) NOT NULL UNIQUE,
    name VARCHAR(200) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
  `CREATE TABLE IF NOT EXISTS conversations (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_a BIGINT UNSIGNED NOT NULL,
    user_b BIGINT UNSIGNED NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_pair (user_a, user_b),
    KEY idx_user_b (user_b),
    CONSTRAINT fk_conv_a FOREIGN KEY (user_a) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_conv_b FOREIGN KEY (user_b) REFERENCES users(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
  `CREATE TABLE IF NOT EXISTS messages (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    conversation_id BIGINT UNSIGNED NOT NULL,
    sender_id BIGINT UNSIGNED NOT NULL,
    body TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_conv_id (conversation_id, id),
    CONSTRAINT fk_msg_conv FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE,
    CONSTRAINT fk_msg_sender FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
];

async function one(sql, params) {
  const [rows] = await pool.query(sql, params);
  return rows[0] || null;
}

const app = express();
if (process.env.TRUST_PROXY) app.set('trust proxy', parseInt(process.env.TRUST_PROXY, 10) || 1);
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});
app.use(express.json({ limit: '32kb' }));

const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const fail = (res, status, error) => res.status(status).json({ error });

const apiLimiter = rateLimit({ windowMs: 60 * 1000, limit: 300, standardHeaders: true, legacyHeaders: false });
const loginLimiter = rateLimit({ windowMs: 10 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });
const lookupLimiter = rateLimit({ windowMs: 10 * 60 * 1000, limit: 60, standardHeaders: true, legacyHeaders: false });
app.use('/api', apiLimiter);

async function auth(req, res, next) {
  try {
    const h = req.headers.authorization || '';
    const token = h.startsWith('Bearer ') ? h.slice(7) : '';
    const data = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    const user = await one('SELECT id, name, email FROM users WHERE id = ?', [Number(data.uid)]);
    if (!user) return fail(res, 401, 'انتهت الجلسة، سجّل الدخول من جديد');
    req.user = { id: Number(user.id), name: user.name, email: user.email };
    next();
  } catch (e) {
    fail(res, 401, 'انتهت الجلسة، سجّل الدخول من جديد');
  }
}

app.get('/', (req, res) => res.type('text').send('OK'));
app.get('/api/health', (req, res) => res.json({ ok: true }));

// تسجيل الدخول عبر Google: يتحقق السيرفر من idToken ثم يصدر جلسة خاصة بالتطبيق
app.post('/api/auth/google', loginLimiter, wrap(async (req, res) => {
  const idToken = req.body && req.body.idToken;
  if (typeof idToken !== 'string' || idToken.length < 20 || idToken.length > 4096) {
    return fail(res, 400, 'بيانات تسجيل الدخول غير صالحة');
  }
  let payload;
  try {
    const ticket = await googleClient.verifyIdToken({ idToken, audience: GOOGLE_IDS });
    payload = ticket.getPayload();
  } catch (e) {
    return fail(res, 401, 'تعذر التحقق من حساب Google');
  }
  if (!payload || !payload.sub || !payload.email || payload.email_verified !== true) {
    return fail(res, 401, 'البريد الإلكتروني في حساب Google غير موثّق');
  }
  const email = String(payload.email).toLowerCase();
  const name = String(payload.name || email.split('@')[0]).slice(0, 200);
  await pool.query(
    `INSERT INTO users (google_sub, email, name) VALUES (?, ?, ?)
     ON DUPLICATE KEY UPDATE name = VALUES(name), email = VALUES(email), last_login = CURRENT_TIMESTAMP`,
    [payload.sub, email, name]
  );
  const user = await one('SELECT id, name, email FROM users WHERE google_sub = ?', [payload.sub]);
  if (!user) return fail(res, 500, 'تعذر إنشاء الحساب');
  const token = jwt.sign({ uid: Number(user.id) }, JWT_SECRET, { algorithm: 'HS256', expiresIn: '30d' });
  res.json({ token, user: { id: Number(user.id), name: user.name, email: user.email } });
}));

app.get('/api/me', auth, (req, res) => res.json({ user: req.user }));

// حذف الحساب وكل بياناته (مطلوب في متجر Google Play)
app.delete('/api/me', auth, wrap(async (req, res) => {
  await pool.query('DELETE FROM users WHERE id = ?', [req.user.id]);
  res.json({ ok: true });
}));

app.get('/api/conversations', auth, wrap(async (req, res) => {
  const me = req.user.id;
  const [rows] = await pool.query(
    `SELECT c.id AS id, o.id AS otherId, o.name AS otherName, o.email AS otherEmail,
            lm.body AS lastBody, lm.sender_id AS lastSender,
            UNIX_TIMESTAMP(COALESCE(lm.created_at, c.created_at)) * 1000 AS ts
       FROM conversations c
       JOIN users o ON o.id = IF(c.user_a = ?, c.user_b, c.user_a)
       LEFT JOIN messages lm ON lm.id = (SELECT MAX(m.id) FROM messages m WHERE m.conversation_id = c.id)
      WHERE c.user_a = ? OR c.user_b = ?
      ORDER BY ts DESC`,
    [me, me, me]
  );
  res.json({
    conversations: rows.map((r) => ({
      id: Number(r.id),
      otherId: Number(r.otherId),
      otherName: r.otherName || '',
      otherEmail: r.otherEmail || '',
      lastBody: r.lastBody || '',
      lastSender: Number(r.lastSender || 0),
      ts: Number(r.ts || 0),
    })),
  });
}));

// بدء محادثة مع مستخدم مسجّل بالبريد الإلكتروني (أو فتح المحادثة إن كانت موجودة)
app.post('/api/conversations', auth, lookupLimiter, wrap(async (req, res) => {
  const email = String((req.body && req.body.email) || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 320) {
    return fail(res, 400, 'أدخل بريداً إلكترونياً صحيحاً');
  }
  const other = await one('SELECT id, name, email FROM users WHERE email = ?', [email]);
  if (!other) return fail(res, 404, 'لا يوجد مستخدم بهذا البريد. اطلب منه تثبيت التطبيق وتسجيل الدخول أولاً.');
  const otherId = Number(other.id);
  if (otherId === req.user.id) return fail(res, 400, 'لا يمكنك بدء محادثة مع نفسك');
  const a = Math.min(req.user.id, otherId);
  const b = Math.max(req.user.id, otherId);
  await pool.query('INSERT IGNORE INTO conversations (user_a, user_b) VALUES (?, ?)', [a, b]);
  const conv = await one('SELECT id FROM conversations WHERE user_a = ? AND user_b = ?', [a, b]);
  if (!conv) return fail(res, 500, 'تعذر إنشاء المحادثة');
  res.json({ conversation: { id: Number(conv.id), otherId, otherName: other.name, otherEmail: other.email } });
}));

async function requireMember(req, res) {
  const convId = parseInt(req.params.id, 10);
  if (!Number.isFinite(convId) || convId <= 0) { fail(res, 400, 'محادثة غير صالحة'); return null; }
  const conv = await one(
    'SELECT id FROM conversations WHERE id = ? AND (user_a = ? OR user_b = ?)',
    [convId, req.user.id, req.user.id]
  );
  if (!conv) { fail(res, 404, 'المحادثة غير موجودة'); return null; }
  return convId;
}

app.get('/api/conversations/:id/messages', auth, wrap(async (req, res) => {
  const convId = await requireMember(req, res);
  if (!convId) return;
  const after = parseInt(req.query.after || '0', 10) || 0;
  let rows;
  if (after > 0) {
    [rows] = await pool.query(
      `SELECT id, sender_id AS senderId, body, UNIX_TIMESTAMP(created_at) * 1000 AS ts
         FROM messages WHERE conversation_id = ? AND id > ? ORDER BY id ASC LIMIT 200`,
      [convId, after]
    );
  } else {
    [rows] = await pool.query(
      `SELECT * FROM (
         SELECT id, sender_id AS senderId, body, UNIX_TIMESTAMP(created_at) * 1000 AS ts
           FROM messages WHERE conversation_id = ? ORDER BY id DESC LIMIT 100
       ) t ORDER BY id ASC`,
      [convId]
    );
  }
  res.json({
    messages: rows.map((r) => ({ id: Number(r.id), senderId: Number(r.senderId), body: r.body, ts: Number(r.ts) })),
  });
}));

app.post('/api/conversations/:id/messages', auth, wrap(async (req, res) => {
  const convId = await requireMember(req, res);
  if (!convId) return;
  const body = typeof (req.body && req.body.body) === 'string' ? req.body.body.trim() : '';
  if (!body || body.length > 4000) return fail(res, 400, 'الرسالة فارغة أو أطول من 4000 حرف');
  const [result] = await pool.query(
    'INSERT INTO messages (conversation_id, sender_id, body) VALUES (?, ?, ?)',
    [convId, req.user.id, body]
  );
  const msg = await one(
    'SELECT id, sender_id AS senderId, body, UNIX_TIMESTAMP(created_at) * 1000 AS ts FROM messages WHERE id = ?',
    [result.insertId]
  );
  res.json({ message: { id: Number(msg.id), senderId: Number(msg.senderId), body: msg.body, ts: Number(msg.ts) } });
}));

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// صفحة سياسة الخصوصية (رابطها مطلوب عند النشر في Google Play)
app.get('/privacy', (req, res) => {
  const contact = CONTACT_EMAIL ? `<a href="mailto:${esc(CONTACT_EMAIL)}">${esc(CONTACT_EMAIL)}</a>` : 'عبر صفحة التطبيق في المتجر';
  res.type('html').send(`<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>سياسة الخصوصية</title>
<style>body{font-family:system-ui,Tahoma,sans-serif;max-width:720px;margin:24px auto;padding:0 16px;line-height:1.9;color:#18372F}h1,h2{color:#287A68}</style></head><body>
<h1>سياسة الخصوصية — واتساب أبو يمن بلس</h1>
<h2>البيانات التي نجمعها</h2>
<p>عند تسجيل الدخول بحساب Google نحفظ اسمك وبريدك الإلكتروني ومعرّف حسابك في Google. ونحفظ الرسائل التي ترسلها وتستقبلها داخل التطبيق.</p>
<h2>كيف نستخدمها</h2>
<p>نستخدم هذه البيانات فقط لتشغيل التطبيق: إنشاء حسابك، وعرض اسمك لمن تراسله، وتسليم الرسائل. لا نبيع بياناتك ولا نشاركها مع جهات إعلانية.</p>
<h2>الأمان</h2>
<p>تُنقل البيانات عبر اتصال مشفّر (HTTPS) وتُحفظ في قاعدة بيانات على خادمنا. الرسائل غير مشفّرة من طرف إلى طرف، ويمكن للقائمين على الخدمة الوصول إليها تقنياً.</p>
<h2>حذف الحساب</h2>
<p>يمكنك حذف حسابك وجميع رسائلك نهائياً من داخل التطبيق: القائمة ← حذف الحساب. يؤدي الحذف أيضاً إلى إزالة المحادثات المشتركة من عند الطرف الآخر.</p>
<h2>التواصل</h2>
<p>للاستفسار أو طلب حذف بياناتك: ${contact}</p>
</body></html>`);
});

app.use((req, res) => fail(res, 404, 'غير موجود'));
app.use((err, req, res, next) => {
  console.error('[server] request failed:', err && err.code ? err.code : 'error');
  if (res.headersSent) return next(err);
  fail(res, 500, 'حدث خطأ في السيرفر');
});

(async () => {
  for (const sql of SCHEMA) await pool.query(sql);
  app.listen(PORT, () => console.log('[server] listening on ' + PORT));
})().catch((e) => {
  console.error('[server] failed to start:', e && e.message ? e.message : e);
  process.exit(1);
});
