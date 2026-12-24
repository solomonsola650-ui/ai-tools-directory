// ደረጃ 1: ገጹን ማቅረብ እና tools-ን ከdatabase ማንበብ
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const scrypt = require('util').promisify(crypto.scrypt);
const { Pool } = require('pg');

const pool = new Pool({ connectionString: process.env.DATABASE_URL, connectionTimeoutMillis: 15000 });
pool.on('error', (err) => console.error('Database error:', err.message));

const TOOLS_SQL = `
  SELECT t.public_id, t.name, c.name AS category, t.description, t.website_url,
         t.pricing, t.owner_rating, t.is_featured, t.icon_class, t.created_at
  FROM tools t JOIN categories c ON c.id = t.category_id
  WHERE t.status = 'approved' AND t.deleted_at IS NULL
  ORDER BY t.id`;

function send(res, code, type, body) {
  res.writeHead(code, { 'Content-Type': type });
  res.end(body);
}
const json = (res, code, data) => send(res, code, 'application/json; charset=utf-8', JSON.stringify(data));

// ===== ደረጃ 2: ምዝገባ፣ መግባት፣ መውጣት =====
const DAYS_30 = 30 * 24 * 60 * 60;
const sha256 = (v) => crypto.createHash('sha256').update(v).digest('hex');

function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (chunk) => { data += chunk; if (data.length > 10000) req.destroy(); });
    req.on('end', () => { try { resolve(JSON.parse(data) || {}); } catch (e) { resolve({}); } });
  });
}
const getToken = (req) => ((req.headers.cookie || '').match(/(?:^|;\s*)sid=([a-f0-9]{64})/) || [])[1];
const setCookie = (res, value, maxAge) =>
  res.setHeader('Set-Cookie', `sid=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`);

async function startSession(res, userId) {
  const token = crypto.randomBytes(32).toString('hex');
  await pool.query(
    "INSERT INTO sessions (user_id, token_hash, expires_at) VALUES ($1, $2, now() + interval '30 days')",
    [userId, sha256(token)]);
  setCookie(res, token, DAYS_30);
}

async function auth(req, res, route) {
  if (req.method === 'GET' && route === '/me') {
    const token = getToken(req);
    const { rows } = token ? await pool.query(
      `SELECT u.name, u.email FROM sessions s JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > now()
         AND u.status = 'active' AND u.deleted_at IS NULL`, [sha256(token)]) : { rows: [] };
    return json(res, 200, { user: rows[0] || null, google: false, email: false });
  }
  // ሌላ ድረ-ገጽ በተጠቃሚው ስም እንዳይልክ JSON ብቻ እንቀበላለን
  if (req.method !== 'POST' || !/^application\/json/.test(req.headers['content-type'] || '')) {
    return json(res, 400, { error: 'Bad request' });
  }
  const body = await readBody(req);
  const email = String(body.email || '').trim().toLowerCase();
  const password = String(body.password || '');

  if (route === '/register') {
    const name = String(body.name || '').trim();
    if (name.length < 2 || name.length > 60) return json(res, 400, { error: 'Name must be 2-60 characters.' });
    if (email.length > 120 || !/^[^\s@]{1,64}@[^\s@]+\.[^\s@]{2,}$/.test(email)) return json(res, 400, { error: 'Enter a valid email.' });
    if (password.length < 8 || password.length > 128) return json(res, 400, { error: 'Password must be 8-128 characters.' });
    if (body.confirm !== undefined && body.confirm !== password) return json(res, 400, { error: 'Passwords do not match.' });
    const salt = crypto.randomBytes(16);
    const hash = 'scrypt$' + salt.toString('hex') + '$' + (await scrypt(password, salt, 64)).toString('hex');
    try {
      const { rows } = await pool.query(
        'INSERT INTO users (name, email, password_hash) VALUES ($1, $2, $3) RETURNING id', [name, email, hash]);
      await startSession(res, rows[0].id);
    } catch (err) {
      if (err.code === '23505') return json(res, 409, { error: 'That email is already registered.' });
      throw err;
    }
    return json(res, 201, { user: { name, email } });
  }

  if (route === '/login') {
    const { rows } = await pool.query(
      `SELECT id, name, email, password_hash, locked_until > now() AS locked FROM users
       WHERE email = $1 AND status = 'active' AND deleted_at IS NULL`, [email]);
    const u = rows[0];
    if (u && u.locked) return json(res, 429, { error: 'Too many attempts. Try again in 15 minutes.' });
    let ok = false;
    if (u && u.password_hash && password.length <= 128) {
      const [, salt, hex] = u.password_hash.split('$');
      const saved = Buffer.from(hex || '', 'hex');
      ok = saved.length === 64 && crypto.timingSafeEqual(saved, await scrypt(password, Buffer.from(salt, 'hex'), 64));
    }
    if (!ok) {
      if (u) await pool.query(
        `UPDATE users SET failed_login_count = failed_login_count + 1,
           locked_until = CASE WHEN failed_login_count >= 4 THEN now() + interval '15 minutes' END
         WHERE id = $1`, [u.id]);
      return json(res, 401, { error: 'Wrong email or password.' });
    }
    await pool.query('UPDATE users SET failed_login_count = 0, locked_until = NULL, last_login_at = now() WHERE id = $1', [u.id]);
    await startSession(res, u.id);
    return json(res, 200, { user: { name: u.name, email: u.email } });
  }

  if (route === '/logout') {
    const token = getToken(req);
    if (token) await pool.query('UPDATE sessions SET revoked_at = now() WHERE token_hash = $1', [sha256(token)]);
    setCookie(res, '', 0);
    return json(res, 200, {});
  }
  return json(res, 400, { error: 'This feature is not available yet.' });
}

// ===== ያልተመዘገበ ሰው የምዝገባ/መግቢያ ሳጥኑን ብቻ ያያል =====
const GATE = `
<style id="gate-css">
  body > *:not(#auth-modal) { display: none !important; }
  #auth-modal { display: flex !important; }
</style>
<script>
(function () {
  var link = document.getElementById('auth-menu-link');
  if (link) link.click();
  var timer = setInterval(function () {
    if (link && link.textContent.indexOf('Account:') === 0) {
      document.getElementById('gate-css').remove();
      clearInterval(timer);
    }
  }, 300);
})();
</script>
`;

async function isSignedIn(req) {
  const token = getToken(req);
  if (!token) return false;
  const { rows } = await pool.query(
    `SELECT 1 FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > now()
       AND u.status = 'active' AND u.deleted_at IS NULL`, [sha256(token)]);
  return rows.length > 0;
}

async function sendPage(req, res) {
  let page = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
  if (!(await isSignedIn(req))) {
    const end = page.lastIndexOf('</body>');
    page = page.slice(0, end) + GATE + page.slice(end);
  }
  res.setHeader('Cache-Control', 'no-store');
  send(res, 200, 'text/html; charset=utf-8', page);
}

// ===== ደረጃ 3: newsletter =====
async function newsletter(req, res) {
  if (!/^application\/json/.test(req.headers['content-type'] || '')) return json(res, 400, { error: 'Bad request' });
  const email = String((await readBody(req)).email || '').trim().toLowerCase();
  if (email.length > 120 || !/^[^\s@]{1,64}@[^\s@]+\.[^\s@]{2,}$/.test(email)) return json(res, 400, { error: 'Enter a valid email.' });
  await pool.query(
    `INSERT INTO newsletter_subscribers (email) VALUES ($1)
     ON CONFLICT (email) DO UPDATE SET status = 'subscribed', unsubscribed_at = NULL, updated_at = now()`, [email]);
  return json(res, 200, { ok: true });
}

// ===== ደረጃ 4: አዲስ tool ማስገባት (status = pending, ባለቤቱ እስኪያጸድቅ አይታይም) =====
async function submitTool(req, res) {
  if (!/^application\/json/.test(req.headers['content-type'] || '')) return json(res, 400, { error: 'Bad request' });
  const token = getToken(req);
  const me = token ? await pool.query(
    `SELECT u.id FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > now()
       AND u.status = 'active' AND u.deleted_at IS NULL`, [sha256(token)]) : { rows: [] };
  if (!me.rows[0]) return json(res, 401, { error: 'Please sign in first.' });
  const userId = me.rows[0].id;

  const body = await readBody(req);
  const name = String(body.name || '').trim();
  const description = String(body.description || '').trim();
  const pricing = String(body.pricing || 'Freemium').trim().slice(0, 20) || 'Freemium';
  let url = null;
  try { url = new URL(String(body.website || '')); } catch (e) { url = null; }
  if (name.length < 2 || name.length > 80) return json(res, 400, { error: 'Name must be 2-80 characters.' });
  if (description.length < 10 || description.length > 300) return json(res, 400, { error: 'Description must be 10-300 characters.' });
  if (!url || !/^https?:$/.test(url.protocol) || url.href.length > 300) return json(res, 400, { error: 'Enter a valid web address.' });

  const recent = await pool.query(
    "SELECT count(*)::int AS n FROM tools WHERE submitted_by = $1 AND created_at > now() - interval '1 hour'", [userId]);
  if (recent.rows[0] && recent.rows[0].n >= 5) return json(res, 429, { error: 'Too many submissions. Try again later.' });

  const category = await pool.query('SELECT id FROM categories WHERE name = $1 AND is_active', [String(body.category || '')]);
  if (!category.rows[0]) return json(res, 400, { error: 'Choose a valid category.' });

  const id = crypto.randomBytes(6).toString('hex');
  const slug = (name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'tool') + '-' + id;
  try {
    await pool.query(
      `INSERT INTO tools (public_id, slug, name, category_id, description, website_url, pricing, status, submitted_by)
       VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', $8)`,
      ['t-' + id, slug, name, category.rows[0].id, description, url.href, pricing, userId]);
  } catch (err) {
    if (err.code === '23505') return json(res, 409, { error: 'A tool with this website was already submitted.' });
    throw err;
  }
  return json(res, 201, { ok: true });
}

http.createServer(async (req, res) => {
  const url = req.url.split('?')[0];
  try {
    if (req.method === 'GET' && (url === '/' || url === '/index.html')) {
      return await sendPage(req, res);
    }
    if (req.method === 'GET' && url === '/api/tools') {
      const { rows } = await pool.query(TOOLS_SQL);
      return json(res, 200, {
        tools: rows.map((r) => ({
          id: r.public_id, name: r.name, category: r.category, description: r.description,
          website: r.website_url, pricing: r.pricing, rating: r.owner_rating && Number(r.owner_rating),
          featured: r.is_featured, status: 'approved', iconClass: r.icon_class,
          createdAt: r.created_at.getTime()
        }))
      });
    }
    if (req.method === 'POST' && url === '/api/newsletter') return await newsletter(req, res);
    if (req.method === 'POST' && url === '/api/submit') return await submitTool(req, res);
    if (url.startsWith('/api/auth/')) return await auth(req, res, url.slice(9));
    if (req.method === 'GET' && url === '/api/health') {
      return json(res, 200, { chat: false, image: false, newsletter: true });
    }
    // ገና ያልተጻፉ አድራሻዎች: ገጹ በራሱ አማራጭ እንዲቀጥል ተራ 404 ይመለሳል
    send(res, 404, 'text/plain', 'Not found');
  } catch (err) {
    console.error(err.message);
    json(res, 500, { error: 'Server error' });
  }
}).listen(process.env.PORT || 3000, () => console.log('Server started'));
