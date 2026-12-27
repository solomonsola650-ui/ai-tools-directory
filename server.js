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

function readBody(req, limit = 10000) {
  return new Promise((resolve) => {
    let data = '';
    req.setEncoding('utf8');
    req.on('data', (chunk) => { data += chunk; if (data.length > limit) req.destroy(); });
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

// ===== ደረጃ 8: የይለፍ ቃል ማደስ እና email ማረጋገጫ (Brevo) =====
const SITE_URL = process.env.RENDER_EXTERNAL_URL || 'https://ai-tools-directory-mvpl.onrender.com';
const mailReady = () => !!(process.env.BREVO_API_KEY && process.env.MAIL_FROM);

async function sendLink(userId, email, purpose, hash, minutes, subject, text) {
  if (!mailReady()) return;
  const token = crypto.randomBytes(32).toString('hex');
  await pool.query(
    `INSERT INTO auth_tokens (user_id, purpose, token_hash, expires_at)
     VALUES ($1, $2, $3, now() + make_interval(mins => $4))`, [userId, purpose, sha256(token), minutes]);
  const res = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: { 'api-key': process.env.BREVO_API_KEY.trim(), 'Content-Type': 'application/json' },
    body: JSON.stringify({ sender: { name: 'AI Tools Directory', email: process.env.MAIL_FROM.trim() },
      to: [{ email }], subject, textContent: `${text}\n\n${SITE_URL}/#${hash}=${token}` })
  });
  if (!res.ok) console.error('Brevo error', res.status, (await res.text()).slice(0, 200));
}

async function useToken(token, purpose) {
  const { rows } = await pool.query(
    `UPDATE auth_tokens SET used_at = now()
     WHERE token_hash = $1 AND purpose = $2 AND used_at IS NULL AND expires_at > now() RETURNING user_id`,
    [sha256(String(token || '')), purpose]);
  return rows[0] ? rows[0].user_id : null;
}

// ===== ደረጃ 9: Google login =====
const googleReady = () => !!(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET);
const redirect = (res, to) => { res.writeHead(302, { Location: to }); res.end(); };

async function google(req, res, route) {
  if (!googleReady()) return redirect(res, '/');
  const clientId = process.env.GOOGLE_CLIENT_ID.trim();
  const redirectUri = SITE_URL + '/api/auth/google/callback';
  if (route === '/google') {
    const state = crypto.randomBytes(16).toString('hex');
    res.setHeader('Set-Cookie', `gstate=${state}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600`);
    return redirect(res, 'https://accounts.google.com/o/oauth2/v2/auth?' + new URLSearchParams({
      client_id: clientId, redirect_uri: redirectUri, response_type: 'code', scope: 'openid email profile', state, prompt: 'select_account' }));
  }
  const q = new URL(req.url, SITE_URL).searchParams;
  const saved = ((req.headers.cookie || '').match(/(?:^|;\s*)gstate=([a-f0-9]{32})/) || [])[1];
  if (!q.get('code') || !saved || q.get('state') !== saved) return redirect(res, '/');
  const reply = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    body: new URLSearchParams({ code: q.get('code'), client_id: clientId, client_secret: process.env.GOOGLE_CLIENT_SECRET.trim(),
      redirect_uri: redirectUri, grant_type: 'authorization_code' })
  });
  const data = await reply.json();
  if (!data.id_token) { console.error('Google error', reply.status, data.error); return redirect(res, '/'); }
  // ቶከኑ በቀጥታ ከGoogle በHTTPS ስለመጣ ይዘቱን እናነባለን
  const p = JSON.parse(Buffer.from(data.id_token.split('.')[1], 'base64url').toString('utf8'));
  if (p.aud !== clientId || !p.email || p.email_verified !== true || p.exp * 1000 < Date.now()) return redirect(res, '/');

  let user = (await pool.query(
    `SELECT u.id, u.status, u.deleted_at FROM oauth_accounts o JOIN users u ON u.id = o.user_id
     WHERE o.provider = 'google' AND o.provider_user_id = $1`, [p.sub])).rows[0];
  if (!user) {
    user = (await pool.query('SELECT id, status, deleted_at, email_verified_at FROM users WHERE email = $1', [p.email])).rows[0];
    if (user && !user.email_verified_at) {
      // ያልተረጋገጠ አካውንት: ሌላ ሰው አስቀድሞ ከፍቶት ሊሆን ስለሚችል የቆየው የይለፍ ቃልና session ይሰረዛል
      await pool.query('UPDATE users SET password_hash = NULL, email_verified_at = now() WHERE id = $1', [user.id]);
      await pool.query('UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL', [user.id]);
    }
    if (!user) {
      let name = String(p.name || p.email.split('@')[0]).trim().slice(0, 60);
      if (name.length < 2) name = 'User';
      user = (await pool.query(
        'INSERT INTO users (name, email, email_verified_at) VALUES ($1, $2, now()) RETURNING id, status', [name, p.email.toLowerCase()])).rows[0];
    }
    await pool.query(
      "INSERT INTO oauth_accounts (user_id, provider, provider_user_id, provider_email) VALUES ($1, 'google', $2, $3) ON CONFLICT DO NOTHING",
      [user.id, p.sub, p.email]);
  }
  if (user.status !== 'active' || user.deleted_at) return redirect(res, '/');
  await startSession(res, user.id);
  return redirect(res, '/');
}

async function auth(req, res, route) {
  if (req.method === 'GET' && (route === '/google' || route === '/google/callback')) return google(req, res, route);
  if (req.method === 'GET' && route === '/me') {
    const token = getToken(req);
    const { rows } = token ? await pool.query(
      `SELECT u.name, u.email FROM sessions s JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > now()
         AND u.status = 'active' AND u.deleted_at IS NULL`, [sha256(token)]) : { rows: [] };
    return json(res, 200, { user: rows[0] || null, google: googleReady(), email: mailReady() });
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
      sendLink(rows[0].id, email, 'verify_email', 'verify', 1440, 'Confirm your email',
        'Open this link to confirm your email (valid 24 hours):').catch((e) => console.error(e.message));
    } catch (err) {
      if (err.code === '23505') return json(res, 409, { error: 'That email is already registered.' });
      throw err;
    }
    return json(res, 201, { user: { name, email } });
  }

  if (route === '/login' || route === '/admin-login') {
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
    if (route === '/admin-login' && !(await isAdmin(u.id))) return json(res, 403, { error: 'This account is not an administrator.' });
    await pool.query('UPDATE users SET failed_login_count = 0, locked_until = NULL, last_login_at = now() WHERE id = $1', [u.id]);
    await startSession(res, u.id);
    return json(res, 200, { user: { name: u.name, email: u.email } });
  }

  if (route === '/forgot') {
    if (!mailReady()) return json(res, 503, { error: 'Email is not configured.' });
    const { rows } = await pool.query(
      `SELECT u.id, (SELECT count(*) FROM auth_tokens t WHERE t.user_id = u.id AND t.purpose = 'password_reset'
         AND t.created_at > now() - interval '1 hour')::int AS recent
       FROM users u WHERE u.email = $1 AND u.status = 'active' AND u.deleted_at IS NULL`, [email]);
    if (rows[0] && rows[0].recent < 3) {
      await sendLink(rows[0].id, email, 'password_reset', 'reset', 60, 'Reset your password',
        'Open this link to choose a new password (valid 1 hour). If you did not ask for this, ignore this email.');
    }
    return json(res, 200, { ok: true });
  }

  if (route === '/reset') {
    if (password.length < 8 || password.length > 128) return json(res, 400, { error: 'Password must be 8-128 characters.' });
    const userId = await useToken(body.token, 'password_reset');
    if (!userId) return json(res, 400, { error: 'This link is invalid or has expired.' });
    const salt = crypto.randomBytes(16);
    const hash = 'scrypt$' + salt.toString('hex') + '$' + (await scrypt(password, salt, 64)).toString('hex');
    await pool.query('UPDATE users SET password_hash = $1, failed_login_count = 0, locked_until = NULL WHERE id = $2', [hash, userId]);
    await pool.query('UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL', [userId]);
    return json(res, 200, { ok: true });
  }

  if (route === '/verify') {
    const userId = await useToken(body.token, 'verify_email');
    if (!userId) return json(res, 400, { error: 'This link is invalid or has expired.' });
    await pool.query('UPDATE users SET email_verified_at = now() WHERE id = $1', [userId]);
    return json(res, 200, { message: 'Email verified. You can sign in now.' });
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
  var box = document.getElementById('auth-modal');
  if (link && box && box.classList.contains('hidden')) link.click();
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

// ===== ደረጃ 5: Admin (tools ማጽደቅ፣ ማስተካከል፣ ማጥፋት) =====
const isAdmin = async (userId) => (await pool.query(
  `SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
   WHERE ur.user_id = $1 AND r.code IN ('super_admin', 'admin')`, [userId])).rows.length > 0;

async function currentUserId(req) {
  const token = getToken(req);
  if (!token) return null;
  const { rows } = await pool.query(
    `SELECT u.id FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > now()
       AND u.status = 'active' AND u.deleted_at IS NULL`, [sha256(token)]);
  return rows[0] ? rows[0].id : null;
}

const toolOut = (r) => ({
  id: r.public_id, name: r.name, category: r.category, description: r.description,
  website: r.website_url, pricing: r.pricing, rating: r.owner_rating && Number(r.owner_rating),
  featured: r.is_featured, status: 'approved', iconClass: r.icon_class,
  createdAt: r.created_at && r.created_at.getTime()
});

async function saveTools(res, list) {
  const db = await pool.connect();
  try {
    await db.query('BEGIN');
    const cats = new Map((await db.query('SELECT id, name FROM categories')).rows.map((c) => [c.name, c.id]));
    const old = new Map((await db.query(
      `SELECT t.public_id, t.name, c.name AS category, t.description, t.website_url, t.pricing,
              t.owner_rating, t.is_featured, t.icon_class
       FROM tools t JOIN categories c ON c.id = t.category_id
       WHERE t.status = 'approved' AND t.deleted_at IS NULL`)).rows.map((r) => [r.public_id, r]));
    const keep = new Set(list.map((t) => String(t.id)));
    const removed = [...old.keys()].filter((id) => !keep.has(id));
    // ጥበቃ: በአንድ ጊዜ ከ10 በላይ አይጠፋም
    if (removed.length > 10) throw Object.assign(new Error(), { user: 'Too many tools would be removed. Refresh and try again.' });

    for (const t of list) {
      const id = String(t.id || '').slice(0, 40);
      const v = [String(t.name || '').trim().slice(0, 80), cats.get(t.category), String(t.description || '').trim().slice(0, 300),
        String(t.website || '').trim() || null, String(t.pricing || 'Freemium').slice(0, 20),
        Number(t.rating) > 0 && Number(t.rating) <= 5 ? Number(t.rating) : null, !!t.featured, t.iconClass || null];
      const o = old.get(id);
      if (o && o.name === v[0] && cats.get(o.category) === v[1] && o.description === v[2] && o.website_url === v[3] &&
          o.pricing === v[4] && (o.owner_rating && Number(o.owner_rating)) === v[5] && o.is_featured === v[6] && o.icon_class === v[7]) continue;
      if (!id || !v[0] || !v[1] || !v[2]) throw Object.assign(new Error(), { user: 'A tool is missing a name, category or description.' });
      if (o) {
        await db.query(`UPDATE tools SET name=$1, category_id=$2, description=$3, website_url=$4, pricing=$5,
          owner_rating=$6, is_featured=$7, icon_class=$8, updated_at=now() WHERE public_id=$9 AND deleted_at IS NULL`, [...v, id]);
      } else {
        const slug = (v[0].toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'tool') + '-' + crypto.randomBytes(4).toString('hex');
        await db.query(`INSERT INTO tools (name, category_id, description, website_url, pricing, owner_rating,
          is_featured, icon_class, public_id, slug, status, published_at)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'approved',now())`, [...v, id, slug]);
      }
    }
    if (removed.length) await db.query(
      'UPDATE tools SET deleted_at = now() WHERE public_id = ANY($1) AND deleted_at IS NULL', [removed]);
    await db.query('COMMIT');
    return json(res, 200, { ok: true });
  } catch (err) {
    await db.query('ROLLBACK');
    if (err.user) return json(res, 400, { error: err.user });
    if (err.code === '23505') return json(res, 409, { error: 'Another tool already uses this website or ID.' });
    throw err;
  } finally {
    db.release();
  }
}

async function admin(req, res, route) {
  const isJson = /^application\/json/.test(req.headers['content-type'] || '');
  if (req.method === 'POST' && route === '/login') return auth(req, res, '/admin-login');
  const userId = await currentUserId(req);
  if (!userId) return json(res, 401, { error: 'Please sign in.' });
  if (!(await isAdmin(userId))) return json(res, 403, { error: 'Not an administrator.' });

  if (req.method === 'GET' && route === '/me') return json(res, 200, { ok: true });
  if (req.method === 'POST' && route === '/logout') return auth(Object.assign(req, { headers: { ...req.headers, 'content-type': 'application/json' } }), res, '/logout');
  if (req.method === 'GET' && route === '/tools') {
    const { rows } = await pool.query(TOOLS_SQL);
    return json(res, 200, { tools: rows.map(toolOut) });
  }
  if (req.method === 'PUT' && route === '/tools' && isJson) {
    const { tools } = await readBody(req, 500000);
    if (!Array.isArray(tools) || !tools.length || tools.length > 1000) return json(res, 400, { error: 'Bad tool list.' });
    return saveTools(res, tools);
  }
  if (req.method === 'GET' && route === '/submissions') {
    const { rows } = await pool.query(
      `SELECT public_id AS id, name, description, website_url AS website,
              CASE status WHEN 'archived' THEN 'rejected' ELSE status END AS status
       FROM tools WHERE submitted_by IS NOT NULL AND deleted_at IS NULL
       ORDER BY (status = 'pending') DESC, created_at DESC LIMIT 100`);
    return json(res, 200, { items: rows });
  }
  const m = route.match(/^\/submissions\/([\w-]{1,40})$/);
  if (m && req.method === 'PATCH' && isJson) {
    const status = { approved: 'approved', rejected: 'archived' }[(await readBody(req)).status];
    if (!status) return json(res, 400, { error: 'Bad status.' });
    await pool.query(
      `UPDATE tools SET status = $1::varchar, published_at = CASE WHEN $1::varchar = 'approved' THEN now() ELSE published_at END,
       updated_at = now() WHERE public_id = $2 AND submitted_by IS NOT NULL AND deleted_at IS NULL`, [status, m[1]]);
    return json(res, 200, { ok: true });
  }
  if (m && req.method === 'DELETE') {
    await pool.query('UPDATE tools SET deleted_at = now() WHERE public_id = $1 AND submitted_by IS NOT NULL', [m[1]]);
    return json(res, 200, { ok: true });
  }
  // ደረጃ 6: Edit Pages
  if (req.method === 'GET' && route === '/pages') {
    const { rows } = await pool.query('SELECT page_key AS key, title, content FROM site_pages');
    return json(res, 200, { pages: rows });
  }
  const p = route.match(/^\/pages\/(privacy|terms|contact)$/);
  if (p && req.method === 'PUT' && isJson) {
    const body = await readBody(req, 60000);
    const title = String(body.title || '').trim();
    const content = String(body.content || '').trim();
    if (!title || title.length > 80 || !content || content.length > 8000) return json(res, 400, { error: 'Title and content are required.' });
    await pool.query(
      `INSERT INTO site_pages (page_key, title, content, updated_by) VALUES ($1, $2, $3, $4)
       ON CONFLICT (page_key) DO UPDATE SET title = $2, content = $3, updated_by = $4, updated_at = now()`,
      [p[1], title, content, userId]);
    return json(res, 200, { ok: true });
  }
  send(res, 404, 'text/plain', 'Not found');
}

// ===== ደረጃ 7: AI ውይይቶችን ማስቀመጥ (እያንዳንዱ ተጠቃሚ የራሱን ብቻ ያያል) =====
const MODES = ['chat', 'text', 'writing', 'coding', 'summarize', 'translate', 'document', 'assistants', 'image'];

async function conversations(req, res, route) {
  const userId = await currentUserId(req);
  if (!userId) return json(res, 401, { error: 'Please sign in first.' });
  const id = (route.match(/^\/(\d{1,15})$/) || [])[1];
  if (route && !id) return json(res, 404, { error: 'Conversation not found.' });

  if (req.method === 'GET' && !id) {
    const { rows } = await pool.query(
      'SELECT id, title, mode, updated_at FROM conversations WHERE user_id = $1 ORDER BY updated_at DESC LIMIT 100', [userId]);
    return json(res, 200, { items: rows.map((r) => ({ ...r, updated_at: r.updated_at.toLocaleString('en-US', { timeZone: 'Africa/Addis_Ababa' }) })) });
  }
  if (req.method === 'GET') {
    const c = (await pool.query(
      `SELECT c.id, c.mode, t.public_id FROM conversations c LEFT JOIN tools t ON t.id = c.tool_id
       WHERE c.id = $1 AND c.user_id = $2`, [id, userId])).rows[0];
    if (!c) return json(res, 404, { error: 'Conversation not found.' });
    const m = await pool.query('SELECT role, content, display FROM conversation_messages WHERE conversation_id = $1 ORDER BY position', [id]);
    return json(res, 200, { id: c.id, mode: c.mode, toolId: c.public_id || '',
      messages: m.rows.map((r) => ({ role: r.role, content: r.content, display: r.display || undefined })) });
  }
  if (req.method === 'DELETE' && id) {
    await pool.query('DELETE FROM conversations WHERE id = $1 AND user_id = $2', [id, userId]);
    return json(res, 200, {});
  }
  if (!((req.method === 'POST' && !id) || (req.method === 'PUT' && id)) ||
      !/^application\/json/.test(req.headers['content-type'] || '')) {
    return json(res, 400, { error: 'Bad request' });
  }

  const body = await readBody(req, 3000000);
  const title = String(body.title || '').trim().slice(0, 100) || 'New chat';
  const mode = MODES.includes(body.mode) ? body.mode : 'chat';
  const messages = (Array.isArray(body.messages) ? body.messages : []).slice(-100)
    .filter((m) => m && (m.role === 'user' || m.role === 'assistant'));
  if (!messages.length) return json(res, 400, { error: 'Nothing to save.' });

  const db = await pool.connect();
  try {
    await db.query('BEGIN');
    const tool = (await db.query('SELECT id FROM tools WHERE public_id = $1 LIMIT 1', [String(body.toolId || '')])).rows[0];
    const saved = id
      ? await db.query('UPDATE conversations SET title=$1, mode=$2, tool_id=$3, updated_at=now() WHERE id=$4 AND user_id=$5 RETURNING id',
        [title, mode, tool ? tool.id : null, id, userId])
      : await db.query('INSERT INTO conversations (title, mode, tool_id, user_id) VALUES ($1,$2,$3,$4) RETURNING id',
        [title, mode, tool ? tool.id : null, userId]);
    if (!saved.rows[0]) { await db.query('ROLLBACK'); return json(res, 404, { error: 'Conversation not found.' }); }
    const cid = saved.rows[0].id;
    await db.query('DELETE FROM conversation_messages WHERE conversation_id = $1', [cid]);
    for (let i = 0; i < messages.length; i++) {
      const m = messages[i];
      await db.query('INSERT INTO conversation_messages (conversation_id, position, role, content, display) VALUES ($1,$2,$3,$4,$5)',
        [cid, i, m.role, String(m.content || '').slice(0, 20000), String(m.display || '').slice(0, 2000) || null]);
    }
    await db.query('COMMIT');
    return json(res, id ? 200 : 201, { id: cid });
  } catch (err) {
    await db.query('ROLLBACK');
    throw err;
  } finally {
    db.release();
  }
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
    const pageKey = req.method === 'GET' && url.match(/^\/api\/pages\/(privacy|terms|contact)$/);
    if (pageKey) {
      const { rows } = await pool.query('SELECT title, content FROM site_pages WHERE page_key = $1', [pageKey[1]]);
      return rows[0] ? json(res, 200, rows[0]) : send(res, 404, 'text/plain', 'Not found');
    }
    if (url === '/api/conversations' || url.startsWith('/api/conversations/')) return await conversations(req, res, url.slice(18));
    if (url.startsWith('/api/admin/')) return await admin(req, res, url.slice(10));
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
