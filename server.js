// ደረጃ 1: ገጹን ማቅረብ እና tools-ን ከdatabase ማንበብ
const http = require('http');
const fs = require('fs');
const path = require('path');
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

http.createServer(async (req, res) => {
  const url = req.url.split('?')[0];
  try {
    if (req.method === 'GET' && (url === '/' || url === '/index.html')) {
      return send(res, 200, 'text/html; charset=utf-8', fs.readFileSync(path.join(__dirname, 'index.html')));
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
    if (req.method === 'GET' && url === '/api/health') {
      return json(res, 200, { chat: false, image: false, newsletter: false });
    }
    // ገና ያልተጻፉ አድራሻዎች: ገጹ በራሱ አማራጭ እንዲቀጥል ተራ 404 ይመለሳል
    send(res, 404, 'text/plain', 'Not found');
  } catch (err) {
    console.error(err.message);
    json(res, 500, { error: 'Server error' });
  }
}).listen(process.env.PORT || 3000, () => console.log('Server started'));
