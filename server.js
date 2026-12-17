import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';

const port = Number(process.env.PORT) || 3000;
const host = '0.0.0.0';
const docsRoot = path.resolve('docs');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.gif': 'image/gif',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
};

async function getStatusPayload() {
  let ciReceipt = 'https://github.com/ARYAN007H/zipR/actions';
  let benchSchema = 'zipr-bench-v2';
  try {
    const raw = await fs.readFile(path.join(docsRoot, 'data', 'benchmarks.json'), 'utf8');
    const parsed = JSON.parse(raw);
    if (typeof parsed.ci_url === 'string' && parsed.ci_url.startsWith('https://')) {
      ciReceipt = parsed.ci_url;
    }
    if (typeof parsed.schema === 'string') {
      benchSchema = parsed.schema;
    }
  } catch {
    // Fallback to Actions index if receipt file is unavailable
  }

  return {
    name: 'zipR',
    version: '0.1.0',
    status: 'ok',
    repository: 'https://github.com/ARYAN007H/zipR',
    runtime: 'native-rust-gpui',
    supported_formats_count: 59,
    benchmark_schema: benchSchema,
    ci_receipt: ciReceipt,
  };
}

const server = http.createServer(async (req, res) => {
  const urlPath = (req.url || '/').split('?')[0];
  res.setHeader('X-Content-Type-Options', 'nosniff');

  if (urlPath === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ ok: true, name: 'zipR', version: '0.1.0' }));
    return;
  }

  if (urlPath === '/api/status') {
    const payload = await getStatusPayload();
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify(payload, null, 2));
    return;
  }

  const relPath = urlPath === '/' ? 'index.html' : urlPath.replace(/^\/+/, '');
  const resolved = path.resolve(docsRoot, relPath);

  if (!resolved.startsWith(docsRoot + path.sep) && resolved !== path.join(docsRoot, 'index.html')) {
    res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Forbidden');
    return;
  }

  try {
    const data = await fs.readFile(resolved);
    const ext = path.extname(resolved).toLowerCase();
    res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
    res.end(data);
  } catch {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not found');
  }
});

server.listen(port, host, () => {
  console.log(`zipR preview server listening on http://${host}:${port}`);
});
