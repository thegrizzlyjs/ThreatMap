import { existsSync, readFileSync, realpathSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveFilePath } from './static-path.mjs';

const SCRIPTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const DIST_DIR = realpathSync(path.resolve(SCRIPTS_DIR, '../dist'));
const PORT = Number.parseInt(process.env['PORT'] ?? '4322', 10);
const HOST = process.env['HOST'] ?? (process.env['DYNO'] ? '0.0.0.0' : '127.0.0.1');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.geojson': 'application/geo+json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
};

/** Lit les règles de réponse HTTP du fichier _headers. */
function parseHeadersFile(headersPath) {
  if (!existsSync(headersPath)) {
    return [];
  }
  const rules = [];
  const lines = readFileSync(headersPath, 'utf-8').split(/\r?\n/);
  let currentRule = null;

  for (const line of lines) {
    if (!line.trim()) {
      currentRule = null;
      continue;
    }
    if (!line.startsWith(' ') && !line.startsWith('\t')) {
      currentRule = { pattern: line.trim(), headers: {} };
      rules.push(currentRule);
    } else if (currentRule) {
      const colon = line.indexOf(':');
      if (colon > 0) {
        const key = line.slice(0, colon).trim();
        const val = line.slice(colon + 1).trim();
        currentRule.headers[key] = val;
      }
    }
  }
  return rules;
}

/** Compare le chemin à une règle exacte ou à un préfixe terminé par un joker. */
function matchPattern(pattern, pathname) {
  if (pattern === '/*') return true;
  if (pattern.endsWith('/*')) {
    const prefix = pattern.slice(0, -1);
    return pathname.startsWith(prefix);
  }
  return pathname === pattern;
}

const headerRules = parseHeadersFile(path.join(DIST_DIR, '_headers'));

const server = http.createServer((req, res) => {
  const method = (req.method ?? 'GET').toUpperCase();
  if (method !== 'GET' && method !== 'HEAD') {
    res.writeHead(405, { Allow: 'GET, HEAD', 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('405 Method Not Allowed');
    return;
  }

  let url;
  try {
    url = new URL(req.url ?? '/', `http://${HOST}:${PORT}`);
  } catch {
    res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('400 Bad Request');
    return;
  }

  const filePath = resolveFilePath(DIST_DIR, url.pathname);

  const responseHeaders = {};
  for (const rule of headerRules) {
    if (matchPattern(rule.pattern, url.pathname)) {
      Object.assign(responseHeaders, rule.headers);
    }
  }

  if (!filePath) {
    res.writeHead(404, { ...responseHeaders, 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(method === 'HEAD' ? undefined : '404 Not Found');
    return;
  }

  const ext = path.extname(filePath).toLowerCase();
  const contentType = MIME_TYPES[ext] ?? 'application/octet-stream';
  const body = readFileSync(filePath);
  res.writeHead(200, {
    ...responseHeaders,
    'Content-Type': contentType,
    'Content-Length': String(body.byteLength),
  });
  res.end(method === 'HEAD' ? undefined : body);
});

server.listen(PORT, HOST, () => {
  process.stdout.write(`ThreatMap static CSP server listening on http://${HOST}:${PORT}/\n`);
});
