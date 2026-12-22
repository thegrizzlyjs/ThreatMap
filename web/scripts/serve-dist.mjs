import { existsSync, readFileSync, statSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build, createQueue, retire, stage } from './runtime.mjs';
import { createRefreshHandler } from './refresh.mjs';

const SCRIPTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.resolve(SCRIPTS_DIR, '..');
const onDyno = Boolean(process.env.DYNO);
let live = onDyno ? stage(webRoot) : { published: path.join(webRoot, 'dist') };
let paused = false;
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

function matchPattern(pattern, pathname) {
  if (pattern === '/*') return true;
  if (pattern.endsWith('/*')) {
    const prefix = pattern.slice(0, -1);
    return pathname.startsWith(prefix);
  }
  return pathname === pattern;
}

function resolveFilePath(pathname) {
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  const safePath = path.normalize(decoded).replace(/^(\.\.[/\\])+/, '');
  let candidate = path.join(live.published, safePath);
  if (existsSync(candidate) && statSync(candidate).isDirectory()) {
    candidate = path.join(candidate, 'index.html');
  } else if (!existsSync(candidate) && existsSync(`${candidate}.html`)) {
    candidate = `${candidate}.html`;
  }
  const insideDist = candidate === live.published || candidate.startsWith(`${live.published}${path.sep}`);
  if (!insideDist || !existsSync(candidate) || statSync(candidate).isDirectory()) {
    return null;
  }
  return candidate;
}

function loadGeneration(dir) {
  const rules = parseHeadersFile(path.join(dir, '_headers'));
  const stats = JSON.parse(readFileSync(path.join(dir, 'data/stats.json'), 'utf8'));
  if (!rules.length || !stats.generated_at) throw new Error('Invalid generation');
  return { rules, stats };
}
let { rules: headerRules, stats } = loadGeneration(live.published);

const enqueue = onDyno ? createQueue({
  compile: (countUntil) => build(webRoot, countUntil),
  pause: () => {
    // At boot or upon withdrawal, never serve old claims until the registry is checked.
    if (stats.incidents_total > 0 || stats.national_claims) paused = true;
  },
  publish: () => {
    const next = stage(webRoot);
    const previous = live;
    ({ rules: headerRules, stats } = loadGeneration(next.published));
    live = next;
    paused = false;
    retire(previous);
  },
  report: (reason, success, err) => {
    if (success) console.log('Published', reason, stats.generated_at);
    else {
      const phase = err?.stderr?.match(/refresh-stage=(registry|pipeline|astro|verify)/)?.[1];
      console.error('Refresh failed', reason, phase ?? 'validation', err?.code ?? 'unknown');
    }
  },
}) : undefined;
const refresh = createRefreshHandler({
  webhookKey: process.env.THREATMAP_WEBHOOK_SECRET,
  scheduleKey: process.env.THREATMAP_REFRESH_SECRET,
  enqueue,
});

const server = http.createServer((req, res) => {
  const method = (req.method ?? 'GET').toUpperCase();
  if (method === 'POST' && (req.url === '/_ops/registry' || req.url === '/_ops/refresh')) {
    void refresh(req).catch(() => 400).then((status) => {
      res.writeHead(status, { 'Cache-Control': 'no-store' });
      res.end();
    });
    return;
  }
  if (method !== 'GET' && method !== 'HEAD') {
    res.writeHead(405, { Allow: 'GET, HEAD', 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('405 Method Not Allowed');
    return;
  }

  if (paused) {
    res.writeHead(503, { 'Retry-After': '30', 'Cache-Control': 'no-store' });
    res.end();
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

  const filePath = resolveFilePath(url.pathname);

  const responseHeaders = { 'Cache-Control': 'no-cache' };
  for (const rule of headerRules) {
    if (matchPattern(rule.pattern, url.pathname)) {
      Object.assign(responseHeaders, rule.headers);
    }
  }

  if (url.pathname.startsWith('/map-data/')) responseHeaders['Cache-Control'] = 'no-cache';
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
  enqueue?.('startup');
  process.stdout.write(`ThreatMap static CSP server listening on http://${HOST}:${PORT}/\n`);
});
