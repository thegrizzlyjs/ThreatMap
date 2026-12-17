import { existsSync, readFileSync, statSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const DIST_DIR = path.resolve(SCRIPTS_DIR, '../dist');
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
  const safePath = path.normalize(decodeURIComponent(pathname)).replace(/^(\.\.[/\\])+/, '');
  let candidate = path.join(DIST_DIR, safePath);
  if (existsSync(candidate) && statSync(candidate).isDirectory()) {
    candidate = path.join(candidate, 'index.html');
  } else if (!existsSync(candidate) && existsSync(`${candidate}.html`)) {
    candidate = `${candidate}.html`;
  }
  if (!candidate.startsWith(DIST_DIR) || !existsSync(candidate) || statSync(candidate).isDirectory()) {
    return null;
  }
  return candidate;
}

const headerRules = parseHeadersFile(path.join(DIST_DIR, '_headers'));

const server = http.createServer((req, res) => {
  const url = new URL(req.url ?? '/', `http://${HOST}:${PORT}`);
  const filePath = resolveFilePath(url.pathname);

  const responseHeaders = {};
  for (const rule of headerRules) {
    if (matchPattern(rule.pattern, url.pathname)) {
      Object.assign(responseHeaders, rule.headers);
    }
  }

  if (!filePath) {
    res.writeHead(404, { ...responseHeaders, 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('404 Not Found');
    return;
  }

  const ext = path.extname(filePath).toLowerCase();
  const contentType = MIME_TYPES[ext] ?? 'application/octet-stream';
  const body = readFileSync(filePath);
  res.writeHead(200, { ...responseHeaders, 'Content-Type': contentType });
  res.end(body);
});

server.listen(PORT, HOST, () => {
  process.stdout.write(`ThreatMap static CSP server listening on http://${HOST}:${PORT}/\n`);
});
