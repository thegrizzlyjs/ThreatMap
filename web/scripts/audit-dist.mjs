import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const DIST_DIR = path.resolve(SCRIPTS_DIR, '../dist');
const ASTRO_DIR = path.join(DIST_DIR, '_astro');

function walkFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

// 1. Store TypeScript ultra-léger < 2 KB (2048 octets)
const astroAssets = readdirSync(ASTRO_DIR);
const storeChunkName = astroAssets.find(
  (name) => name.startsWith('filterStore') && name.endsWith('.js'),
);
assert.ok(storeChunkName, 'Chunk filterStore*.js introuvable dans dist/_astro/');
const storeBytes = statSync(path.join(ASTRO_DIR, storeChunkName)).size;
assert.ok(
  storeBytes < 2048,
  `Le store filterStore (${storeBytes} octets) dépasse la limite stricte de 2048 octets`,
);
console.log(`OK store size: ${storeChunkName} = ${storeBytes} bytes (< 2048 B)`);

// 2. Vérification CSP stricte dans dist/_headers & balises <meta>
const headersPath = path.join(DIST_DIR, '_headers');
const headersText = readFileSync(headersPath, 'utf-8');
assert.ok(headersText.includes("default-src 'self'"), 'CSP _headers: default-src self manquant');
assert.ok(headersText.includes("connect-src 'self'"), 'CSP _headers: connect-src self manquant');
assert.ok(headersText.includes("object-src 'none'"), 'CSP _headers: object-src none manquant');
assert.ok(headersText.includes("worker-src 'self'"), 'CSP _headers: worker-src self manquant');
assert.ok(headersText.includes("script-src 'none'"), 'CSP _headers: script-src none manquant pour pages statiques');
assert.ok(!headersText.includes("'unsafe-inline'"), "CSP interdit 'unsafe-inline'");
assert.ok(!headersText.includes("'unsafe-eval'"), "CSP interdit 'unsafe-eval'");
console.log('OK dist/_headers CSP directives verified');

// 3. Audit de la présence des endpoints MapLibre CSP & vecteurs
for (const rel of [
  'map-data/departments.geojson',
  'map-data/incidents.geojson',
  'map-data/vectors-data.json',
  'map-data/maplibre-gl-csp-worker.js',
]) {
  const full = path.join(DIST_DIR, rel);
  assert.ok(statSync(full).size > 0, `Artéfact manquant ou vide : ${rel}`);
}
console.log('OK map-data endpoints & MapLibre CSP worker present');

// 4. Audit des pages HTML compilées (0 KB JS sur les pages éditoriales, CSP meta, zéro ressource distante)
const allFiles = walkFiles(DIST_DIR);
const htmlFiles = allFiles.filter((file) => file.endsWith('.html'));
const stats = JSON.parse(readFileSync(path.join(DIST_DIR, 'data/stats.json'), 'utf8'));
assert.equal(htmlFiles.length, 7 + stats.incidents_total);

const incidentHtmlFiles = htmlFiles.filter((file) =>
  file.includes(`${path.sep}incidents${path.sep}`),
);
assert.equal(incidentHtmlFiles.length, stats.incidents_total);

// Aucun ancien identifiant ne doit subsister après un retrait.
const readJson = (relative) => JSON.parse(readFileSync(path.join(DIST_DIR, relative), 'utf8'));
const published = readJson('data/incidents.geojson').features;
const allowedIds = new Set(published.map((incident) => incident.id));
const map = readJson('map-data/incidents.geojson');
const vectors = readJson('map-data/vectors-data.json');
assert.equal(allowedIds.size, stats.incidents_total);
for (const item of [...map.features, ...map.unlocated, ...vectors.incidents, ...readJson('data/feed.json').incidents]) {
  assert.ok(allowedIds.has(item.id), 'Incident absent des exports filtrés');
}
for (const id of allowedIds) {
  assert.match(id, /^inc-[0-9a-f]{16}$/);
  assert.ok(statSync(path.join(DIST_DIR, 'incidents', id, 'index.html')).isFile());
}

const zeroJsHtmlFiles = htmlFiles.filter(
  (file) =>
    file.endsWith(`${path.sep}sources${path.sep}index.html`) ||
    file.endsWith(`${path.sep}methodologie${path.sep}index.html`) ||
    file.endsWith(`${path.sep}a-propos${path.sep}index.html`) ||
    file.endsWith(`${path.sep}mentions-legales${path.sep}index.html`) ||
    file.endsWith(`${path.sep}droit-de-reponse${path.sep}index.html`) ||
    file.includes(`${path.sep}incidents${path.sep}`),
);

for (const file of zeroJsHtmlFiles) {
  const html = readFileSync(file, 'utf-8');
  assert.ok(!/<script\b/i.test(html), `Balise <script détectée sur page 0-JS : ${file}`);
  assert.ok(!html.toLowerCase().includes('maplibre'), `Référence MapLibre détectée sur ${file}`);
}
console.log(`OK 0 KB JS verified on ${zeroJsHtmlFiles.length} static pages`);

for (const file of htmlFiles) {
  const html = readFileSync(file, 'utf-8');
  assert.ok(
    /http-equiv=["']content-security-policy["']/i.test(html),
    `Balise CSP manquante dans ${file}`,
  );
  for (const [, ref] of html.matchAll(/(?:href|src)="(\/[^"]*)"/g)) {
    const link = new URL(ref, 'https://local.invalid');
    assert.equal(link.origin, 'https://local.invalid');
    const target = path.join(DIST_DIR, link.pathname, link.pathname.endsWith('/') ? 'index.html' : '');
    assert.ok(statSync(target).isFile(), 'Lien cassé dans ' + file + ' : ' + ref);
  }
  assert.ok(!/<script[^>]+src=["']https?:\/\//i.test(html), `Script distant détecté dans ${file}`);
  assert.ok(!/<link[^>]+href=["']https?:\/\//i.test(html), `Feuille distante détectée dans ${file}`);
}

// 5. Étanchéité éthique sur 100 % des fiches incidents générées
for (const file of incidentHtmlFiles) {
  const html = readFileSync(file, 'utf-8');
  assert.match(html, /REVENDICATION NON VÉRIFIÉE|CONFIRMÉ ANSSI \/ CERT|CONFIRMÉ PUBLIQUEMENT|Démenti publiquement/);
  assert.ok(html.includes('claimed by '), `Mention "claimed by " manquante dans ${file}`);
  assert.ok(
    html.includes("Revendiqué n'est pas confirmé"),
    `Disclaimer éthique manquant dans ${file}`,
  );
  assert.ok(html.includes('/droit-de-reponse/'), `Lien droit de réponse manquant dans ${file}`);
  assert.ok(
    !/(?:href=["'][^"']*\.onion|[a-z0-9-]{2,63}\.onion\b)/i.test(html),
    `Domaine ou lien .onion interdit dans ${file}`,
  );
  assert.ok(!/document\.cookie|localStorage|sessionStorage/i.test(html));
}
console.log(`OK ethical audit passed across all ${incidentHtmlFiles.length} incident pages`);

// 6. Vie privée sur les bundles applicatifs (zéro cookie/storage)
for (const file of allFiles) {
  if ((file.endsWith('.js') || file.endsWith('.mjs')) && !path.basename(file).includes('maplibre')) {
    const js = readFileSync(file, 'utf-8');
    assert.ok(!/document\.cookie|localStorage|sessionStorage/.test(js), `Stockage interdit dans ${file}`);
  }
}
console.log('OK privacy audit passed across all app bundles');
