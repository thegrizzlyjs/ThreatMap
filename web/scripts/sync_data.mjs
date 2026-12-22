import { execFileSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { deepStrictEqual, ok } from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../', import.meta.url));
const source = path.resolve(root, process.env.CYBERCARTE_EXPORT_DIR || 'web/data');
const target = path.join(root, 'web/public/data');
const staging = mkdtempSync(path.join(root, 'web/.sync-'));
const python = path.join(
  root,
  '.venv',
  process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python',
);
const names = ['stats.json', 'feed.json', 'incidents.geojson', 'departements.geojson'];

try {
  const [stats, feed, incidents, departments] = names.map((name) => {
    const raw = readFileSync(path.join(source, name), 'utf8');
    const doc = JSON.parse(raw);
    writeFileSync(path.join(staging, name), raw);
    return doc;
  });
  execFileSync(
    existsSync(python) ? python : 'python3',
    ['-m', 'pipeline', 'valider-exportations'],
    {
      cwd: root,
      stdio: 'inherit',
      env: { ...process.env, CYBERCARTE_EXPORT_DIR: staging },
    },
  );
  const successful = new Set(stats.sources.filter((s) => s.last_success).map((s) => s.source));
  ok(
    stats.sources.some((s) => s.last_status === 'success' && s.last_success),
    'Aucune collecte réussie',
  );
  const features = incidents.features;
  if (stats.national_claims) {
    ok(successful.has('ransomware.live') && !features.length && !feed.incidents.length,
      'Synthèse nationale incompatible avec les fiches individuelles');
  }
  if (process.env.DYNO || process.env.SOURCE_VERSION) {
    ok(!features.length && !feed.incidents.length, 'Publication individuelle désactivée sur Heroku');
  }
  ok(new Set(features.map((f) => f.id)).size === features.length, 'Identifiants dupliqués');
  ok(
    features.length === stats.incidents_total &&
      features.filter((f) => f.geometry).length === stats.incidents_located,
    'Totaux incidents incohérents',
  );
  ok(!features.length || successful.has('ransomware.live'), 'Provenance des incidents manquante');
  for (const f of features) {
    const p = f.properties;
    ok(
      f.id === p.id &&
        p.claim_label.startsWith('claimed by ') &&
        p.sources.some((s) => successful.has(s.name)),
      'Attribution ou source incohérente',
    );
  }
  deepStrictEqual(
    feed.incidents,
    features.slice(0, 200).map((f) => f.properties),
  );
  for (const key of ['vulnerabilities', 'advisories']) {
    ok(feed[key].length === Math.min(200, stats[key + '_total']), 'Total incohérent pour ' + key);
    ok(
      feed[key].every((item) => successful.has(item.source_name)),
      'Source inconnue dans ' + key,
    );
  }
  const seen = new Set();
  for (const item of feed.bulletins) {
    const key = item.source + '/' + item.id;
    ok(!seen.has(key) && successful.has(item.source) && Object.hasOwn(stats.bulletin_totals, item.source),
      'Bulletin dupliqué ou sans provenance');
    seen.add(key);
  }
  for (const [source, total] of Object.entries(stats.bulletin_totals)) {
    const rows = feed.bulletins.filter(item => item.source === source);
    const count = rows.reduce((sum, item) => sum + item.count, 0);
    ok(successful.has(source) && rows.length <= 200 && count <= total &&
      (rows.length === 200 || count === total), 'Totaux incohérents pour ' + source);
  }
  const { generated_at, ...geometry } = departments;
  deepStrictEqual(
    geometry,
    JSON.parse(readFileSync(path.join(root, 'web/geo/departements.geojson'), 'utf8')),
  );
  const ready = path.join(staging, 'ready');
  mkdirSync(ready);
  for (const name of names) renameSync(path.join(staging, name), path.join(ready, name));
  const previous = path.join(staging, 'previous');
  if (existsSync(target)) renameSync(target, previous);
  try {
    renameSync(ready, target);
  } catch (error) {
    if (existsSync(previous)) renameSync(previous, target);
    throw error;
  }
  console.log('Exports synchronisés', generated_at);
} finally {
  rmSync(staging, { recursive: true, force: true });
}
