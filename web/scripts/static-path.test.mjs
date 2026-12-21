import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { resolveFilePath } from './static-path.mjs';

test('La prévisualisation sert uniquement les fichiers du site compilé', (t) => {
  const temp = mkdtempSync(path.join(tmpdir(), 'threatmap-static-'));
  t.after(() => rmSync(temp, { recursive: true, force: true }));
  const root = path.join(realpathSync(temp), 'dist');
  const sibling = root + '-archive';
  mkdirSync(root);
  mkdirSync(sibling);
  writeFileSync(path.join(root, 'index.html'), '');
  writeFileSync(path.join(root, 'sources.html'), '');
  writeFileSync(path.join(sibling, 'index.html'), '');
  symlinkSync(sibling, path.join(root, 'archive'), 'junction');

  assert.equal(resolveFilePath(root, '/'), path.join(root, 'index.html'));
  assert.equal(resolveFilePath(root, '/sources'), path.join(root, 'sources.html'));
  for (const route of ['/archive/', '/archive/index.html', '/%2e%2e/index.html', '/%ZZ', '/absent']) {
    assert.equal(resolveFilePath(root, route), null, route);
  }
});
