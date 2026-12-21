import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';
import { Readable } from 'node:stream';
import test from 'node:test';
import { createRefreshHandler } from './refresh.mjs';

const key = () => randomBytes(32).toString('hex');
const webhookKey = key();
const scheduleKey = key();
const revision = randomBytes(20).toString('hex');
const now = Math.floor(Date.now() / 1000);
const registry = {
  ref: 'refs/heads/main',
  repository: { id: 1506248133, private: true, pushed_at: now },
  commits: [{ modified: ['exclusions.json'] }],
};
const schedule = { action: 'refresh', timestamp: now };

function request(payload, secret = webhookKey, route = 'registry', event = 'push') {
  const raw = Buffer.from(JSON.stringify(payload));
  return Object.assign(Readable.from([raw]), {
    url: '/_ops/' + route,
    headers: {
      'x-hub-signature-256': 'sha256=' + createHmac('sha256', secret).update(raw).digest('hex'),
      'x-github-event': event,
    },
  });
}

function handler(send) {
  return createRefreshHandler({ revision, token: key(), webhookKey, scheduleKey, send });
}

test('rejects invalid signatures, cross-use, stale requests and unrelated commits', async () => {
  const refresh = handler(() => assert.fail('unexpected deployment'));
  assert.equal(await refresh(request(registry, key())), 403);
  assert.equal(await refresh(request(registry, scheduleKey)), 403);
  assert.equal(await refresh(request(schedule, webhookKey, 'refresh')), 403);
  assert.equal(await refresh(request({ ...registry, repository: { id: 42 } })), 403);
  assert.equal(await refresh(request({ ...registry, ref: 'refs/heads/other' })), 204);
  assert.equal(await refresh(request({ ...registry, commits: [] })), 204);
  assert.equal(await refresh(request(registry, webhookKey, 'registry', 'ping')), 204);
  assert.equal(await refresh(request({ ...schedule, timestamp: now - 900 }, scheduleKey, 'refresh')), 403);
  assert.equal(await refresh(request({ ...registry, extra: 'x'.repeat(1048576) })), 413);
});

test('both triggers rebuild only the running revision and deduplicate deliveries', async () => {
  const builds = [];
  const refresh = handler(async (url, opts) => {
    builds.push([url, JSON.parse(opts.body).source_blob]);
    return { ok: true };
  });
  assert.equal(await refresh(request(registry)), 202);
  assert.equal(await refresh(request(registry)), 204);
  assert.equal(await refresh(request({ ...schedule, url: 'invalid' }, scheduleKey, 'refresh')), 202);
  assert.equal(builds.length, 2);
  for (const [url, source] of builds) {
    assert.equal(url, 'https://api.heroku.com/apps/threatmap/builds');
    assert.equal(source.version, revision);
    assert.equal(source.url, 'https://github.com/thegrizzlyjs/ThreatMap/archive/' + revision + '.tar.gz');
  }
});

test('an upstream error does not acknowledge the event', async () => {
  let first = true;
  const refresh = handler(async () => {
    if (first) { first = false; throw new Error(); }
    return { ok: true };
  });
  assert.equal(await refresh(request(registry)), 502);
  assert.equal(await refresh(request(registry)), 202);
});
