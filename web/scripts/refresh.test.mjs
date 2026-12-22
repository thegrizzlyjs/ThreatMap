import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';
import { Readable } from 'node:stream';
import test from 'node:test';
import { createRefreshHandler } from './refresh.mjs';

const key = () => randomBytes(32).toString('hex');
const webhookKey = key();
const scheduleKey = key();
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

function handler(enqueue) {
  return createRefreshHandler({ webhookKey, scheduleKey, enqueue });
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

test('only a fixed trigger name is forwarded, once per signed delivery', async () => {
  const events = [];
  const refresh = handler((reason) => events.push(reason));
  assert.equal(await refresh(request(registry)), 202);
  assert.equal(await refresh(request(registry)), 204);
  assert.equal(await refresh(request({ ...schedule, url: 'invalid' }, scheduleKey, 'refresh')), 202);
  assert.deepEqual(events, ['registry', 'schedule']);
});

test('a queue failure does not acknowledge the event', async () => {
  let first = true;
  const refresh = handler(() => {
    if (first) { first = false; throw new Error(); }
  });
  assert.equal(await refresh(request(registry)), 503);
  assert.equal(await refresh(request(registry)), 202);
});

test('serializes refreshes and discards a build superseded by a withdrawal', async () => {
  const { createQueue } = await import('./runtime.mjs');
  const completions = [];
  const state = [];
  const enqueue = createQueue({
    compile: () => new Promise((resolve) => completions.push(resolve)),
    publish: () => state.push('published'),
    pause: () => state.push('paused'),
    report: (reason, ok) => state.push([reason, ok]),
  });
  enqueue('schedule');
  enqueue('registry');
  enqueue('registry');
  assert.equal(completions.length, 1);
  completions.shift()();
  await Promise.resolve();
  assert.deepEqual(state, ['paused', 'paused']);
  completions.shift()();
  await Promise.resolve();
  assert.deepEqual(state.slice(2), ['published', ['registry', true]]);
});

test('never publishes failed builds and accepts a later retry', async () => {
  const { createQueue } = await import('./runtime.mjs');
  const state = [];
  const enqueue = createQueue({
    compile: async () => { if (!state.length) throw new Error(); },
    publish: () => state.push('published'),
    pause: () => {},
    report: (_, ok) => state.push(ok),
  });
  enqueue('startup');
  await Promise.resolve();
  enqueue('schedule');
  await Promise.resolve();
  assert.deepEqual(state, [false, 'published', true]);
});

test('only a new signed schedule authorizes one short national count window', async () => {
  const events = [];
  const refresh = handler((...args) => events.push(args));
  const timestamp = Math.floor(Date.now() / 1000) + 1;
  const count = {action: 'refresh', timestamp, national: true};
  assert.equal(await refresh(request({...count,timestamp:timestamp-10},scheduleKey,'refresh')),429);
  assert.equal(await refresh(request(count,scheduleKey,'refresh')),202);
  assert.equal(await refresh(request(count,scheduleKey,'refresh')),204);
  assert.equal(await refresh(request({...count,timestamp:timestamp+1},scheduleKey,'refresh')),429);
  assert.equal(await refresh(request({...registry,national:true})),202);
  assert.deepEqual(events,[['schedule',timestamp+300],['registry']]);
});
