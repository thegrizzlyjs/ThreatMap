// Only the currently deployed source may be rebuilt. No repository URL or
// deployment parameter is taken from a request, even a correctly signed one.
import { createHmac, timingSafeEqual } from 'node:crypto';

const registryId = 1506248133;
const maxBytes = 1024 * 1024;
const freshness = 600;

function registryEvent(payload, event) {
  if (payload?.repository?.id !== registryId || payload.repository.private !== true) return 403;
  if (event === 'ping') return 204;
  if (event !== 'push' || payload.ref !== 'refs/heads/main' || payload.deleted) return 204;
  if (!Array.isArray(payload.commits)) return 400;
  const changed = payload.commits.some((commit) =>
    ['added', 'modified', 'removed'].some((key) =>
      Array.isArray(commit?.[key]) && commit[key].includes('exclusions.json'),
    ),
  );
  return changed ? 202 : 204;
}

export function createRefreshHandler({ revision, token, webhookKey, scheduleKey, send = fetch }) {
  const deliveries = new Map();
  return async function refresh(req) {
    const webhook = req.url === '/_ops/registry';
    const key = webhook ? webhookKey : scheduleKey;
    if (!key || key.length < 32 || !token || !/^[0-9a-f]{40}$/.test(revision)) return 503;
    const signature = req.headers['x-hub-signature-256'];
    if (!/^sha256=[0-9a-f]{64}$/.test(signature)) return 403;
    if (Number(req.headers['content-length']) > maxBytes) return 413;
    const chunks = [];
    let bytes = 0;
    for await (const chunk of req) {
      bytes += chunk.length;
      if (bytes > maxBytes) return 413;
      chunks.push(chunk);
    }
    const body = Buffer.concat(chunks);
    const expected = createHmac('sha256', key).update(body).digest();
    if (!timingSafeEqual(expected, Buffer.from(signature.slice(7), 'hex'))) return 403;

    let payload;
    try {
      payload = JSON.parse(body.toString('utf8'));
    } catch {
      return 400;
    }
    if (webhook) {
      const status = registryEvent(payload, req.headers['x-github-event']);
      if (status !== 202) return status;
    } else if (payload?.action !== 'refresh') {
      return 403;
    }
    const now = Math.floor(Date.now() / 1000);
    const stamp = webhook ? payload.repository.pushed_at : payload.timestamp;
    const seconds = typeof stamp === 'string' ? Date.parse(stamp) / 1000 : stamp;
    if (!Number.isFinite(seconds) || Math.abs(now - seconds) > freshness) return 403;
    for (const [id, until] of deliveries) if (until < now) deliveries.delete(id);
    if (deliveries.has(signature)) return 204;
    deliveries.set(signature, seconds + freshness);

    try {
      const response = await send('https://api.heroku.com/apps/threatmap/builds', {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(7500),
        headers: {
          Authorization: 'Bearer ' + token,
          Accept: 'application/vnd.heroku+json; version=3',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          source_blob: {
            version: revision,
            url: 'https://github.com/thegrizzlyjs/ThreatMap/archive/' + revision + '.tar.gz',
          },
        }),
      });
      if (!response.ok) {
        console.error('Heroku build rejected', response.status);
        deliveries.delete(signature);
        return 502;
      }
      console.log('Heroku build accepted', webhook ? 'registry' : 'schedule');
      return 202;
    } catch {
      deliveries.delete(signature);
      return 502;
    }
  };
}
