import { execFile } from 'node:child_process';
import { mkdtempSync, renameSync, rmSync } from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';

const execute = promisify(execFile);

// Astro writes only to dist. A generation becomes visible in a single synchronous
// switch after both the audit and the final check of the registry revision.
export function stage(webRoot) {
  const dir = mkdtempSync(path.join(webRoot, '.live-'));
  const published = path.join(dir, 'site');
  renameSync(path.join(webRoot, 'dist'), published);
  return { dir, published };
}

export async function build(webRoot) {
  const env = { ...process.env };
  delete env.THREATMAP_REFRESH_SECRET;
  delete env.THREATMAP_WEBHOOK_SECRET;
  await execute('bash', ['scripts/heroku-build.sh', '--refresh'], {
    cwd: path.dirname(webRoot),
    env,
    timeout: 600_000,
  });
}

export function createQueue({ compile, publish, pause, report }) {
  let running = false;
  let pending;
  async function drain() {
    running = true;
    while (pending) {
      const reason = pending;
      pending = undefined;
      try {
        await compile();
        if (!pending) {
          publish();
          report(reason, true);
        }
      } catch (error) {
        report(reason, false, error);
      }
    }
    running = false;
  }
  return (reason) => {
    if (reason !== 'schedule') pause();
    pending = reason;
    if (!running) void drain();
  };
}

export function retire(generation) {
  rmSync(generation.dir, { recursive: true, force: true });
}
