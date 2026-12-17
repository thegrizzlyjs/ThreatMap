import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { APIRoute } from 'astro';
import { resolveWebRoot } from '@lib/pipeline-data';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const WORKER_PATH = path.join(
  resolveWebRoot(HERE),
  'node_modules/maplibre-gl/dist/maplibre-gl-csp-worker.js',
);

export const GET: APIRoute = async () => {
  const source = readFileSync(WORKER_PATH, 'utf-8');
  return new Response(source, {
    status: 200,
    headers: { 'Content-Type': 'application/javascript; charset=utf-8' },
  });
};
