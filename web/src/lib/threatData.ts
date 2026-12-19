import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { getIncidentSlug } from './incidents';
import type { z } from 'zod';
import {
  type DepartmentsGeoJson,
  DepartmentsGeoJsonSchema,
  type Feed,
  FeedSchema,
  type IncidentsCollection,
  IncidentsCollectionSchema,
  type Stats,
  StatsSchema,
} from './schemas';

const LIB_DIR = path.dirname(fileURLToPath(import.meta.url));

/**
 * Localise la racine du projet Astro ``web/`` indépendamment de l'imbrication du chunk compilé.
 */
export function resolveWebRoot(startDir: string = LIB_DIR): string {
  let dir = startDir;
  for (let i = 0; i < 8; i++) {
    if (existsSync(path.join(dir, 'astro.config.mjs'))) {
      return dir;
    }
    const parent = path.dirname(dir);
    if (parent === dir) {
      break;
    }
    dir = parent;
  }
  return path.resolve(startDir, '../..');
}

const WEB_ROOT = resolveWebRoot();
const DEFAULT_DATA_DIR = path.join(WEB_ROOT, 'public/data');

function resolveDataDir(overrideDir?: string): string {
  return overrideDir ?? DEFAULT_DATA_DIR;
}

function loadAndValidateJson<S extends z.ZodType>(
  filePath: string,
  schema: S,
  label: string,
): z.output<S> {
  let raw: string;
  try {
    raw = readFileSync(filePath, 'utf-8');
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(`Impossible de lire ${label} (${filePath}) : ${message}`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(`JSON invalide dans ${label} (${filePath}) : ${message}`);
  }

  const result = schema.safeParse(parsed);
  if (!result.success) {
    throw new Error(`Contrat de données invalide pour ${label} : ${result.error.message}`);
  }
  return result.data;
}

export function loadIncidentsCollection(dataDir?: string): IncidentsCollection {
  const dir = resolveDataDir(dataDir);
  return loadAndValidateJson(
    path.join(dir, 'incidents.geojson'),
    IncidentsCollectionSchema,
    'incidents.geojson',
  );
}

export function loadStats(dataDir?: string): Stats {
  const dir = resolveDataDir(dataDir);
  return loadAndValidateJson(path.join(dir, 'stats.json'), StatsSchema, 'stats.json');
}

export function loadFeed(dataDir?: string): Feed {
  const dir = resolveDataDir(dataDir);
  return loadAndValidateJson(path.join(dir, 'feed.json'), FeedSchema, 'feed.json');
}

export function loadDepartmentsGeoJson(geoDir?: string): DepartmentsGeoJson {
  const dir = resolveDataDir(geoDir);
  return loadAndValidateJson(
    path.join(dir, 'departements.geojson'),
    DepartmentsGeoJsonSchema,
    'departements.geojson',
  );
}

export function incidentPaths(features: IncidentsCollection['features']) {
  const seen = new Set<string>();
  return features.map((feature) => {
    const slug = getIncidentSlug(feature.properties.id);
    if (seen.has(slug)) throw new Error('Collision de route incident');
    seen.add(slug);
    return { feature, slug };
  });
}

export function formatUtcShort(isoDate: string): string {
  const parsed = new Date(isoDate);
  if (Number.isNaN(parsed.getTime())) {
    return 'N/A';
  }
  return parsed.toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
}
