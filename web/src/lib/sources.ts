import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveWebRoot } from './threatData';

export type SourceGovernanceStatus = 'validated' | 'to verify' | 'rejected';

export interface GovernedSource {
  readonly name: string;
  readonly url: string;
  readonly type: string;
  readonly license: string;
  readonly reuseAllowed: string;
  readonly attribution: string;
  readonly status: SourceGovernanceStatus;
  readonly checkDate: string;
}

export interface ReferenceDataset {
  readonly name: string;
  readonly url: string;
  readonly license: string;
  readonly attribution: string;
  readonly checkDate: string;
}

export interface GovernedSourcesBundle {
  readonly sources: GovernedSource[];
  readonly references: ReferenceDataset[];
}

const LIB_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_SOURCES_MD = path.resolve(resolveWebRoot(LIB_DIR), '../SOURCES.md');

/** Découpe une ligne du tableau Markdown en cellules. */
function splitMarkdownRow(line: string): string[] {
  const trimmed = line.trim();
  const stripped = trimmed.replace(/^\|/, '').replace(/\|$/, '');
  return stripped.split('|').map((cell) => cell.trim());
}

/** Reconnaît la ligne de séparation entre les titres et les données du tableau. */
function isSeparatorRow(line: string): boolean {
  const cells = splitMarkdownRow(line);
  return cells.length > 0 && cells.every((cell) => /^:?-{3,}:?$/.test(cell));
}

/** Lit le premier tableau Markdown qui suit le repère demandé. */
function extractFirstTableAfter(lines: string[], anchor: string): string[][] {
  const startIndex = lines.findIndex((line) => line.includes(anchor));
  if (startIndex === -1) {
    return [];
  }

  const rows: string[][] = [];
  let inTable = false;

  for (let i = startIndex; i < lines.length; i++) {
    const line = lines[i]?.trim() ?? '';
    if (line.startsWith('|')) {
      if (isSeparatorRow(line)) {
        inTable = true;
        continue;
      }
      if (!inTable) {
        // Ligne d'en-tête : on attend la ligne de séparation suivante
        inTable = true;
        continue;
      }
      rows.push(splitMarkdownRow(line));
    } else if (inTable && rows.length > 0) {
      break;
    }
  }

  return rows;
}

/** Convertit le statut déclaré en statut de gouvernance des sources. */
function normalizeStatus(raw: string): SourceGovernanceStatus {
  const normalized = raw.trim().toLowerCase();
  if (normalized === 'validated') return 'validated';
  if (normalized === 'rejected') return 'rejected';
  return 'to verify';
}

/**
 * Lit et parse la table de gouvernance des sources et données de référence dans ``SOURCES.md``.
 */
export function loadGovernedSources(sourcesMdPath?: string): GovernedSourcesBundle {
  const targetPath = sourcesMdPath ?? DEFAULT_SOURCES_MD;
  const markdown = readFileSync(targetPath, 'utf-8');
  const lines = markdown.split(/\r?\n/);

  const sourceRows = extractFirstTableAfter(lines, '| name | URL |');
  const sources: GovernedSource[] = sourceRows
    .filter((cells) => cells.length >= 8)
    .map((cells) => ({
      name: cells[0] ?? '',
      url: cells[1] ?? '',
      type: cells[2] ?? '',
      license: cells[3] ?? '',
      reuseAllowed: cells[4] ?? '',
      attribution: cells[5] ?? '',
      status: normalizeStatus(cells[6] ?? ''),
      checkDate: cells[7] ?? '',
    }));

  const refRows = extractFirstTableAfter(lines, '## Données de référence (non collectées)');
  const references: ReferenceDataset[] = refRows
    .filter((cells) => cells.length >= 5)
    .map((cells) => ({
      name: cells[0] ?? '',
      url: cells[1] ?? '',
      license: cells[2] ?? '',
      attribution: cells[3] ?? '',
      checkDate: cells[4] ?? '',
    }));

  return { sources, references };
}
