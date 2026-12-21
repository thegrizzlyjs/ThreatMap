import { atom } from 'nanostores';
import { VECTOR_IDS, type VectorId } from './vector-ids';

export type PeriodWindow = 'all' | '24h' | '7d' | '30d';
export type SeverityFilter = 'all' | 'critique' | 'elevee' | 'moderee' | 'dementi';
export const territories = {
  metro: 'metro',
  gp: '971',
  mq: '972',
  gf: '973',
  re: '974',
  yt: '976',
} as const;
export type Zone = keyof typeof territories;
export interface SocFilterState {
  readonly periode: PeriodWindow;
  readonly secteur: string;
  readonly dept: string;
  readonly groupe: string;
  readonly severite: SeverityFilter;
  readonly statut: string;
  readonly q: string;
  readonly zone: Zone;
  readonly vecteur: VectorId | 'all';
}

export const DEFAULT_SOC_FILTERS: SocFilterState = {
  periode: 'all',
  secteur: 'all',
  dept: 'all',
  groupe: 'all',
  severite: 'all',
  statut: 'all',
  q: '',
  zone: 'metro',
  vecteur: 'all',
};
const keys = Object.keys(DEFAULT_SOC_FILTERS) as (keyof SocFilterState)[];
const zones = Object.keys(territories) as Zone[];
export const $socFilters = atom<SocFilterState>(DEFAULT_SOC_FILTERS);

/** Associe un département à sa zone ou renvoie la métropole par défaut. */
export function zoneFor(dept: string): Zone {
  return zones.find((zone) => territories[zone] === dept) ?? 'metro';
}

/** Sélectionne une valeur autorisée ou renvoie la valeur de repli. */
function choice<T extends string>(raw: string | null, options: readonly T[], fallback: T): T {
  return options.find((value) => value === raw) ?? fallback;
}

/** Reconstruit les filtres de la console à partir des paramètres de l'URL. */
export function parseFilters(p: URLSearchParams): SocFilterState {
  const dept = p.get('dept') || 'all';
  const zone = choice(p.get('zone'), zones, zoneFor(dept));
  return {
    periode: choice(p.get('periode'), ['24h', '7d', '30d'], 'all'),
    secteur: p.get('secteur') || 'all',
    groupe: p.get('groupe') || 'all',
    severite: choice(p.get('severite'), ['critique', 'elevee', 'moderee', 'dementi'], 'all'),
    vecteur: choice(p.get('vecteur'), VECTOR_IDS, 'all'),
    statut: p.get('statut') || 'all',
    q: p.get('q') ?? '',
    zone,
    dept: zone === 'metro' ? (zoneFor(dept) === 'metro' ? dept : 'all') : territories[zone],
  };
}

/** Synchronise les filtres actifs avec l'URL courante du navigateur. */
export function hydrateSocFiltersFromUrl(): SocFilterState {
  $socFilters.set(parseFilters(new URLSearchParams(location.search)));
  return $socFilters.get();
}

/** Applique les filtres et met à jour l'URL sans ajouter d'entrée à l'historique. */
export function updateSocFilters(patch: Partial<SocFilterState>): SocFilterState {
  const next = { ...$socFilters.get(), ...patch };
  if (patch.zone && patch.zone !== 'metro') next.dept = territories[patch.zone];
  else if (patch.zone === 'metro' && zoneFor(next.dept) !== 'metro') next.dept = 'all';
  else if (patch.dept) next.zone = zoneFor(patch.dept);
  const url = new URL(location.href);
  for (const key of keys) {
    const value = next[key].trim();
    if (!value || value === DEFAULT_SOC_FILTERS[key]) url.searchParams.delete(key);
    else url.searchParams.set(key, value);
  }
  history.replaceState(history.state, '', url);
  $socFilters.set(next);
  return next;
}

/** Rétablit les filtres par défaut dans la console et son URL. */
export function resetSocFilters(): SocFilterState {
  return updateSocFilters(DEFAULT_SOC_FILTERS);
}

if (typeof window !== 'undefined') {
  window.addEventListener('popstate', hydrateSocFiltersFromUrl);
}
