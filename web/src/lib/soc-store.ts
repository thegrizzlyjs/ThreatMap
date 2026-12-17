export type PeriodWindow = 'all' | '24h' | '7d' | '30d';
export type SeverityFilter = 'all' | 'critique' | 'elevee' | 'moderee' | 'dementi';
export type TerritoryCode = 'metro' | '971' | '972' | '973' | '974' | '976';

export interface SocFilterState {
  readonly periode: PeriodWindow;
  readonly secteur: string;
  readonly dept: string;
  readonly groupe: string;
  readonly severite: SeverityFilter;
  readonly statut: string;
  readonly q: string;
  readonly territoire: TerritoryCode;
}

export const DEFAULT_SOC_FILTERS: SocFilterState = {
  periode: 'all',
  secteur: 'all',
  dept: 'all',
  groupe: 'all',
  severite: 'all',
  statut: 'all',
  q: '',
  territoire: 'metro',
};

const DROM = new Set<TerritoryCode>(['971', '972', '973', '974', '976']);
const PERIODS = new Set<string>(['all', '24h', '7d', '30d']);
const SEVERITIES = new Set<string>(['all', 'critique', 'elevee', 'moderee', 'dementi']);

let currentState: SocFilterState = { ...DEFAULT_SOC_FILTERS };
let hydrated = false;
const listeners = new Set<(state: SocFilterState) => void>();

export const $socFilters = {
  get: (): SocFilterState => currentState,
  set: (next: SocFilterState): void => {
    currentState = next;
    for (const listener of listeners) {
      listener(currentState);
    }
  },
  subscribe: (listener: (state: SocFilterState) => void): (() => void) => {
    listeners.add(listener);
    listener(currentState);
    return () => {
      listeners.delete(listener);
    };
  },
};

function writeFiltersToUrl(state: SocFilterState): void {
  if (typeof window === 'undefined') return;
  const url = new URL(window.location.href);
  const entries: readonly [string, string, string][] = [
    ['periode', state.periode, 'all'],
    ['secteur', state.secteur, 'all'],
    ['dept', state.dept, 'all'],
    ['groupe', state.groupe, 'all'],
    ['severite', state.severite, 'all'],
    ['statut', state.statut, 'all'],
    ['q', state.q, ''],
    ['territoire', state.territoire, 'metro'],
  ];
  for (const key of ['period', 'sector', 'group', 'status', 'territory']) {
    url.searchParams.delete(key);
  }
  for (const [key, val, def] of entries) {
    const trimmed = val.trim();
    if (!trimmed || trimmed === def) url.searchParams.delete(key);
    else url.searchParams.set(key, trimmed);
  }
  window.history.replaceState(null, '', url.toString());
}

export function hydrateSocFiltersFromUrl(force = false): SocFilterState {
  if (typeof window === 'undefined') return currentState;
  if (hydrated && !force) return currentState;
  hydrated = true;

  const p = new URLSearchParams(window.location.search);
  const rawPeriode = p.get('periode') ?? p.get('period') ?? 'all';
  const rawSev = p.get('severite') ?? 'all';
  const dept = p.get('dept') || 'all';
  const rawTerr = p.get('territoire') ?? p.get('territory');
  const territoire: TerritoryCode =
    rawTerr === 'metro' || (rawTerr !== null && DROM.has(rawTerr as TerritoryCode))
      ? (rawTerr as TerritoryCode)
      : DROM.has(dept as TerritoryCode)
        ? (dept as TerritoryCode)
        : 'metro';

  const next: SocFilterState = {
    periode: PERIODS.has(rawPeriode) ? (rawPeriode as PeriodWindow) : 'all',
    secteur: p.get('secteur') ?? p.get('sector') ?? 'all',
    dept,
    groupe: p.get('groupe') ?? p.get('group') ?? 'all',
    severite: SEVERITIES.has(rawSev) ? (rawSev as SeverityFilter) : 'all',
    statut: p.get('statut') ?? p.get('status') ?? 'all',
    q: p.get('q') ?? '',
    territoire,
  };
  $socFilters.set(next);
  return next;
}

export function updateSocFilters(patch: Partial<SocFilterState>, syncUrl = true): SocFilterState {
  const nextDept = patch.dept !== undefined ? patch.dept : currentState.dept;
  let nextTerr = patch.territoire !== undefined ? patch.territoire : currentState.territoire;
  if (patch.dept !== undefined && patch.territoire === undefined) {
    nextTerr = DROM.has(nextDept as TerritoryCode) ? (nextDept as TerritoryCode) : 'metro';
  }
  const next: SocFilterState = {
    periode: patch.periode ?? currentState.periode,
    secteur: patch.secteur ?? currentState.secteur,
    dept: nextDept,
    groupe: patch.groupe ?? currentState.groupe,
    severite: patch.severite ?? currentState.severite,
    statut: patch.statut ?? currentState.statut,
    q: patch.q ?? currentState.q,
    territoire: nextTerr,
  };
  if (syncUrl) writeFiltersToUrl(next);
  $socFilters.set(next);
  return next;
}

export function resetSocFilters(syncUrl = true): SocFilterState {
  const next: SocFilterState = { ...DEFAULT_SOC_FILTERS };
  if (syncUrl) writeFiltersToUrl(next);
  $socFilters.set(next);
  return next;
}
