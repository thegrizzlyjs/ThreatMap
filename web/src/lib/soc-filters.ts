import type { PeriodWindow, SeverityFilter, SocFilterState } from './filterStore';

export interface FilterableIncident {
  readonly date: string;
  readonly status: string;
  readonly department: string;
  readonly nafSection: string;
  readonly group: string;
  readonly severity: string;
  readonly searchBlob: string;
}

export const SECTOR_TO_NAF: Record<string, readonly string[]> = {
  oiv: ['Q', 'O', 'D', 'E', 'H', 'J', 'K', 'C'],
  sante: ['Q'],
  collectivites: ['O', 'P'],
  numerique: ['J'],
  industrie: ['C', 'F'],
  commerce: ['G', 'M'],
};

/**
 * Calcule le niveau de sévérité SOC dérivé du statut de vérification et de la tension départementale.
 */
export function computeIncidentSeverity(
  status: string,
  deptTensionStatus?: string,
): Exclude<SeverityFilter, 'all'> {
  if (status === 'denied') return 'dementi';
  if (status === 'confirmed' || deptTensionStatus === 'critical') return 'critique';
  if (status === 'corroborated' || deptTensionStatus === 'warning') return 'elevee';
  return 'moderee';
}

/**
 * Vérifie si la date ISO d'un événement entre dans la fenêtre temporelle demandée.
 */
export function isWithinPeriod(
  dateStr: string,
  periode: PeriodWindow,
  referenceIsoDate?: string,
): boolean {
  if (periode === 'all') return true;
  const itemMs = Date.parse(dateStr);
  const ref = referenceIsoDate ?? new Date().toISOString();
  const refMs = Date.parse(dateStr.length === 10 ? ref.slice(0, 10) : ref);
  const age = refMs - itemMs;
  const days = periode === '24h' ? 1 : periode === '7d' ? 7 : 30;
  return age >= 0 && age < days * 86_400_000;
}

/**
 * Détermine si un incident satisfait l'ensemble des filtres SOC actifs.
 */
export function matchesIncidentFilter(
  item: FilterableIncident,
  filters: Pick<
    SocFilterState,
    'periode' | 'secteur' | 'dept' | 'groupe' | 'severite' | 'statut' | 'q'
  >,
  referenceIsoDate?: string,
): boolean {
  const query = filters.q.trim().toLowerCase();
  if (query && !item.searchBlob.includes(query)) return false;
  if (!isWithinPeriod(item.date, filters.periode, referenceIsoDate)) return false;
  if (filters.dept !== 'all' && item.department !== filters.dept) return false;
  if (filters.groupe !== 'all' && item.group !== filters.groupe) return false;
  if (filters.severite !== 'all' && item.severity !== filters.severite) return false;
  if (filters.statut !== 'all' && item.status !== filters.statut) return false;
  if (filters.secteur !== 'all') {
    const allowed = Object.hasOwn(SECTOR_TO_NAF, filters.secteur) ? SECTOR_TO_NAF[filters.secteur] : undefined;
    if (allowed ? !allowed.includes(item.nafSection) : item.nafSection !== filters.secteur) {
      return false;
    }
  }
  return true;
}
