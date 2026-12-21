import type { DepartmentSummary, VerificationStatus, SourceExport } from './schemas';
import { getVerificationMeta } from './verification';

export type TerritoryId = 'metro' | '971' | '972' | '973' | '974' | '976';

export type LngLatPair = readonly [number, number];
export type BoundsPair = readonly [LngLatPair, LngLatPair];

export interface TerritoryViewport {
  readonly id: TerritoryId;
  readonly label: string;
  readonly shortLabel: string;
  readonly departmentCode: string | null;
  readonly fitBounds: BoundsPair;
  readonly maxBounds: BoundsPair;
  readonly minZoom: number;
  readonly maxZoom: number;
}

/**
 * Emprises géographiques exactes (Métropole + 5 DROM) issues de departements.geojson.
 * Le bornage strict maxBounds interdit le défilement hors limites opérationnelles.
 */
export const TERRITORY_VIEWPORTS: readonly TerritoryViewport[] = [
  {
    id: 'metro',
    label: 'France métropolitaine',
    shortLabel: 'Métropole',
    departmentCode: null,
    fitBounds: [
      [-5.3, 41.2],
      [9.8, 51.3],
    ],
    maxBounds: [
      [-8.5, 39.5],
      [13.0, 53.0],
    ],
    minZoom: 4.5,
    maxZoom: 13,
  },
  {
    id: '971',
    label: 'Guadeloupe (971)',
    shortLabel: 'Guadeloupe',
    departmentCode: '971',
    fitBounds: [
      [-61.85, 15.8],
      [-60.95, 16.55],
    ],
    maxBounds: [
      [-62.4, 15.4],
      [-60.4, 16.9],
    ],
    minZoom: 7.5,
    maxZoom: 14,
  },
  {
    id: '972',
    label: 'Martinique (972)',
    shortLabel: 'Martinique',
    departmentCode: '972',
    fitBounds: [
      [-61.28, 14.35],
      [-60.78, 14.92],
    ],
    maxBounds: [
      [-61.8, 14.0],
      [-60.3, 15.3],
    ],
    minZoom: 8.0,
    maxZoom: 14,
  },
  {
    id: '973',
    label: 'Guyane (973)',
    shortLabel: 'Guyane',
    departmentCode: '973',
    fitBounds: [
      [-54.7, 2.05],
      [-51.55, 5.85],
    ],
    maxBounds: [
      [-56.0, 1.2],
      [-50.5, 6.8],
    ],
    minZoom: 5.5,
    maxZoom: 13,
  },
  {
    id: '974',
    label: 'La Réunion (974)',
    shortLabel: 'La Réunion',
    departmentCode: '974',
    fitBounds: [
      [55.15, -21.45],
      [55.9, -20.8],
    ],
    maxBounds: [
      [54.6, -21.9],
      [56.4, -20.4],
    ],
    minZoom: 8.0,
    maxZoom: 14,
  },
  {
    id: '976',
    label: 'Mayotte (976)',
    shortLabel: 'Mayotte',
    departmentCode: '976',
    fitBounds: [
      [45.0, -13.05],
      [45.34, -12.63],
    ],
    maxBounds: [
      [44.6, -13.4],
      [45.7, -12.3],
    ],
    minZoom: 9.0,
    maxZoom: 14,
  },
] as const;

const TERRITORY_IDS = new Set<string>(TERRITORY_VIEWPORTS.map((t) => t.id));
const DROM_CODES = new Set<TerritoryId>(['971', '972', '973', '974', '976']);

/** Vérifie si la valeur désigne un territoire pris en charge. */
export function isTerritoryId(value: string | null | undefined): value is TerritoryId {
  return typeof value === 'string' && TERRITORY_IDS.has(value);
}

/** Renvoie le cadrage du territoire ou le premier cadrage disponible. */
export function getTerritoryViewport(id: TerritoryId): TerritoryViewport {
  return TERRITORY_VIEWPORTS.find((t) => t.id === id) ?? TERRITORY_VIEWPORTS[0]!;
}

/** Détermine le territoire cartographique à partir du code départemental. */
export function getTerritoryForDepartment(deptCode: string | null | undefined): TerritoryId {
  if (deptCode && DROM_CODES.has(deptCode as TerritoryId)) {
    return deptCode as TerritoryId;
  }
  return 'metro';
}

export type SeverityTier = 0 | 1 | 2 | 3 | 4;

/**
 * Calcule le palier choroplèthe (0..4) à partir de l'indice Bloc 3 et du volume filtré.
 */
export function computeDepartmentSeverityTier(
  summary: Pick<DepartmentSummary, 'status' | 'anomaly_detected'> | null | undefined,
  incidentCount: number,
): SeverityTier {
  if (summary?.status === 'critical' || summary?.anomaly_detected === true) {
    return 4;
  }
  if (summary?.status === 'warning' || incidentCount >= 10) {
    return 3;
  }
  if (incidentCount >= 6) {
    return 2;
  }
  if (incidentCount >= 1) {
    return 1;
  }
  return 0;
}

export interface PopupVerificationBadge {
  readonly label: string;
  readonly victimPrefix: string;
  readonly cssModifier: 'confirmed' | 'corroborated' | 'claimed' | 'denied';
}

/** Prépare le libellé et le style de vérification de la fiche cartographique. */
export function getPopupVerificationBadge(
  status: VerificationStatus,
  sources: readonly SourceExport[] = [],
): PopupVerificationBadge {
  const { label, cssModifier } = getVerificationMeta(status, sources);
  const victimPrefix = status === 'confirmed' ? 'Organisation confirmée'
    : status === 'denied' ? 'Organisation citée (démenti)' : 'Organisation citée';
  return { label, cssModifier, victimPrefix };
}

export interface MapIncidentProperties {
  readonly id: string;
  readonly slug: string;
  readonly href: string;
  readonly organization: string;
  readonly claimedBy: string;
  readonly claimAttribution: string;
  readonly status: VerificationStatus;
  readonly badgeLabel: string;
  readonly victimPrefix: string;
  readonly badgeModifier: 'confirmed' | 'corroborated' | 'claimed' | 'denied';
  readonly firstClaimDate: string;
  readonly source: string;
  readonly department: string;
  readonly commune: string;
  readonly nafSection: string;
  readonly threatType: string;
  readonly severity: 'critique' | 'elevee' | 'moderee' | 'dementi';
  readonly searchBlob: string;
}

export interface MapIncidentFeature {
  readonly type: 'Feature';
  readonly id: string;
  readonly geometry: {
    readonly type: 'Point';
    readonly coordinates: readonly [number, number];
  };
  readonly properties: MapIncidentProperties;
}

export interface MapIncidentsGeoJson {
  readonly unlocated: readonly import('./soc-filters').FilterableIncident[];
  readonly type: 'FeatureCollection';
  readonly features: MapIncidentFeature[];
}

export interface MapDepartmentProperties {
  readonly code: string;
  readonly nom: string;
  readonly tensionIndex: number;
  readonly tensionStatus: 'normal' | 'warning' | 'critical';
  readonly anomalyDetected: boolean;
  readonly baseIncidentCount: number;
  readonly incidentCount: number;
  readonly severityTier: SeverityTier;
}

export interface MapDepartmentFeature {
  readonly type: 'Feature';
  readonly properties: MapDepartmentProperties;
  readonly geometry: {
    readonly type: 'Polygon' | 'MultiPolygon';
    readonly coordinates: unknown;
  };
}

export interface MapDepartmentsGeoJson {
  readonly type: 'FeatureCollection';
  readonly features: MapDepartmentFeature[];
}

export interface MapThemePalette {
  readonly bg: string;
  readonly tier0: string;
  readonly tier1: string;
  readonly tier2: string;
  readonly tier3: string;
  readonly tier4: string;
  readonly outline: string;
  readonly outlineSelected: string;
  readonly pointClaimed: string;
  readonly pointCorroborated: string;
  readonly pointConfirmed: string;
  readonly pointDenied: string;
  readonly pointStroke: string;
  readonly clusterFill: string;
  readonly clusterStroke: string;
  readonly clusterText: string;
}

export const MAP_THEME_PALETTES: Record<'dark' | 'light', MapThemePalette> = {
  dark: {
    bg: '#05070B',
    tier0: '#0B0F17',
    tier1: '#112236',
    tier2: '#164E63',
    tier3: '#7C2D12',
    tier4: '#7F1D1D',
    outline: '#334155',
    outlineSelected: '#22D3EE',
    pointClaimed: '#FB923C',
    pointCorroborated: '#C084FC',
    pointConfirmed: '#F87171',
    pointDenied: '#CBD5E1',
    pointStroke: '#05070B',
    clusterFill: '#22D3EE',
    clusterStroke: '#05070B',
    clusterText: '#05070B',
  },
  light: {
    bg: '#F8FAFC',
    tier0: '#FFFFFF',
    tier1: '#E0F2FE',
    tier2: '#BAE6FD',
    tier3: '#FED7AA',
    tier4: '#FECACA',
    outline: '#94A3B8',
    outlineSelected: '#0E7490',
    pointClaimed: '#C2410C',
    pointCorroborated: '#7E22CE',
    pointConfirmed: '#B91C1C',
    pointDenied: '#475569',
    pointStroke: '#FFFFFF',
    clusterFill: '#0E7490',
    clusterStroke: '#FFFFFF',
    clusterText: '#FFFFFF',
  },
};
