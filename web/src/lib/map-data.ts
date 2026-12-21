import { getIncidentHref, getIncidentSlug } from './incidents';
import {
  computeDepartmentSeverityTier,
  getPopupVerificationBadge,
  type MapDepartmentFeature,
  type MapDepartmentsGeoJson,
  type MapIncidentFeature,
  type MapIncidentsGeoJson,
} from './map-config';
import {
  type DepartmentBoundaryFeature,
  formatClaimAttribution,
  type IncidentFeature,
  type Stats,
} from './schemas';
import { computeIncidentSeverity } from './soc-filters';
import { buildCompactVectorIncidents } from './vectors';

/**
 * Construit le GeoJSON des incidents géolocalisés destiné à l'îlot MapLibre GL.
 */
export function buildMapIncidentsGeoJson(
  incidents: readonly IncidentFeature[],
  stats: Stats,
): MapIncidentsGeoJson {
  const features: MapIncidentFeature[] = [];

  for (const feature of incidents) {
    if (feature.geometry === null) {
      continue;
    }
    const props = feature.properties;
    const badge = getPopupVerificationBadge(props.status, props.sources);
    const slug = getIncidentSlug(props.id);
    const href = getIncidentHref(props.id);
    const claimedBy = props.claimed_by?.trim() || 'source non attribuée';
    const claimAttribution = formatClaimAttribution(props);
    const deptSummary = props.department ? stats.departments_summary[props.department] : undefined;
    const severity = computeIncidentSeverity(props.status, deptSummary?.status);

    const searchBlob = [
      props.organization,
      claimedBy,
      props.commune ?? '',
      props.department ?? '',
      props.naf_section ?? '',
      props.id,
    ]
      .join(' ')
      .toLowerCase();

    features.push({
      type: 'Feature',
      id: props.id,
      geometry: {
        type: 'Point',
        coordinates: feature.geometry.coordinates,
      },
      properties: {
        id: props.id,
        slug,
        href,
        organization: props.organization,
        claimedBy,
        claimAttribution,
        status: props.status,
        badgeLabel: badge.label,
        victimPrefix: badge.victimPrefix,
        badgeModifier: badge.cssModifier,
        firstClaimDate: props.first_claim_date,
        source: props.sources.map(s => s.name).join(' · '),
        department: props.department ?? '',
        commune: props.commune ?? '',
        nafSection: props.naf_section ?? '',
        threatType: props.threat_type,
        severity,
        searchBlob,
      },
    });
  }

  return {
    type: 'FeatureCollection',
    features,
    unlocated: buildCompactVectorIncidents(
      incidents.filter(f => !f.geometry && f.properties.department), stats,
    ),
  };
}

/**
 * Enrichit les 109 contours départementaux avec les métriques et paliers choroplèthes initiaux.
 */
export function buildEnrichedDepartmentsGeoJson(
  departments: readonly DepartmentBoundaryFeature[],
  stats: Stats,
): MapDepartmentsGeoJson {
  const features: MapDepartmentFeature[] = departments.map((dept) => {
    const code = dept.properties.code;
    const summary = stats.departments_summary[code];
    const baseIncidentCount = stats.by_department[code] ?? 0;

    return {
      type: 'Feature',
      properties: {
        code,
        nom: dept.properties.nom,
        tensionIndex: summary?.index ?? 0,
        tensionStatus: summary?.status ?? 'normal',
        anomalyDetected: summary?.anomaly_detected ?? false,
        baseIncidentCount,
        incidentCount: baseIncidentCount,
        severityTier: computeDepartmentSeverityTier(summary, baseIncidentCount),
      },
      geometry: {
        type: dept.geometry.type,
        coordinates: dept.geometry.coordinates,
      },
    };
  });

  return {
    type: 'FeatureCollection',
    features,
  };
}
