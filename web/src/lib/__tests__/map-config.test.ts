import { describe, expect, it } from 'vitest';
import {
  computeDepartmentSeverityTier,
  getPopupVerificationBadge,
  getTerritoryForDepartment,
  getTerritoryViewport,
  MAP_THEME_PALETTES,
  TERRITORY_VIEWPORTS,
} from '../map-config';
import { buildEnrichedDepartmentsGeoJson, buildMapIncidentsGeoJson } from '../map-data';
import { loadDepartmentsGeoJson, loadIncidentsCollection, loadStats } from '../threatData';
import { computeIncidentSeverity, isWithinPeriod, matchesIncidentFilter } from '../soc-filters';
import { DEFAULT_SOC_FILTERS, parseFilters } from '../filterStore';

describe('Configuration cartographique, DROM, choroplèthe & filtres SOC', () => {
  it('définit des bornes strictes valides pour la Métropole et les 5 DROM', () => {
    const ids = TERRITORY_VIEWPORTS.map((t) => t.id);
    expect(ids).toEqual(['metro', '971', '972', '973', '974', '976']);

    for (const territory of TERRITORY_VIEWPORTS) {
      const [[fitMinLon, fitMinLat], [fitMaxLon, fitMaxLat]] = territory.fitBounds;
      const [[maxMinLon, maxMinLat], [maxMaxLon, maxMaxLat]] = territory.maxBounds;

      expect(fitMinLon).toBeLessThan(fitMaxLon);
      expect(fitMinLat).toBeLessThan(fitMaxLat);
      expect(maxMinLon).toBeLessThanOrEqual(fitMinLon);
      expect(maxMinLat).toBeLessThanOrEqual(fitMinLat);
      expect(maxMaxLon).toBeGreaterThanOrEqual(fitMaxLon);
      expect(maxMaxLat).toBeGreaterThanOrEqual(fitMaxLat);
      expect(territory.minZoom).toBeLessThan(territory.maxZoom);
    }

    expect(getTerritoryForDepartment('974')).toBe('974');
    expect(getTerritoryForDepartment('75')).toBe('metro');
    expect(getTerritoryViewport('972').shortLabel).toBe('Martinique');
  });

  it('calcule correctement les paliers choroplèthes et les badges normalisés', () => {
    expect(computeDepartmentSeverityTier(null, 0)).toBe(0);
    expect(computeDepartmentSeverityTier(null, 3)).toBe(1);
    expect(computeDepartmentSeverityTier(null, 7)).toBe(2);
    expect(computeDepartmentSeverityTier(null, 12)).toBe(3);
    expect(computeDepartmentSeverityTier({ status: 'warning', anomaly_detected: false }, 1)).toBe(
      3,
    );
    expect(computeDepartmentSeverityTier({ status: 'critical', anomaly_detected: false }, 1)).toBe(
      4,
    );
    expect(computeDepartmentSeverityTier({ status: 'normal', anomaly_detected: true }, 1)).toBe(4);

    expect(getPopupVerificationBadge('confirmed').label).toBe('CONFIRMÉ PUBLIQUEMENT');
    expect(getPopupVerificationBadge('claimed').label).toBe('REVENDICATION NON VÉRIFIÉE');
    expect(getPopupVerificationBadge('corroborated').label).toContain('REVENDICATION NON VÉRIFIÉE');
    expect(getPopupVerificationBadge('denied').label).toBe('Démenti publiquement');
    expect(MAP_THEME_PALETTES.dark.bg).toBe('#05070B');
    expect(MAP_THEME_PALETTES.light.bg).toBe('#F8FAFC');
  });

  it('construit les GeoJSON enrichis depuis les artefacts réels avec mention "claimed by "', () => {
    const incidents = loadIncidentsCollection();
    const stats = loadStats();
    const departments = loadDepartmentsGeoJson();

    const mapIncidents = buildMapIncidentsGeoJson(incidents.features, stats);
    expect(mapIncidents.features.length).toBe(stats.incidents_located);
    for (const feat of mapIncidents.features) {
      expect(feat.properties.claimAttribution).toContain('claimed by ');
      expect(feat.properties.href).toMatch(/^\/incidents\/.+\/$/);
      expect(['critique', 'elevee', 'moderee', 'dementi']).toContain(feat.properties.severity);
    }

    const enrichedDepts = buildEnrichedDepartmentsGeoJson(departments.features, stats);
    expect(enrichedDepts.features.length).toBe(109);
    const dept33 = enrichedDepts.features.find((d) => d.properties.code === '33');
    expect(dept33?.properties.baseIncidentCount).toBe(stats.by_department['33'] ?? 0);
    expect(dept33?.properties.severityTier).toBe(
      computeDepartmentSeverityTier(
        stats.departments_summary['33'],
        stats.by_department['33'] ?? 0,
      ),
    );
  });

  it('filtre les incidents par période, secteur critique, sévérité et texte', () => {
    const refDate = '2026-10-17T00:00:00Z';
    const sample = {
      date: '2026-10-15',
      status: 'confirmed',
      department: '06',
      nafSection: 'Q',
      group: 'groupe-beta',
      severity: computeIncidentSeverity('confirmed', 'normal'),
      searchBlob: 'organisation fictive 22 groupe-beta nice 06 q inc-0022',
    };

    expect(isWithinPeriod('2026-10-17', '24h', refDate)).toBe(true);
    expect(isWithinPeriod('2026-10-15', '24h', refDate)).toBe(false);
    expect(isWithinPeriod('2026-10-15', '7d', refDate)).toBe(true);
    expect(isWithinPeriod('2026-09-25', '30d', refDate)).toBe(true);
    expect(isWithinPeriod('2026-08-01', '30d', refDate)).toBe(false);

    expect(matchesIncidentFilter(sample, DEFAULT_SOC_FILTERS, refDate)).toBe(true);
    expect(
      matchesIncidentFilter(
        sample,
        { ...DEFAULT_SOC_FILTERS, periode: '7d', secteur: 'sante' },
        refDate,
      ),
    ).toBe(true);
    expect(matchesIncidentFilter(sample, { ...DEFAULT_SOC_FILTERS, secteur: 'oiv' }, refDate)).toBe(
      true,
    );
    expect(
      matchesIncidentFilter(sample, { ...DEFAULT_SOC_FILTERS, secteur: 'numerique' }, refDate),
    ).toBe(false);
    expect(
      matchesIncidentFilter(sample, { ...DEFAULT_SOC_FILTERS, severite: 'critique' }, refDate),
    ).toBe(true);
    expect(
      matchesIncidentFilter(sample, { ...DEFAULT_SOC_FILTERS, groupe: 'groupe-beta' }, refDate),
    ).toBe(true);
    expect(
      matchesIncidentFilter(sample, { ...DEFAULT_SOC_FILTERS, statut: 'claimed' }, refDate),
    ).toBe(false);
    expect(
      matchesIncidentFilter(sample, { ...DEFAULT_SOC_FILTERS, dept: '06', q: 'nice' }, refDate),
    ).toBe(true);
  });
});

it('normalise toutes les zones et refuse les filtres fermés inconnus', () => {
  for (const [zone, dept] of Object.entries({
    gp: '971',
    mq: '972',
    gf: '973',
    re: '974',
    yt: '976',
  })) {
    expect(parseFilters(new URLSearchParams({ zone })).dept).toBe(dept);
    expect(parseFilters(new URLSearchParams({ dept })).zone).toBe(zone);
  }
  expect(parseFilters(new URLSearchParams('zone=x&vecteur=x&severite=x&periode=x'))).toEqual(
    DEFAULT_SOC_FILTERS,
  );
});
