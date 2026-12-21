import { describe, expect, it } from 'vitest';
import { loadFeed, loadIncidentsCollection, loadStats } from '../threatData';
import { loadGovernedSources } from '../sources';
import {
  buildCompactVectorIncidents,
  buildStaticVectorContext,
  computeVectorSummaries,
} from '../vectors';

describe('Vecteurs stratégiques SOC & Panneaux HUD', () => {
  it('produit les 6 indicateurs stratégiques avec distributions et notes éthiques', () => {
    const incidents = loadIncidentsCollection();
    const stats = loadStats();
    const feed = loadFeed();
    const { sources } = loadGovernedSources();

    const staticContext = buildStaticVectorContext(stats, feed, sources);
    const compact = buildCompactVectorIncidents(incidents.features, stats);
    const summaries = computeVectorSummaries(compact, staticContext);

    expect(summaries.map((v) => v.id)).toEqual([
      'ransomware',
      'kev',
      'certfr',
      'euvd',
      'misp',
      'oiv',
    ]);
    expect(summaries.map((v) => v.label)).toEqual([
      'RANSOMWARE',
      'CVE / KEV',
      'CERT-FR',
      'EUVD',
      'MISP',
      'OIV / SECTEURS',
    ]);

    const ransomware = summaries[0]!;
    expect(ransomware.count).toBe(stats.incidents_total);
    expect(ransomware.attributionNote).toContain('claimed by');
    expect(ransomware.breakdown.some((b) => b.label.startsWith('claimed by '))).toBe(stats.incidents_total > 0);

    const euvd = summaries[3]!;
    expect(euvd.governanceNote).toContain('to verify');

    const oiv = summaries[5]!;
    expect(oiv.count).toBe(compact.filter(i => ['Q','O','D','E','H','J','K','C'].includes(i.nafSection)).length);
    expect(oiv.filterSector).toBe('oiv');
  });
});
