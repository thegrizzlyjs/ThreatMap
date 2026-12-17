import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  buildUnifiedEvents,
  getIncidentHref,
  getIncidentSlug,
  isSafeHttpUrl,
} from '../incidents';
import {
  formatUtcShort,
  isDemoDataset,
  loadDepartmentsGeoJson,
  loadFeed,
  loadIncidentsCollection,
  loadStats,
} from '../pipeline-data';
import { formatClaimAttribution, getVerificationMeta } from '../schemas';
import { loadGovernedSources } from '../sources';

describe('Pont de données Python -> Astro (Zod & chargeurs)', () => {
  it('valide les artefacts générés par le pipeline Python et les contours GeoJSON', () => {
    const incidents = loadIncidentsCollection();
    const stats = loadStats();
    const feed = loadFeed();
    const departments = loadDepartmentsGeoJson();

    expect(incidents.type).toBe('FeatureCollection');
    expect(incidents.features.length).toBe(stats.incidents_total);
    expect(incidents.disclaimer.length).toBeGreaterThan(10);

    expect(feed.incidents.length).toBe(stats.incidents_total);
    expect(departments.type).toBe('FeatureCollection');
    expect(departments.features.length).toBe(109);
    expect(typeof isDemoDataset()).toBe('boolean');
  });

  it('impose la mention "claimed by " et distingue les statuts de vérification', () => {
    expect(formatClaimAttribution({ claimed_by: 'LockBit', status: 'claimed' })).toBe(
      'claimed by LockBit · non confirmé',
    );
    expect(formatClaimAttribution({ claimed_by: null, status: 'corroborated' })).toBe(
      'claimed by source non attribuée · corroboré',
    );
    expect(formatClaimAttribution({ claimed_by: 'BlackCat', status: 'confirmed' })).toBe(
      'claimed by BlackCat · confirmé publiquement',
    );
    expect(formatClaimAttribution({ claimed_by: 'Akira', status: 'denied' })).toBe(
      'claimed by Akira · démenti',
    );

    const claimedMeta = getVerificationMeta('claimed');
    const confirmedMeta = getVerificationMeta('confirmed');
    expect(claimedMeta.institutionalBadge).toContain('non vérifiée');
    expect(confirmedMeta.institutionalBadge).toContain('ANSSI');
    expect(claimedMeta.cssModifier).not.toBe(confirmedMeta.cssModifier);
  });

  it('rejette strictement un export non conforme ou contenant des champs interdits', () => {
    const tempDir = mkdtempSync(path.join(os.tmpdir(), 'threatmap-zod-'));
    try {
      const invalidStats = {
        generated_at: '2026-10-17T00:00:00Z',
        incidents_total: 1,
        incidents_located: 0,
        by_status: { claimed: 1 },
        by_department: {},
        by_month: {},
        by_group: {},
        by_sector: {},
        departments_summary: {},
        top_threat_actors: [],
        critical_alerts: [],
        vulnerabilities_total: 0,
        advisories_total: 0,
        sources: [],
        raw_leak_payload: 'forbidden',
      };
      writeFileSync(path.join(tempDir, 'stats.json'), JSON.stringify(invalidStats), 'utf-8');
      expect(() => loadStats(tempDir)).toThrow(/Contrat de données invalide/);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('formate proprement les horodatages UTC pour la barre SOC', () => {
    expect(formatUtcShort('2026-10-17T09:30:00Z')).toBe('2026-10-17 09:30 UTC');
    expect(formatUtcShort('date-invalide')).toBe('N/A');
  });

  it('produit des slugs sûrs, bloque les URL non HTTP et unifie les événements', () => {
    expect(getIncidentSlug('demo-0001')).toBe('demo-0001');
    expect(getIncidentHref('demo-0001')).toBe('/incidents/demo-0001/');

    const unsafeSlug = getIncidentSlug('inc/../../xss?x=1');
    expect(unsafeSlug).toMatch(/^[a-z0-9_-]+-[0-9a-f]{12}$/);
    expect(getIncidentHref('inc/../../xss?x=1')).toBe(`/incidents/${unsafeSlug}/`);

    expect(isSafeHttpUrl('https://www.cert.ssi.gouv.fr/alerte/')).toBe(true);
    expect(isSafeHttpUrl('http://demo.invalid/1')).toBe(true);
    expect(isSafeHttpUrl('javascript:alert(1)')).toBe(false);
    expect(isSafeHttpUrl('data:text/html,xss')).toBe(false);

    const incidents = loadIncidentsCollection();
    const feed = loadFeed();
    const events = buildUnifiedEvents(incidents.features, feed);
    expect(events.length).toBeGreaterThanOrEqual(incidents.features.length);
    const firstIncidentEvent = events.find((ev) => ev.kind === 'incident');
    expect(firstIncidentEvent?.attribution).toContain('claimed by ');
    expect(firstIncidentEvent?.href).toMatch(/^\/incidents\/.+\/$/);
  });

  it('parse correctement la gouvernance des sources dans SOURCES.md', () => {
    const bundle = loadGovernedSources();
    const validatedNames = bundle.sources
      .filter((s) => s.status === 'validated')
      .map((s) => s.name);
    const pendingNames = bundle.sources
      .filter((s) => s.status === 'to verify')
      .map((s) => s.name);

    expect(validatedNames).toEqual(
      expect.arrayContaining(['ransomware.live', 'CERT-FR', 'CISA KEV']),
    );
    expect(pendingNames.length).toBeGreaterThan(0);
    expect(bundle.references.length).toBeGreaterThan(0);
  });
});
