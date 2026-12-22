import { createHash } from 'node:crypto';
import {
  type Feed,
  formatClaimAttribution,
  getVerificationMeta,
  type IncidentFeature,
  type VerificationMeta,
  type VerificationStatus,
} from './schemas';

const SAFE_SLUG_PATTERN = /^[a-zA-Z0-9_-]{1,80}$/;

/**
 * Produit un identifiant de route statique sûr et déterministe pour un incident.
 */
export function getIncidentSlug(id: string): string {
  const trimmed = id.trim();
  if (SAFE_SLUG_PATTERN.test(trimmed)) {
    return trimmed;
  }
  const prefix =
    trimmed
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 48) || 'incident';
  const digest = createHash('sha256').update(id, 'utf-8').digest('hex').slice(0, 12);
  return `${prefix}-${digest}`;
}

/**
 * Construit le chemin canonique d'une fiche incident générée par Astro.
 */
export function getIncidentHref(id: string): string {
  return `/incidents/${getIncidentSlug(id)}/`;
}

/**
 * Vérifie strictement qu'une URL externe utilise http: ou https: (anti-javascript:/data:).
 */
export function isSafeHttpUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export type UnifiedEventKind = 'incident' | 'advisory' | 'vulnerability' | 'nvd' | 'certeu' | 'misp' | 'euvd';

export interface UnifiedEvent {
  readonly id: string;
  readonly kind: UnifiedEventKind;
  readonly kindLabel: string;
  readonly date: string;
  readonly title: string;
  readonly attribution: string;
  readonly sourceName: string;
  readonly status: VerificationStatus | null;
  readonly statusMeta: VerificationMeta | null;
  readonly department: string | null;
  readonly commune: string | null;
  readonly nafSection: string | null;
  readonly group: string | null;
  readonly excerpt: string | null;
  readonly cves: readonly string[];
  readonly knownRansomwareUse: boolean;
  readonly href: string | null;
  readonly externalUrl: string | null;
}

/**
 * Agrège incidents, avis de sécurité et vulnérabilités KEV dans un flux chronologique unifié.
 */
export function buildUnifiedEvents(
  incidents: readonly IncidentFeature[],
  feed: Feed,
): UnifiedEvent[] {
  const events: UnifiedEvent[] = [];

  for (const feature of incidents) {
    const props = feature.properties;
    const primarySource = props.sources[0];
    const safeExternal =
      primarySource && isSafeHttpUrl(primarySource.url) ? primarySource.url : null;

    events.push({
      id: `inc:${props.id}`,
      kind: 'incident',
      kindLabel: 'Incident',
      date: props.first_claim_date,
      title: props.organization,
      attribution: formatClaimAttribution(props),
      sourceName: primarySource?.name ?? 'OSINT',
      status: props.status,
      statusMeta: getVerificationMeta(props.status, props.sources),
      department: props.department,
      commune: props.commune,
      nafSection: props.naf_section,
      group: props.claimed_by,
      excerpt: props.sector ? `${props.threat_type} · ${props.sector}` : props.threat_type,
      cves: [],
      knownRansomwareUse: props.threat_type.toLowerCase().includes('ransom'),
      href: getIncidentHref(props.id),
      externalUrl: safeExternal,
    });
  }

  for (const [idx, advisory] of feed.advisories.entries()) {
    events.push({
      id: `adv:${advisory.published_at}:${idx}`,
      kind: 'advisory',
      kindLabel: `Avis (${advisory.kind})`,
      date: advisory.published_at,
      title: advisory.title,
      attribution: `Avis institutionnel · ${advisory.source_name}`,
      sourceName: advisory.source_name,
      status: null,
      statusMeta: null,
      department: null,
      commune: null,
      nafSection: null,
      group: null,
      excerpt: advisory.excerpt,
      cves: advisory.cves,
      knownRansomwareUse: false,
      href: null,
      externalUrl: isSafeHttpUrl(advisory.url) ? advisory.url : null,
    });
  }

  for (const vuln of feed.vulnerabilities) {
    events.push({
      id: `vuln:${vuln.cve_id}`,
      kind: 'vulnerability',
      kindLabel: 'Vulnérabilité KEV',
      date: vuln.date_added,
      title: `${vuln.cve_id} — ${vuln.vendor_project} ${vuln.product}`,
      attribution: `Catalogue officiel · ${vuln.source_name}`,
      sourceName: vuln.source_name,
      status: null,
      statusMeta: null,
      department: null,
      commune: null,
      nafSection: null,
      group: null,
      excerpt: vuln.short_description,
      cves: [vuln.cve_id],
      knownRansomwareUse: vuln.known_ransomware_use,
      href: null,
      externalUrl: isSafeHttpUrl(vuln.source_url) ? vuln.source_url : null,
    });
  }

  for (const ref of feed.bulletins) {
    const kind = ref.source === 'EUVD ENISA' ? 'euvd' : ref.source === 'NVD CVE API' ? 'nvd'
      : ref.source === 'CERT-EU Advisories' ? 'certeu' : 'misp';
    const labels = { euvd: 'EUVD', nvd: 'CVE · NVD', certeu: 'Avis CERT-EU', misp: 'Statistique MISP' };
    events.push({
      id: ref.source + '/' + ref.id,
      kind,
      kindLabel: labels[kind],
      date: ref.published_at,
      title: kind === 'misp' ? (ref.count === 1 ? '1 fiche publique' : ref.count + ' fiches publiques') : ref.id,
      attribution: ref.source,
      sourceName: ref.source,
      status: null, statusMeta: null, department: null, commune: null, nafSection: null, group: null,
      excerpt: ref.cvss !== null ? 'Score CVSS du NIST · ' + ref.cvss.toFixed(1) + '/10'
        : ref.cves.length ? ref.cves.join(', ') : null,
      cves: kind === 'nvd' ? [ref.id] : ref.cves,
      knownRansomwareUse: false,
      href: null,
      externalUrl: isSafeHttpUrl(ref.url) ? ref.url : null,
    });
  }

  return events.sort((a, b) => {
    const byDate = b.date.localeCompare(a.date);
    if (byDate !== 0) {
      return byDate;
    }
    return a.id.localeCompare(b.id);
  });
}
