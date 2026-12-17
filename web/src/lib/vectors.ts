import type { Feed, IncidentFeature, Stats } from './schemas';
import { computeIncidentSeverity, SECTOR_TO_NAF } from './soc-filters';
import type { GovernedSource } from './sources';
import { getVerificationMeta } from './verification';

export type VectorId = 'ransomware' | 'cve_kev' | 'cert_fr' | 'euvd' | 'misp' | 'oiv_sectors';

export interface VectorDistributionItem {
  readonly label: string;
  readonly count: number;
  readonly percent: number;
  readonly badge?: string;
}

export interface VectorSummary {
  readonly id: VectorId;
  readonly label: string;
  readonly subtitle: string;
  readonly count: number;
  readonly description: string;
  readonly attributionNote: string;
  readonly governanceNote: string;
  readonly breakdown: readonly VectorDistributionItem[];
  readonly actionHref?: string;
  readonly actionLabel?: string;
  readonly filterSector?: string;
}

export interface CompactVectorIncident {
  readonly id: string;
  readonly date: string;
  readonly status: string;
  readonly claimedBy: string;
  readonly department: string;
  readonly nafSection: string;
  readonly group: string;
  readonly severity: string;
  readonly searchBlob: string;
}

export interface StaticVectorContext {
  readonly generatedAt: string;
  readonly vulnerabilitiesTotal: number;
  readonly advisoriesTotal: number;
  readonly criticalAlertsCount: number;
  readonly kevRansomwareCount: number;
  readonly kevVendors: readonly VectorDistributionItem[];
  readonly advisoryKinds: readonly VectorDistributionItem[];
  readonly euvdCount: number;
  readonly euvdStatus: string;
  readonly mispCount: number;
  readonly mispSources: readonly VectorDistributionItem[];
}

export interface VectorsDataPayload {
  readonly staticContext: StaticVectorContext;
  readonly incidents: readonly CompactVectorIncident[];
}

const NAF_LABELS: Record<string, string> = {
  Q: 'Santé & Médico-social (Q)',
  O: 'Administration publique (O)',
  P: 'Éducation & Enseignement (P)',
  J: 'Numérique & Télécoms (J)',
  C: 'Industrie manufacturière (C)',
  D: 'Énergie & Électricité (D)',
  E: 'Eau & Assainissement (E)',
  H: 'Transport & Logistique (H)',
  K: 'Banque & Assurance (K)',
  F: 'Construction & BTP (F)',
  G: 'Commerce & Distribution (G)',
  M: 'Services spécialisés (M)',
};

const OIV_SET = new Set(SECTOR_TO_NAF['oiv'] ?? []);

function toDistribution(
  counts: Map<string, number>,
  total: number,
  limit = 6,
  badgeMap?: Map<string, string>,
): VectorDistributionItem[] {
  const safeTotal = Math.max(total, 1);
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, limit)
    .map(([label, count]) => ({
      label,
      count,
      percent: Math.round((count / safeTotal) * 100),
      badge: badgeMap?.get(label),
    }));
}

export function buildCompactVectorIncidents(
  incidents: readonly IncidentFeature[],
  stats: Stats,
): CompactVectorIncident[] {
  return incidents.map((feature) => {
    const props = feature.properties;
    const deptSummary = props.department ? stats.departments_summary[props.department] : undefined;
    const severity = computeIncidentSeverity(props.status, deptSummary?.status);
    const claimedBy = props.claimed_by?.trim() || 'source non attribuée';
    return {
      id: props.id,
      date: props.first_claim_date,
      status: props.status,
      claimedBy,
      department: props.department ?? '',
      nafSection: props.naf_section ?? '',
      group: props.claimed_by ?? '',
      severity,
      searchBlob: [
        props.organization,
        claimedBy,
        props.commune ?? '',
        props.department ?? '',
        props.naf_section ?? '',
        props.id,
      ]
        .join(' ')
        .toLowerCase(),
    };
  });
}

export function buildStaticVectorContext(
  stats: Stats,
  feed: Feed,
  governedSources: readonly GovernedSource[],
): StaticVectorContext {
  const vendorCounts = new Map<string, number>();
  let kevRansomwareCount = 0;
  for (const vuln of feed.vulnerabilities) {
    vendorCounts.set(vuln.vendor_project, (vendorCounts.get(vuln.vendor_project) ?? 0) + 1);
    if (vuln.known_ransomware_use) kevRansomwareCount++;
  }

  const advCounts = new Map<string, number>();
  for (const adv of feed.advisories) {
    const key = `${adv.source_name} (${adv.kind})`;
    advCounts.set(key, (advCounts.get(key) ?? 0) + 1);
  }

  const euvdSource = governedSources.find((s) => s.name.toLowerCase().includes('euvd'));
  const mispEntries = governedSources.filter((s) => s.name.toLowerCase().includes('misp'));

  const correlatedCves = new Set<string>();
  for (const alert of stats.critical_alerts) {
    for (const cve of alert.correlated_cve) {
      correlatedCves.add(cve);
    }
  }

  const mispSources: VectorDistributionItem[] = mispEntries.map((entry) => ({
    label: entry.name,
    count: entry.status === 'validated' ? 1 : 0,
    percent: entry.status === 'validated' ? 100 : 25,
    badge: entry.status,
  }));

  return {
    generatedAt: stats.generated_at,
    vulnerabilitiesTotal: stats.vulnerabilities_total,
    advisoriesTotal: stats.advisories_total,
    criticalAlertsCount: stats.critical_alerts.length + correlatedCves.size,
    kevRansomwareCount,
    kevVendors: toDistribution(vendorCounts, feed.vulnerabilities.length, 5),
    advisoryKinds: toDistribution(advCounts, feed.advisories.length, 5),
    euvdCount: 0,
    euvdStatus: euvdSource?.status ?? 'to verify',
    mispCount: correlatedCves.size,
    mispSources,
  };
}

export function computeVectorSummaries(
  filteredIncidents: readonly CompactVectorIncident[],
  staticContext: StaticVectorContext,
): VectorSummary[] {
  const groupCounts = new Map<string, number>();
  const statusCounts = new Map<string, number>();
  const oivNafCounts = new Map<string, number>();
  let oivTotal = 0;

  for (const inc of filteredIncidents) {
    const groupLabel = `claimed by ${inc.claimedBy}`;
    groupCounts.set(groupLabel, (groupCounts.get(groupLabel) ?? 0) + 1);

    const statusLabel = getVerificationMeta(
      inc.status as 'claimed' | 'corroborated' | 'confirmed' | 'denied',
    ).label;
    statusCounts.set(statusLabel, (statusCounts.get(statusLabel) ?? 0) + 1);

    if (inc.nafSection && OIV_SET.has(inc.nafSection)) {
      oivTotal++;
      const nafName = NAF_LABELS[inc.nafSection] ?? `Section NAF ${inc.nafSection}`;
      oivNafCounts.set(nafName, (oivNafCounts.get(nafName) ?? 0) + 1);
    }
  }

  const ransomBreakdown = toDistribution(groupCounts, filteredIncidents.length, 6);
  const oivBreakdown = toDistribution(oivNafCounts, oivTotal, 6);

  return [
    {
      id: 'ransomware',
      label: 'RANSOMWARE',
      subtitle: 'Revendications DLS',
      count: filteredIncidents.length,
      description:
        'Revendications publiques de rançongiciel issues des sites de divulgation (DLS) et recoupements OSINT correspondant aux filtres actifs.',
      attributionNote:
        'Mention obligatoire : toute entrée « claimed by » demeure une allégation non vérifiée hors confirmation publique ou ANSSI/CERT.',
      governanceNote: 'Source validée : Ransomware.live (métadonnées publiques uniquement).',
      breakdown:
        ransomBreakdown.length > 0
          ? ransomBreakdown
          : [{ label: 'Aucune revendication pour cette sélection', count: 0, percent: 0 }],
      actionHref: '/evenements/?kind=incident',
      actionLabel: 'Voir les revendications',
    },
    {
      id: 'cve_kev',
      label: 'CVE / KEV',
      subtitle: 'Failles exploitées',
      count: staticContext.vulnerabilitiesTotal,
      description:
        'Catalogue des vulnérabilités activement exploitées recensées par la CISA (Known Exploited Vulnerabilities) corrélées aux campagnes.',
      attributionNote:
        'La corrélation par CVE relie des bulletins publics, jamais l’exploitation confirmée chez une victime sans preuve officielle.',
      governanceNote: 'Source validée : CISA KEV (CC0 1.0 Public Domain).',
      breakdown:
        staticContext.kevVendors.length > 0
          ? staticContext.kevVendors
          : [
              {
                label: 'Aucune vulnérabilité KEV dans ce jeu de données',
                count: 0,
                percent: 0,
                badge: 'validated',
              },
            ],
      actionHref: '/evenements/?kind=vulnerability',
      actionLabel: 'Explorer le catalogue KEV',
    },
    {
      id: 'cert_fr',
      label: 'CERT-FR',
      subtitle: 'Avis & Alertes ANSSI',
      count: staticContext.advisoriesTotal,
      description:
        'Avis, alertes de sécurité et indicateurs institutionnels publiés par le CERT-FR (ANSSI) pour le périmètre national.',
      attributionNote:
        'Seuls le titre, la date, un court extrait et le lien officiel CERT-FR sont indexés (Licence Ouverte 2.0).',
      governanceNote: 'Source validée : CERT-FR (ANSSI, etalab-2.0).',
      breakdown:
        staticContext.advisoryKinds.length > 0
          ? staticContext.advisoryKinds
          : [
              {
                label: 'Aucun avis CERT-FR dans ce jeu de données',
                count: 0,
                percent: 0,
                badge: 'validated',
              },
            ],
      actionHref: '/evenements/?kind=advisory',
      actionLabel: 'Voir les avis CERT-FR',
    },
    {
      id: 'euvd',
      label: 'EUVD',
      subtitle: 'Bulletins européens',
      count: staticContext.euvdCount,
      description:
        'Base européenne des vulnérabilités EUVD (ENISA) destinée à croiser les bulletins de sécurité de l’Union européenne.',
      attributionNote:
        'Gouvernance stricte : aucun chiffre n’est extrapolé tant que le connecteur reste en attente de validation juridique.',
      governanceNote: `Statut SOURCES.md : ${staticContext.euvdStatus} (collecteur inactif par défaut).`,
      breakdown: [
        {
          label: 'EUVD ENISA (revue juridique en attente)',
          count: staticContext.euvdCount,
          percent: 0,
          badge: staticContext.euvdStatus,
        },
      ],
      actionHref: '/sources/',
      actionLabel: 'Consulter SOURCES.md',
    },
    {
      id: 'misp',
      label: 'MISP',
      subtitle: 'IoC corrélés',
      count: staticContext.mispCount,
      description:
        'Corrélations d’indicateurs et alertes techniques (CVE liées aux alertes critiques territoriales et flux MISP CIRCL / CERT-FR TLP:CLEAR).',
      attributionNote:
        'Aucune donnée personnelle ni adresse IP individuelle n’est exposée dans les exports publics.',
      governanceNote: 'Flux MISP CIRCL & CERT-FR TLP:CLEAR documentés dans SOURCES.md.',
      breakdown:
        staticContext.mispSources.length > 0
          ? staticContext.mispSources
          : [
              {
                label: 'Flux MISP en attente de validation',
                count: 0,
                percent: 0,
                badge: 'to verify',
              },
            ],
      actionHref: '/sources/',
      actionLabel: 'Gouvernance des flux',
    },
    {
      id: 'oiv_sectors',
      label: 'OIV / SECTEURS',
      subtitle: 'Impacts critiques',
      count: oivTotal,
      description:
        'Signalements visant des entités relevant de secteurs essentiels ou critiques (Santé Q, Administration O, Numérique J, Industrie C, Énergie D/E, Transport H, Finance K).',
      attributionNote:
        'Le rattachement sectoriel NAF provient de l’API Recherche d’entreprises (DINUM) et respecte les seuils de confiance.',
      governanceNote: 'Calcul temps réel synchronisé avec les filtres multicritères.',
      breakdown:
        oivBreakdown.length > 0
          ? oivBreakdown
          : [{ label: 'Aucun impact critique OIV pour cette sélection', count: 0, percent: 0 }],
      filterSector: 'oiv',
      actionLabel: 'Filtrer secteurs OIV',
    },
  ];
}
