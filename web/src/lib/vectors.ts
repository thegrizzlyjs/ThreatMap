import type { Feed, IncidentFeature, Stats } from './schemas';
import { computeIncidentSeverity, SECTOR_TO_NAF } from './soc-filters';
import type { GovernedSource } from './sources';

export type VectorId = 'ransomware' | 'kev' | 'certfr' | 'euvd' | 'misp' | 'oiv';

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
  readonly kevVendors: readonly VectorDistributionItem[];
  readonly advisoryKinds: readonly VectorDistributionItem[];
  readonly nationalClaims: Stats['national_claims'];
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
): VectorDistributionItem[] {
  const safeTotal = Math.max(total, 1);
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, limit)
    .map(([label, count]) => ({
      label,
      count,
      percent: Math.round((count / safeTotal) * 100),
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
  for (const vuln of feed.vulnerabilities) {
    vendorCounts.set(vuln.vendor_project, (vendorCounts.get(vuln.vendor_project) ?? 0) + 1);
  }

  const advCounts = new Map<string, number>();
  for (const adv of feed.advisories) {
    const key = `${adv.source_name} (${adv.kind})`;
    advCounts.set(key, (advCounts.get(key) ?? 0) + 1);
  }

  const euvdSource = governedSources.find((s) => s.name.toLowerCase().includes('euvd'));
  const mispEntries = governedSources.filter((s) => s.name.toLowerCase().includes('misp'));

  const countFor = (name: string) => stats.bulletin_totals[name] ?? 0;
  const statusFor = (name: string) => stats.sources.find(s => s.source === name)?.last_status ?? 'indisponible';
  const mispCount = mispEntries.reduce((sum, entry) => sum + countFor(entry.name), 0);
  const mispSources: VectorDistributionItem[] = mispEntries.map((entry) => ({
    label: entry.name,
    count: countFor(entry.name),
    percent: mispCount ? Math.round(100 * countFor(entry.name) / mispCount) : 0,
    badge: statusFor(entry.name),
  }));

  return {
    generatedAt: stats.generated_at,
    vulnerabilitiesTotal: stats.vulnerabilities_total,
    advisoriesTotal: stats.advisories_total,
    kevVendors: toDistribution(vendorCounts, feed.vulnerabilities.length, 5),
    advisoryKinds: toDistribution(advCounts, feed.advisories.length, 5),
    nationalClaims: stats.national_claims,
    euvdCount: countFor('EUVD ENISA'),
    euvdStatus: statusFor(euvdSource?.name ?? 'EUVD ENISA'),
    mispCount,
    mispSources,
  };
}

export function computeVectorSummaries(
  filteredIncidents: readonly CompactVectorIncident[],
  staticContext: StaticVectorContext,
): VectorSummary[] {
  const groupCounts = new Map<string, number>();
  const oivNafCounts = new Map<string, number>();
  let oivTotal = 0;

  for (const inc of filteredIncidents) {
    const groupLabel = `claimed by ${inc.claimedBy}`;
    groupCounts.set(groupLabel, (groupCounts.get(groupLabel) ?? 0) + 1);

    if (inc.nafSection && OIV_SET.has(inc.nafSection)) {
      oivTotal++;
      const nafName = NAF_LABELS[inc.nafSection] ?? `Section NAF ${inc.nafSection}`;
      oivNafCounts.set(nafName, (oivNafCounts.get(nafName) ?? 0) + 1);
    }
  }

  const national = staticContext.nationalClaims;
  const ransomBreakdown = toDistribution(groupCounts, filteredIncidents.length, 6);
  const oivBreakdown = toDistribution(oivNafCounts, oivTotal, 6);

  return [
    {
      id: 'ransomware',
      label: 'RANSOMWARE',
      subtitle: national ? 'France · ' + national.month : 'Revendications DLS',
      count: national?.count ?? filteredIncidents.length,
      description: national
        ? 'Noms distincts cités dans les revendications non vérifiées découvertes en France en ' +
          national.month + '. Ce total national reste indépendant des filtres de la carte.'
        :
        'Revendications publiques de rançongiciel issues des sites de divulgation (DLS) et recoupements OSINT correspondant aux filtres actifs.',
      attributionNote:
        'Mention obligatoire : toute entrée « claimed by » demeure une allégation non vérifiée hors confirmation publique ou ANSSI/CERT.',
      governanceNote: 'Source validée : Ransomware.live (métadonnées publiques uniquement).',
      breakdown: national
        ? [{ label: 'France · revendications non vérifiées', count: national.count, percent: national.count ? 100 : 0 }]
        : ransomBreakdown.length > 0
          ? ransomBreakdown
          : [{ label: 'Aucune revendication pour cette sélection', count: 0, percent: 0 }],
      actionHref: national ? '/methodologie/#synthese-nationale' : '/evenements/?vecteur=ransomware',
      actionLabel: national ? 'Comprendre le calcul' : 'Voir les revendications',
    },
    {
      id: 'kev',
      label: 'CVE / KEV',
      subtitle: 'Failles exploitées',
      count: staticContext.vulnerabilitiesTotal,
      description:
        'Catalogue des vulnérabilités activement exploitées recensées par la CISA (Known Exploited Vulnerabilities) avec répartition sur les 200 dernières entrées au maximum.',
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
      actionHref: '/evenements/?vecteur=kev',
      actionLabel: 'Explorer le catalogue KEV',
    },
    {
      id: 'certfr',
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
      actionHref: '/evenements/?vecteur=certfr',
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
        'ENISA · Sélection des 100 premières références renvoyées par EUVD.',
      governanceNote: `Dernière collecte EUVD · ${staticContext.euvdStatus}`,
      breakdown: [
        {
          label: 'Références EUVD publiées',
          count: staticContext.euvdCount,
          percent: staticContext.euvdCount ? 100 : 0,
          badge: staticContext.euvdStatus,
        },
      ],
      actionHref: '/evenements/?vecteur=euvd',
      actionLabel: 'Voir les références EUVD',
    },
    {
      id: 'misp',
      label: 'MISP',
      subtitle: 'Fiches publiques',
      count: staticContext.mispCount,
      description:
        'Total des fiches publiques par manifeste. Une fiche peut être reprise par plusieurs sources.',
      attributionNote:
        'Aucune donnée personnelle ni adresse IP individuelle n’est exposée dans les exports publics.',
      governanceNote: 'Flux MISP CIRCL & CERT-FR TLP:CLEAR documentés dans SOURCES.md.',
      breakdown:
        staticContext.mispSources.length > 0
          ? staticContext.mispSources
          : [
              {
                label: 'Aucun manifeste disponible',
                count: 0,
                percent: 0,
                badge: 'to verify',
              },
            ],
      actionHref: '/evenements/?vecteur=misp',
      actionLabel: 'Voir les totaux par date',
    },
    {
      id: 'oiv',
      label: 'OIV / SECTEURS',
      subtitle: 'Impacts critiques',
      count: oivTotal,
      description:
        'Signalements visant des entités relevant de secteurs essentiels ou critiques (Santé Q, Administration O, Numérique J, Industrie C, Énergie D/E, Transport H, Finance K).',
      attributionNote:
        'Le secteur NAF provient de la DINUM. Il ne prouve aucune désignation officielle comme OIV.',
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
