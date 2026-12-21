export type VerificationStatus = 'claimed' | 'corroborated' | 'confirmed' | 'denied';

export interface VerificationMeta {
  readonly code: VerificationStatus;
  readonly label: string;
  readonly institutionalBadge: string;
  readonly cssModifier: 'claimed' | 'corroborated' | 'confirmed' | 'denied';
}

const VERIFICATION_META_MAP: Record<VerificationStatus, VerificationMeta> = {
  claimed: {
    code: 'claimed',
    label: 'REVENDICATION NON VÉRIFIÉE',
    institutionalBadge: 'Allégation non vérifiée par une autorité',
    cssModifier: 'claimed',
  },
  corroborated: {
    code: 'corroborated',
    label: 'REVENDICATION NON VÉRIFIÉE · CORROBORÉE',
    institutionalBadge: 'Recoupement presse / OSINT (non confirmé ANSSI)',
    cssModifier: 'corroborated',
  },
  confirmed: {
    code: 'confirmed',
    label: 'CONFIRMÉ PUBLIQUEMENT',
    institutionalBadge: 'Confirmation publique, sans attribution à l’ANSSI / CERT',
    cssModifier: 'confirmed',
  },
  denied: {
    code: 'denied',
    label: 'Démenti publiquement',
    institutionalBadge: 'Démenti officiel enregistré',
    cssModifier: 'denied',
  },
};

/**
 * Retourne les métadonnées éthiques et institutionnelles pour un statut de vérification.
 */
export function getVerificationMeta(
  status: VerificationStatus,
  sources: readonly { type: string; url: string }[] = [],
): VerificationMeta {
  if (
    status === 'confirmed' &&
    sources.some(
      (source) =>
        source.type === 'official_authority' &&
        /^https:\/\/(?:www\.)?(?:cert\.(?:cyber|ssi)\.gouv\.fr|cyber\.gouv\.fr|ssi\.gouv\.fr)\//i.test(
          source.url,
        ),
    )
  ) {
    return {
      ...VERIFICATION_META_MAP.confirmed,
      label: 'CONFIRMÉ ANSSI / CERT',
      institutionalBadge: 'Confirmation institutionnelle documentée',
    };
  }
  return VERIFICATION_META_MAP[status];
}

/**
 * Formate obligatoirement l'attribution d'un incident avec la mention explicite ``claimed by ``.
 */
export function formatClaimAttribution(incident: {
  readonly claimed_by: string | null;
  readonly status: VerificationStatus;
}): string {
  const actor = incident.claimed_by?.trim() || 'source non attribuée';
  if (incident.status === 'confirmed') {
    return `claimed by ${actor} · confirmé publiquement`;
  }
  if (incident.status === 'corroborated') {
    return `claimed by ${actor} · corroboré`;
  }
  if (incident.status === 'denied') {
    return `claimed by ${actor} · démenti`;
  }
  return `claimed by ${actor} · non confirmé`;
}
