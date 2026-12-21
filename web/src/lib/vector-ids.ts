/** Identifiants de vecteurs admis dans les filtres et les synthèses. */
export const VECTOR_IDS = ['ransomware', 'kev', 'certfr', 'euvd', 'misp', 'oiv'] as const;
export type VectorId = (typeof VECTOR_IDS)[number];
