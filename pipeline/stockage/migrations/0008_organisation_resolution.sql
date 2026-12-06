-- Métadonnées légales et réglementaires publiques nécessaires à une résolution validée.
ALTER TABLE organizations ADD COLUMN siret_siege TEXT
    CHECK (siret_siege IS NULL OR length(siret_siege) = 14);
ALTER TABLE organizations ADD COLUMN code_naf TEXT;
ALTER TABLE organizations ADD COLUMN secteur_macro TEXT;
ALTER TABLE organizations ADD COLUMN resolution_confidence REAL
    CHECK (resolution_confidence IS NULL OR resolution_confidence BETWEEN 0 AND 1);
ALTER TABLE organizations ADD COLUMN tranche_effectif_salarie TEXT;
ALTER TABLE organizations ADD COLUMN categorie_entreprise TEXT
    CHECK (categorie_entreprise IS NULL OR categorie_entreprise IN ('PME', 'ETI', 'GE'));
ALTER TABLE organizations ADD COLUMN naf_version TEXT
    CHECK (naf_version IS NULL OR naf_version IN ('naf_rev2', 'naf_2025'));
ALTER TABLE organizations ADD COLUMN critical_sector_match INTEGER NOT NULL DEFAULT 0
    CHECK (critical_sector_match IN (0, 1));
