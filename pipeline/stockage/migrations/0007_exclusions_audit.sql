-- Exclusions de droit de réponse et journal d'audit append-only.
CREATE TABLE exclusions_droit_reponse (
    id_exclusion TEXT PRIMARY KEY,
    empreinte_cible TEXT NOT NULL UNIQUE,
    motif TEXT NOT NULL,
    date_demande TEXT NOT NULL,
    date_expiration TEXT,
    statut TEXT NOT NULL DEFAULT 'ACTIF' CHECK (statut IN ('ACTIF', 'REVOQUE'))
);
CREATE INDEX idx_exclusions_statut_expiration
    ON exclusions_droit_reponse (statut, date_expiration);

CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY,
    horodatage_utc TEXT NOT NULL,
    identifiant_operateur TEXT NOT NULL,
    type_operation TEXT NOT NULL,
    empreinte_enregistrement TEXT NOT NULL
);
CREATE TRIGGER audit_log_interdire_modification
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log est append-only');
END;
CREATE TRIGGER audit_log_interdire_suppression
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log est append-only');
END;

CREATE INDEX IF NOT EXISTS idx_incidents_temporalite_statut
    ON incidents (first_claim_date DESC, verification_status);
CREATE INDEX IF NOT EXISTS idx_organisations_geospatial
    ON organizations (latitude, longitude);
CREATE INDEX IF NOT EXISTS idx_advisories_date_publication
    ON advisories (published_at DESC);
