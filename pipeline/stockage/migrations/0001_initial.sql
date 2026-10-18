-- Schéma initial. Aucune donnée personnelle : uniquement des métadonnées publiques
-- sur des organisations (personnes morales) et des liens vers les sources.

CREATE TABLE organizations (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    normalized_name TEXT NOT NULL,
    domain TEXT,
    siren TEXT UNIQUE CHECK (siren IS NULL OR length(siren) = 9),
    sector TEXT,
    naf_code TEXT,
    commune_code TEXT,
    commune_name TEXT,
    department_code TEXT,
    latitude REAL,
    longitude REAL,
    match_method TEXT,
    match_confidence REAL CHECK (match_confidence IS NULL OR match_confidence BETWEEN 0 AND 1),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX idx_organizations_normalized_name ON organizations (normalized_name);
CREATE INDEX idx_organizations_domain ON organizations (domain);

-- Éléments bruts collectés : un enregistrement par élément d'une source
-- (par exemple une revendication), avec son empreinte.
CREATE TABLE raw_items (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    external_id TEXT NOT NULL,
    payload TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    processed_at TEXT,
    UNIQUE (source, external_id)
);
CREATE INDEX idx_raw_items_unprocessed ON raw_items (source, processed_at);

CREATE TABLE incidents (
    id TEXT PRIMARY KEY,
    organization_id INTEGER REFERENCES organizations (id),
    victim_name TEXT NOT NULL,
    normalized_name TEXT NOT NULL,
    domain TEXT,
    threat_type TEXT NOT NULL,
    group_name TEXT,
    first_claim_date TEXT NOT NULL,
    verification_status TEXT NOT NULL
        CHECK (verification_status IN ('claimed', 'corroborated', 'confirmed', 'denied')),
    corroboration_score INTEGER CHECK (corroboration_score IS NULL OR corroboration_score BETWEEN 0 AND 100),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX idx_incidents_normalized_name ON incidents (normalized_name);
CREATE INDEX idx_incidents_domain ON incidents (domain);

-- Un incident peut avoir plusieurs sources.
CREATE TABLE incident_sources (
    id INTEGER PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    raw_item_id INTEGER REFERENCES raw_items (id),
    source_name TEXT NOT NULL,
    source_type TEXT NOT NULL,
    url TEXT NOT NULL,
    published_at TEXT NOT NULL,
    UNIQUE (incident_id, url)
);

CREATE TABLE verification_events (
    id INTEGER PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    status TEXT NOT NULL
        CHECK (status IN ('claimed', 'corroborated', 'confirmed', 'denied')),
    occurred_at TEXT NOT NULL,
    reason TEXT NOT NULL,
    source_url TEXT
);
CREATE INDEX idx_verification_events_incident ON verification_events (incident_id);
