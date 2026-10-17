-- Cache local des appels aux API publiques (Recherche d'entreprises, Géoplateforme).
CREATE TABLE lookup_cache (
    namespace TEXT NOT NULL,
    cache_key TEXT NOT NULL,
    value TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    PRIMARY KEY (namespace, cache_key)
);
