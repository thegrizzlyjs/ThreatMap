-- Publications d'autorités (CERT-FR) : titre, lien, date et court extrait uniquement.
CREATE TABLE advisories (
    url TEXT PRIMARY KEY,
    source_name TEXT NOT NULL,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    published_at TEXT NOT NULL,
    excerpt TEXT NOT NULL,
    cves TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX idx_advisories_published ON advisories (published_at);
