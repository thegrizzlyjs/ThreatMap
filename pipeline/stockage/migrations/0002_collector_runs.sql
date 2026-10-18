-- Journal des exécutions de collecteurs (supervision, fraîcheur des sources).
CREATE TABLE collector_runs (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL CHECK (status IN ('running', 'success', 'failed', 'skipped')),
    items_seen INTEGER NOT NULL DEFAULT 0,
    items_new INTEGER NOT NULL DEFAULT 0,
    responses INTEGER NOT NULL DEFAULT 0,
    error TEXT
);
CREATE INDEX idx_collector_runs_source ON collector_runs (source, started_at);
