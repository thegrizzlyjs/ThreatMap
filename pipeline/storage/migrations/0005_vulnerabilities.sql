-- Vulnérabilités activement exploitées (CISA KEV). Jamais géolocalisées.
CREATE TABLE vulnerabilities (
    cve_id TEXT PRIMARY KEY,
    vendor_project TEXT NOT NULL,
    product TEXT NOT NULL,
    name TEXT NOT NULL,
    short_description TEXT NOT NULL,
    required_action TEXT NOT NULL,
    date_added TEXT NOT NULL,
    due_date TEXT,
    known_ransomware_use INTEGER NOT NULL CHECK (known_ransomware_use IN (0, 1)),
    cwes TEXT NOT NULL,
    source_name TEXT NOT NULL,
    source_url TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX idx_vulnerabilities_date_added ON vulnerabilities (date_added);
