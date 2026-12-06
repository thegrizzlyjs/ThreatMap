# ThreatMap — Open-Source Cyber Threat and Data Leak Mapping Platform

**ThreatMap** is an open-source intelligence (OSINT) platform designed for the geospatial and sector-based visualization of claimed cyber incidents, actively exploited vulnerabilities, and institutional security advisories targeting organizations in France.

---

## Why ThreatMap?

### 1. The Urgent Need for Visibility Amid Data Leaks in France
Hospitals, local governments, critical infrastructure operators, SMEs, and large corporations across France face an unprecedented surge in ransomware attacks and data breaches. Yet, critical threat intelligence remains fragmented across technical bulletins, raw OSINT feeds, and closed proprietary platforms.

ThreatMap addresses this gap by providing practical **territorial and sector-specific visibility**, allowing citizens, researchers, journalists, students, and defenders (SOC/CERT teams) to see **what is happening and where**, without financial barriers or registration walls.

### 2. Reclaiming AI for Defense, Not Offense
At a time when artificial intelligence is frequently weaponized to automate reconnaissance, targeted phishing, or vulnerability discovery, ThreatMap embodies the opposite approach: **leveraging AI-assisted software engineering for open cyberdefense and the public interest**.

Within this project, AI is neither an opaque black box nor an offensive weapon:
* **No stolen or personal data is ever collected, analyzed, or hosted.**
* **AI is used to accelerate the creation of rigorous defensive tools**: structuring a heavily typed Python pipeline, deterministic correlation between public advisories (CERT-FR, CISA KEV, EUVD), and accessible educational cartography.
* **Full transparency under the AGPL-3.0 license**: every improvement remains an open, auditable public good.

---

## What the Platform Does

* **Standardized Multi-Source Collection:** Automated, resilient aggregation of trusted public sources (alerts and advisories from **CERT-FR**, the **CISA KEV** catalog, the European **EUVD / ENISA** database, public **MISP** feeds, and documented public extortion claims).
* **Sector and Territorial Qualification:** Identification of legal entities using official French registries (the Enterprise Search API / NAF classification) and precise mapping to French administrative departments via the **IGN Geoplatform**.
* **Threat-Vulnerability Correlation:** Cross-referencing active threat campaigns with known critical vulnerabilities, backed by a publicly documented department tension index.
* **Modern 100% Python, HTML5, and CSS3 Interface:** Interactive choropleth maps generated entirely via Python, native multi-criteria filters via URL query parameters (`GET`), high-contrast light/dark themes (WCAG 2.1 AA compliance), **zero client-side JavaScript, and zero user accounts**.

---

## Ethics, Compliance, and Right of Reply

ThreatMap adheres strictly to *Privacy by Design* and factual neutrality principles:
* **Zero personal or leaked data:** Only public metadata concerning legal entities (organization name, NAF sector, department, date, official source) is indexed.
* **Strict Distinction Between Facts and Claims:** Extortion group claims are explicitly labeled as unverified (`claimed by`), separating them clearly from alerts certified by national agencies (CERT-FR, CISA, ANSSI/ENISA).
* **Right of Rectification and Removal:** An audited exclusion mechanism allows the immediate removal of any contested or refuted entry through a dedicated procedure.

---

## Architecture and Technical Choices

```text
[ OSINT & Agency Sources (CERT-FR, CISA KEV, EUVD, MISP, NVD) ]
       │
       ▼
[ Asynchronous Python 3.11+ Pipeline (Pydantic v2, httpx, mypy --strict) ]
       │  Normalization, SIRENE/NAF resolution, IGN geocoding, correlation
       ▼
[ SQLite Pivot Storage (WAL mode, deterministic migrations, audit) ]
       │
       ▼
[ Web Generation & Mapping (Python, Jinja2, Semantic HTML5, CSS3) ]
       │  Zero JavaScript, zero cookies, state sharing via URL
       ▼
[ Instant Public and Auditable Consultation ]

# 1. Install dependencies
uv sync --all-groups

# 2. Run the pipeline in offline demonstration mode (without network calls)
uv run python -m pipeline --demo

# 3. Check static code quality, strict typing, and tests
uv run ruff check .
uv run mypy .
uv run pytest

## License
This project is distributed under the GNU Affero General Public License v3.0 (AGPL-3.0). You are free to use, study, modify, and redistribute this software, provided that any modified version or network-deployed service remains open under the same license.
