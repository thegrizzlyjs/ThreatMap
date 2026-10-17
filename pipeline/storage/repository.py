"""Couche d'accès aux données : seul module autorisé à contenir du SQL.

Les requêtes restent en SQL standard pour faciliter un passage à PostgreSQL.
"""

import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from typing import Any

from pipeline.models import Advisory, Vulnerability
from pipeline.storage.records import (
    CollectorRunRecord,
    IncidentRecord,
    IncidentSourceRecord,
    OrganizationRecord,
    RawItemRecord,
    VerificationEventRecord,
)


def utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class Repository:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def commit(self) -> None:
        self.conn.commit()

    # Organisations -----------------------------------------------------

    def upsert_organization(
        self,
        *,
        name: str,
        normalized_name: str,
        domain: str | None = None,
        siren: str | None = None,
        sector: str | None = None,
        naf_code: str | None = None,
        commune_code: str | None = None,
        commune_name: str | None = None,
        department_code: str | None = None,
        latitude: float | None = None,
        longitude: float | None = None,
        match_method: str | None = None,
        match_confidence: float | None = None,
    ) -> int:
        """Crée l'organisation, ou la met à jour si le SIREN existe déjà."""
        now = utc_now()
        values = (
            name, normalized_name, domain, siren, sector, naf_code, commune_code,
            commune_name, department_code, latitude, longitude, match_method,
            match_confidence,
        )
        existing = self.get_organization_by_siren(siren) if siren else None
        if existing is not None:
            self.conn.execute(
                "UPDATE organizations SET name = ?, normalized_name = ?, domain = ?, siren = ?, "
                "sector = ?, naf_code = ?, commune_code = ?, commune_name = ?, "
                "department_code = ?, latitude = ?, longitude = ?, match_method = ?, "
                "match_confidence = ?, updated_at = ? WHERE id = ?",
                (*values, now, existing.id),
            )
            return existing.id
        cursor = self.conn.execute(
            "INSERT INTO organizations (name, normalized_name, domain, siren, sector, naf_code, "
            "commune_code, commune_name, department_code, latitude, longitude, match_method, "
            "match_confidence, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (*values, now, now),
        )
        return _lastrowid(cursor)

    def get_organization(self, organization_id: int) -> OrganizationRecord | None:
        row = self.conn.execute(
            f"SELECT {_ORG_COLUMNS} FROM organizations WHERE id = ?", (organization_id,)
        ).fetchone()
        return OrganizationRecord(**dict(row)) if row else None

    def get_organization_by_siren(self, siren: str) -> OrganizationRecord | None:
        row = self.conn.execute(
            f"SELECT {_ORG_COLUMNS} FROM organizations WHERE siren = ?", (siren,)
        ).fetchone()
        return OrganizationRecord(**dict(row)) if row else None

    # Éléments bruts ----------------------------------------------------

    def insert_raw_item(
        self, *, source: str, external_id: str, payload: str, collected_at: str | None = None
    ) -> tuple[int, bool]:
        """Insère un élément brut. Renvoie ``(id, créé)`` ; ne duplique jamais."""
        existing = self.conn.execute(
            "SELECT id FROM raw_items WHERE source = ? AND external_id = ?",
            (source, external_id),
        ).fetchone()
        if existing:
            return int(existing["id"]), False
        cursor = self.conn.execute(
            "INSERT INTO raw_items (source, external_id, payload, payload_sha256, collected_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (source, external_id, payload, sha256_text(payload), collected_at or utc_now()),
        )
        return _lastrowid(cursor), True

    def list_unprocessed_raw_items(self, source: str) -> list[RawItemRecord]:
        rows = self.conn.execute(
            f"SELECT {_RAW_COLUMNS} FROM raw_items WHERE source = ? AND processed_at IS NULL "
            "ORDER BY id",
            (source,),
        ).fetchall()
        return [RawItemRecord(**dict(row)) for row in rows]

    def mark_raw_item_processed(self, raw_item_id: int) -> None:
        self.conn.execute(
            "UPDATE raw_items SET processed_at = ? WHERE id = ?", (utc_now(), raw_item_id)
        )

    # Incidents ---------------------------------------------------------

    def create_incident(
        self,
        *,
        incident_id: str,
        victim_name: str,
        normalized_name: str,
        threat_type: str,
        first_claim_date: str,
        verification_status: str,
        domain: str | None = None,
        group_name: str | None = None,
        organization_id: int | None = None,
        corroboration_score: int | None = None,
        claimed_sector: str | None = None,
    ) -> str:
        now = utc_now()
        self.conn.execute(
            "INSERT INTO incidents (id, organization_id, victim_name, normalized_name, domain, "
            "threat_type, group_name, first_claim_date, verification_status, "
            "corroboration_score, claimed_sector, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                incident_id, organization_id, victim_name, normalized_name, domain,
                threat_type, group_name, first_claim_date, verification_status,
                corroboration_score, claimed_sector, now, now,
            ),
        )
        return incident_id

    def get_incident(self, incident_id: str) -> IncidentRecord | None:
        row = self.conn.execute(
            f"SELECT {_INCIDENT_COLUMNS} FROM incidents WHERE id = ?", (incident_id,)
        ).fetchone()
        return IncidentRecord(**dict(row)) if row else None

    def list_incidents(self) -> list[IncidentRecord]:
        rows = self.conn.execute(
            f"SELECT {_INCIDENT_COLUMNS} FROM incidents ORDER BY first_claim_date DESC, id"
        ).fetchall()
        return [IncidentRecord(**dict(row)) for row in rows]

    def find_incidents(
        self, *, normalized_name: str | None = None, domain: str | None = None
    ) -> list[IncidentRecord]:
        """Incidents dont le nom normalisé OU le domaine correspond."""
        clauses: list[str] = []
        params: list[Any] = []
        if normalized_name:
            clauses.append("normalized_name = ?")
            params.append(normalized_name)
        if domain:
            clauses.append("domain = ?")
            params.append(domain)
        if not clauses:
            return []
        rows = self.conn.execute(
            f"SELECT {_INCIDENT_COLUMNS} FROM incidents WHERE {' OR '.join(clauses)} "
            "ORDER BY first_claim_date, id",
            params,
        ).fetchall()
        return [IncidentRecord(**dict(row)) for row in rows]

    def update_incident(self, incident_id: str, **fields: Any) -> None:
        allowed = {
            "organization_id", "victim_name", "domain", "group_name", "first_claim_date",
            "verification_status", "corroboration_score", "claimed_sector",
        }
        unknown = set(fields) - allowed
        if unknown:
            raise ValueError(f"Champs non modifiables : {sorted(unknown)}")
        if not fields:
            return
        assignments = ", ".join(f"{name} = ?" for name in fields)
        self.conn.execute(
            f"UPDATE incidents SET {assignments}, updated_at = ? WHERE id = ?",
            (*fields.values(), utc_now(), incident_id),
        )

    # Sources d'un incident ---------------------------------------------

    def add_incident_source(
        self,
        *,
        incident_id: str,
        source_name: str,
        source_type: str,
        url: str,
        published_at: str,
        raw_item_id: int | None = None,
    ) -> bool:
        """Rattache une source à un incident. Renvoie ``False`` si elle y était déjà."""
        cursor = self.conn.execute(
            "INSERT INTO incident_sources (incident_id, raw_item_id, source_name, source_type, "
            "url, published_at) VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (incident_id, url) DO NOTHING",
            (incident_id, raw_item_id, source_name, source_type, url, published_at),
        )
        return cursor.rowcount == 1

    def list_incident_sources(self, incident_id: str) -> list[IncidentSourceRecord]:
        rows = self.conn.execute(
            "SELECT id, incident_id, raw_item_id, source_name, source_type, url, published_at "
            "FROM incident_sources WHERE incident_id = ? ORDER BY published_at, id",
            (incident_id,),
        ).fetchall()
        return [IncidentSourceRecord(**dict(row)) for row in rows]

    # Vérification -----------------------------------------------------

    def add_verification_event(
        self,
        *,
        incident_id: str,
        status: str,
        reason: str,
        source_url: str | None = None,
        occurred_at: str | None = None,
    ) -> int:
        cursor = self.conn.execute(
            "INSERT INTO verification_events (incident_id, status, occurred_at, reason, "
            "source_url) VALUES (?, ?, ?, ?, ?)",
            (incident_id, status, occurred_at or utc_now(), reason, source_url),
        )
        return _lastrowid(cursor)

    def list_verification_events(self, incident_id: str) -> list[VerificationEventRecord]:
        rows = self.conn.execute(
            "SELECT id, incident_id, status, occurred_at, reason, source_url "
            "FROM verification_events WHERE incident_id = ? ORDER BY occurred_at, id",
            (incident_id,),
        ).fetchall()
        return [VerificationEventRecord(**dict(row)) for row in rows]

    # Exécutions des collecteurs ----------------------------------------

    def start_collector_run(self, source: str, *, status: str = "running") -> int:
        cursor = self.conn.execute(
            "INSERT INTO collector_runs (source, started_at, status) VALUES (?, ?, ?)",
            (source, utc_now(), status),
        )
        return _lastrowid(cursor)

    def finish_collector_run(
        self,
        run_id: int,
        *,
        status: str,
        items_seen: int = 0,
        items_new: int = 0,
        responses: int = 0,
        error: str | None = None,
    ) -> None:
        self.conn.execute(
            "UPDATE collector_runs SET finished_at = ?, status = ?, items_seen = ?, "
            "items_new = ?, responses = ?, error = ? WHERE id = ?",
            (utc_now(), status, items_seen, items_new, responses, error, run_id),
        )

    def list_collector_runs(self, source: str | None = None) -> list[CollectorRunRecord]:
        query = (
            "SELECT id, source, started_at, finished_at, status, items_seen, items_new, "
            "responses, error FROM collector_runs"
        )
        params: tuple[str, ...] = ()
        if source is not None:
            query += " WHERE source = ?"
            params = (source,)
        rows = self.conn.execute(query + " ORDER BY id", params).fetchall()
        return [CollectorRunRecord(**dict(row)) for row in rows]

    # Cache des API publiques -------------------------------------------

    def get_cached(
        self, namespace: str, key: str, *, max_age_days: int | None = None
    ) -> str | None:
        row = self.conn.execute(
            "SELECT value, fetched_at FROM lookup_cache WHERE namespace = ? AND cache_key = ?",
            (namespace, key),
        ).fetchone()
        if row is None:
            return None
        if max_age_days is not None:
            fetched = datetime.strptime(row["fetched_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
            if (datetime.now(UTC) - fetched).days > max_age_days:
                return None
        return str(row["value"])

    def put_cached(self, namespace: str, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT INTO lookup_cache (namespace, cache_key, value, fetched_at) "
            "VALUES (?, ?, ?, ?) "
            "ON CONFLICT (namespace, cache_key) DO UPDATE SET value = excluded.value, "
            "fetched_at = excluded.fetched_at",
            (namespace, key, value, utc_now()),
        )

    # Vulnérabilités ----------------------------------------------------

    def upsert_vulnerability(self, vulnerability: Vulnerability) -> None:
        v = vulnerability
        self.conn.execute(
            "INSERT INTO vulnerabilities (cve_id, vendor_project, product, name, "
            "short_description, required_action, date_added, due_date, known_ransomware_use, "
            "cwes, source_name, source_url, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (cve_id) DO UPDATE SET vendor_project = excluded.vendor_project, "
            "product = excluded.product, name = excluded.name, "
            "short_description = excluded.short_description, "
            "required_action = excluded.required_action, date_added = excluded.date_added, "
            "due_date = excluded.due_date, known_ransomware_use = excluded.known_ransomware_use, "
            "cwes = excluded.cwes, source_url = excluded.source_url, "
            "updated_at = excluded.updated_at",
            (
                v.cve_id, v.vendor_project, v.product, v.name, v.short_description,
                v.required_action, v.date_added.isoformat(),
                v.due_date.isoformat() if v.due_date else None, int(v.known_ransomware_use),
                json.dumps(v.cwes), v.source_name, str(v.source_url), utc_now(),
            ),
        )

    def list_vulnerabilities(self) -> list[Vulnerability]:
        rows = self.conn.execute(
            "SELECT cve_id, vendor_project, product, name, short_description, required_action, "
            "date_added, due_date, known_ransomware_use, cwes, source_name, source_url "
            "FROM vulnerabilities ORDER BY date_added DESC, cve_id"
        ).fetchall()
        return [
            Vulnerability.model_validate(
                {**dict(row), "cwes": json.loads(row["cwes"]),
                 "known_ransomware_use": bool(row["known_ransomware_use"])}
            )
            for row in rows
        ]

    # Publications d'autorités ------------------------------------------

    def upsert_advisory(self, advisory: Advisory) -> None:
        a = advisory
        self.conn.execute(
            "INSERT INTO advisories (url, source_name, kind, title, published_at, excerpt, cves, "
            "updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (url) DO UPDATE SET title = excluded.title, "
            "published_at = excluded.published_at, excerpt = excluded.excerpt, "
            "cves = excluded.cves, updated_at = excluded.updated_at",
            (
                str(a.url), a.source_name, a.kind, a.title, a.published_at.isoformat(),
                a.excerpt, json.dumps(a.cves), utc_now(),
            ),
        )

    def list_advisories(self) -> list[Advisory]:
        rows = self.conn.execute(
            "SELECT url, source_name, kind, title, published_at, excerpt, cves "
            "FROM advisories ORDER BY published_at DESC, url"
        ).fetchall()
        return [
            Advisory.model_validate({**dict(row), "cves": json.loads(row["cves"])})
            for row in rows
        ]


_ORG_COLUMNS = (
    "id, name, normalized_name, domain, siren, sector, naf_code, commune_code, commune_name, "
    "department_code, latitude, longitude, match_method, match_confidence"
)
_RAW_COLUMNS = "id, source, external_id, payload, payload_sha256, collected_at, processed_at"
_INCIDENT_COLUMNS = (
    "id, organization_id, victim_name, normalized_name, domain, threat_type, group_name, "
    "first_claim_date, verification_status, corroboration_score, claimed_sector, created_at, "
    "updated_at"
)


def _lastrowid(cursor: sqlite3.Cursor) -> int:
    if cursor.lastrowid is None:
        raise RuntimeError("L'insertion n'a pas renvoyé d'identifiant.")
    return cursor.lastrowid
