"""Couche d'accès aux données : seul module autorisé à contenir du SQL.

Les requêtes restent en SQL standard pour faciliter un passage à PostgreSQL.
"""

# Fonctions de hachage SHA-256
import hashlib

# Sérialisation et désérialisation JSON
import json

# Module standard SQLite
import sqlite3

# Gestion des dates et horodatages UTC
from datetime import UTC, datetime

# Type générique pour les paramètres SQL
from typing import Any

# Modèles de données applicatifs
from pipeline.models import Advisory, Vulnerability

# Enregistrements bruts et typés de la base de données
from pipeline.storage.records import (
    CollectorRunRecord,
    IncidentRecord,
    IncidentSourceRecord,
    OrganizationRecord,
    RawItemRecord,
    VerificationEventRecord,
)


def utc_now() -> str:
    """Retourne la date et l'heure UTC courante au format ISO 8601."""
    # Formate la date UTC en chaîne ISO
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_text(text: str) -> str:
    """Calcule l'empreinte hexadécimale SHA-256 d'une chaîne UTF-8."""
    # Hache la chaîne encodée en UTF-8
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class Repository:
    """Gestionnaire de persistance et d'accès aux données relationnelles."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        """Initialise le repository avec une connexion de base de données."""
        # Conserve la référence à la connexion SQLite
        self.conn: sqlite3.Connection = conn

    def commit(self) -> None:
        """Valide la transaction SQL en cours."""
        # Envoie l'instruction commit à la connexion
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
        # Horodatage courant
        now: str = utc_now()
        # Tuple des valeurs à insérer ou mettre à jour
        values = (
            name, normalized_name, domain, siren, sector, naf_code, commune_code,
            commune_name, department_code, latitude, longitude, match_method,
            match_confidence,
        )
        # Recherche si l'organisation existe déjà par son SIREN
        existing: OrganizationRecord | None = (
            self.get_organization_by_siren(siren) if siren else None
        )
        # Si existante, effectue une mise à jour
        if existing is not None:
            # Exécute la requête de mise à jour
            self.conn.execute(
                "UPDATE organizations SET name = ?, normalized_name = ?, domain = ?, siren = ?, "
                "sector = ?, naf_code = ?, commune_code = ?, commune_name = ?, "
                "department_code = ?, latitude = ?, longitude = ?, match_method = ?, "
                "match_confidence = ?, updated_at = ? WHERE id = ?",
                (*values, now, existing.id),
            )
            # Retourne l'identifiant existant
            return existing.id
        # Sinon, effectue une nouvelle insertion
        cursor = self.conn.execute(
            "INSERT INTO organizations (name, normalized_name, domain, siren, sector, naf_code, "
            "commune_code, commune_name, department_code, latitude, longitude, match_method, "
            "match_confidence, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (*values, now, now),
        )
        # Retourne l'identifiant de la nouvelle ligne
        return _lastrowid(cursor)

    def get_organization(self, organization_id: int) -> OrganizationRecord | None:
        """Récupère une organisation par son identifiant unique."""
        # Exécute la requête de sélection par ID
        row = self.conn.execute(
            f"SELECT {_ORG_COLUMNS} FROM organizations WHERE id = ?", (organization_id,)
        ).fetchone()
        # Retourne l'enregistrement typé ou None
        return OrganizationRecord(**dict(row)) if row else None

    def get_organization_by_siren(self, siren: str) -> OrganizationRecord | None:
        """Récupère une organisation par son numéro SIREN."""
        # Exécute la requête de sélection par SIREN
        row = self.conn.execute(
            f"SELECT {_ORG_COLUMNS} FROM organizations WHERE siren = ?", (siren,)
        ).fetchone()
        # Retourne l'enregistrement typé ou None
        return OrganizationRecord(**dict(row)) if row else None

    # Éléments bruts ----------------------------------------------------

    def insert_raw_item(
        self, *, source: str, external_id: str, payload: str, collected_at: str | None = None
    ) -> tuple[int, bool]:
        """Insère un élément brut. Renvoie ``(id, créé)`` ; ne duplique jamais."""
        # Recherche si l'élément brut a déjà été enregistré
        existing = self.conn.execute(
            "SELECT id FROM raw_items WHERE source = ? AND external_id = ?",
            (source, external_id),
        ).fetchone()
        # Retourne l'ID existant et False si déjà présent
        if existing:
            return int(existing["id"]), False
        # Insère le nouvel élément brut
        cursor = self.conn.execute(
            "INSERT INTO raw_items (source, external_id, payload, payload_sha256, collected_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (source, external_id, payload, sha256_text(payload), collected_at or utc_now()),
        )
        # Retourne le nouvel ID et True
        return _lastrowid(cursor), True

    def list_unprocessed_raw_items(self, source: str) -> list[RawItemRecord]:
        """Liste les éléments bruts d'une source qui n'ont pas encore été traités."""
        # Sélectionne les éléments où processed_at est NULL
        rows = self.conn.execute(
            f"SELECT {_RAW_COLUMNS} FROM raw_items WHERE source = ? AND processed_at IS NULL "
            "ORDER BY id",
            (source,),
        ).fetchall()
        # Convertit les lignes en instances de RawItemRecord
        return [RawItemRecord(**dict(row)) for row in rows]

    def mark_raw_item_processed(self, raw_item_id: int) -> None:
        """Marque un élément brut comme traité en lui associant l'heure courante."""
        # Met à jour la colonne processed_at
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
        """Crée un nouvel incident en base de données."""
        # Horodatage actuel
        now: str = utc_now()
        # Exécute la requête d'insertion de l'incident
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
        # Retourne l'identifiant de l'incident inséré
        return incident_id

    def get_incident(self, incident_id: str) -> IncidentRecord | None:
        """Récupère un incident par son identifiant unique."""
        # Sélectionne l'incident correspondant
        row = self.conn.execute(
            f"SELECT {_INCIDENT_COLUMNS} FROM incidents WHERE id = ?", (incident_id,)
        ).fetchone()
        # Retourne l'enregistrement typé ou None
        return IncidentRecord(**dict(row)) if row else None

    def list_incidents(self) -> list[IncidentRecord]:
        """Retourne la liste de tous les incidents par ordre antéchronologique."""
        # Sélectionne tous les incidents triés par date décroissante
        rows = self.conn.execute(
            f"SELECT {_INCIDENT_COLUMNS} FROM incidents ORDER BY first_claim_date DESC, id"
        ).fetchall()
        # Retourne la liste des objets IncidentRecord
        return [IncidentRecord(**dict(row)) for row in rows]

    def find_incidents(
        self, *, normalized_name: str | None = None, domain: str | None = None
    ) -> list[IncidentRecord]:
        """Incidents dont le nom normalisé OU le domaine correspond."""
        # Liste des clauses WHERE
        clauses: list[str] = []
        # Paramètres associés aux clauses
        params: list[Any] = []
        # Ajoute le critère de nom normalisé si fourni
        if normalized_name:
            clauses.append("normalized_name = ?")
            params.append(normalized_name)
        # Ajoute le critère de domaine si fourni
        if domain:
            clauses.append("domain = ?")
            params.append(domain)
        # Retourne une liste vide si aucun critère n'est spécifié
        if not clauses:
            return []
        # Exécute la requête de recherche combinée
        rows = self.conn.execute(
            f"SELECT {_INCIDENT_COLUMNS} FROM incidents WHERE {' OR '.join(clauses)} "
            "ORDER BY first_claim_date, id",
            params,
        ).fetchall()
        # Retourne les incidents trouvés
        return [IncidentRecord(**dict(row)) for row in rows]

    def update_incident(self, incident_id: str, **fields: Any) -> None:
        """Met à jour les champs spécifiés d'un incident."""
        # Ensemble des colonnes modifiables
        allowed: set[str] = {
            "organization_id", "victim_name", "domain", "group_name", "first_claim_date",
            "verification_status", "corroboration_score", "claimed_sector",
        }
        # Détecte d'éventuels champs interdits
        unknown: set[str] = set(fields) - allowed
        if unknown:
            raise ValueError(f"Champs non modifiables : {sorted(unknown)}")
        # Ne rien faire si aucun champ n'est fourni
        if not fields:
            return
        # Construit la clause d'affectation SQL
        assignments: str = ", ".join(f"{name} = ?" for name in fields)
        # Exécute la mise à jour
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
        # Insère la source en ignorant les doublons grâce à la clause ON CONFLICT
        cursor = self.conn.execute(
            "INSERT INTO incident_sources (incident_id, raw_item_id, source_name, source_type, "
            "url, published_at) VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (incident_id, url) DO NOTHING",
            (incident_id, raw_item_id, source_name, source_type, url, published_at),
        )
        # Retourne True si une ligne a été insérée
        return cursor.rowcount == 1

    def list_incident_sources(self, incident_id: str) -> list[IncidentSourceRecord]:
        """Retourne la liste ordonnée des sources rattachées à un incident."""
        # Sélectionne les sources associées à l'incident
        rows = self.conn.execute(
            "SELECT id, incident_id, raw_item_id, source_name, source_type, url, published_at "
            "FROM incident_sources WHERE incident_id = ? ORDER BY published_at, id",
            (incident_id,),
        ).fetchall()
        # Convertit les lignes en objets IncidentSourceRecord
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
        """Enregistre un événement d'évaluation du statut de vérification."""
        # Insère l'événement de vérification
        cursor = self.conn.execute(
            "INSERT INTO verification_events (incident_id, status, occurred_at, reason, "
            "source_url) VALUES (?, ?, ?, ?, ?)",
            (incident_id, status, occurred_at or utc_now(), reason, source_url),
        )
        # Retourne l'identifiant de l'événement inséré
        return _lastrowid(cursor)

    def list_verification_events(self, incident_id: str) -> list[VerificationEventRecord]:
        """Retourne l'historique chronologique des événements de vérification d'un incident."""
        # Sélectionne les événements triés par horodatage
        rows = self.conn.execute(
            "SELECT id, incident_id, status, occurred_at, reason, source_url "
            "FROM verification_events WHERE incident_id = ? ORDER BY occurred_at, id",
            (incident_id,),
        ).fetchall()
        # Convertit les lignes en objets VerificationEventRecord
        return [VerificationEventRecord(**dict(row)) for row in rows]

    # Exécutions des collecteurs ----------------------------------------

    def start_collector_run(self, source: str, *, status: str = "running") -> int:
        """Enregistre le démarrage de l'exécution d'un collecteur."""
        # Insère une entrée de suivi de run
        cursor = self.conn.execute(
            "INSERT INTO collector_runs (source, started_at, status) VALUES (?, ?, ?)",
            (source, utc_now(), status),
        )
        # Retourne l'identifiant du run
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
        """Clôture une exécution de collecteur avec ses métriques et son statut final."""
        # Met à jour l'enregistrement du run
        self.conn.execute(
            "UPDATE collector_runs SET finished_at = ?, status = ?, items_seen = ?, "
            "items_new = ?, responses = ?, error = ? WHERE id = ?",
            (utc_now(), status, items_seen, items_new, responses, error, run_id),
        )

    def list_collector_runs(self, source: str | None = None) -> list[CollectorRunRecord]:
        """Liste les exécutions passées de collecteurs, optionnellement filtrées par source."""
        # Prépare la requête de base
        query: str = (
            "SELECT id, source, started_at, finished_at, status, items_seen, items_new, "
            "responses, error FROM collector_runs"
        )
        # Paramètres de filtre
        params: tuple[str, ...] = ()
        # Ajoute le filtre de source si spécifié
        if source is not None:
            query += " WHERE source = ?"
            params = (source,)
        # Exécute la requête
        rows = self.conn.execute(query + " ORDER BY id", params).fetchall()
        # Convertit les lignes en CollectorRunRecord
        return [CollectorRunRecord(**dict(row)) for row in rows]

    # Cache des API publiques -------------------------------------------

    def get_cached(
        self, namespace: str, key: str, *, max_age_days: int | None = None
    ) -> str | None:
        """Récupère une valeur mise en cache sous réserve de validité temporelle."""
        # Sélectionne la valeur et son horodatage de collecte
        row = self.conn.execute(
            "SELECT value, fetched_at FROM lookup_cache WHERE namespace = ? AND cache_key = ?",
            (namespace, key),
        ).fetchone()
        # Retourne None si la clé n'existe pas
        if row is None:
            return None
        # Contrôle l'expiration si une durée maximale est définie
        if max_age_days is not None:
            # Parse la date d'enregistrement
            fetched: datetime = datetime.strptime(
                row["fetched_at"], "%Y-%m-%dT%H:%M:%SZ"
            ).replace(tzinfo=UTC)
            # Invalide la valeur si elle a expiré
            if (datetime.now(UTC) - fetched).days > max_age_days:
                return None
        # Retourne la valeur stockée
        return str(row["value"])

    def put_cached(self, namespace: str, key: str, value: str) -> None:
        """Enregistre ou met à jour une valeur dans le cache avec horodatage UTC."""
        # Insère ou met à jour la valeur et son horodatage
        self.conn.execute(
            "INSERT INTO lookup_cache (namespace, cache_key, value, fetched_at) "
            "VALUES (?, ?, ?, ?) "
            "ON CONFLICT (namespace, cache_key) DO UPDATE SET value = excluded.value, "
            "fetched_at = excluded.fetched_at",
            (namespace, key, value, utc_now()),
        )

    # Vulnérabilités ----------------------------------------------------

    def upsert_vulnerability(self, vulnerability: Vulnerability) -> None:
        """Insère ou met à jour une vulnérabilité du catalogue."""
        # Alias court pour le modèle
        v: Vulnerability = vulnerability
        # Exécute l'insertion ou mise à jour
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
        """Retourne l'ensemble des vulnérabilités triées par date d'ajout décroissante."""
        # Sélectionne toutes les vulnérabilités
        rows = self.conn.execute(
            "SELECT cve_id, vendor_project, product, name, short_description, required_action, "
            "date_added, due_date, known_ransomware_use, cwes, source_name, source_url "
            "FROM vulnerabilities ORDER BY date_added DESC, cve_id"
        ).fetchall()
        # Parse et valide chaque ligne sous forme de modèle Vulnerability
        return [
            Vulnerability.model_validate(
                {**dict(row), "cwes": json.loads(row["cwes"]),
                 "known_ransomware_use": bool(row["known_ransomware_use"])}
            )
            for row in rows
        ]

    # Publications d'autorités ------------------------------------------

    def upsert_advisory(self, advisory: Advisory) -> None:
        """Insère ou met à jour un avis ou une alerte de sécurité d'autorité."""
        # Alias court pour le modèle
        a: Advisory = advisory
        # Exécute l'insertion ou mise à jour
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
        """Retourne la liste ordonnée des avis d'autorités par date de publication décroissante."""
        # Sélectionne tous les avis
        rows = self.conn.execute(
            "SELECT url, source_name, kind, title, published_at, excerpt, cves "
            "FROM advisories ORDER BY published_at DESC, url"
        ).fetchall()
        # Parse et valide chaque ligne sous forme de modèle Advisory
        return [
            Advisory.model_validate({**dict(row), "cves": json.loads(row["cves"])})
            for row in rows
        ]


# Colonnes de sélection de la table organizations
_ORG_COLUMNS: str = (
    "id, name, normalized_name, domain, siren, sector, naf_code, commune_code, commune_name, "
    "department_code, latitude, longitude, match_method, match_confidence"
)
# Colonnes de sélection de la table raw_items
_RAW_COLUMNS: str = "id, source, external_id, payload, payload_sha256, collected_at, processed_at"
# Colonnes de sélection de la table incidents
_INCIDENT_COLUMNS: str = (
    "id, organization_id, victim_name, normalized_name, domain, threat_type, group_name, "
    "first_claim_date, verification_status, corroboration_score, claimed_sector, created_at, "
    "updated_at"
)


def _lastrowid(cursor: sqlite3.Cursor) -> int:
    """Extrait l'identifiant auto-incrémenté généré par une insertion SQL."""
    # Lève une exception si l'identifiant n'est pas disponible
    if cursor.lastrowid is None:
        raise RuntimeError("L'insertion n'a pas renvoyé d'identifiant.")
    # Retourne l'identifiant entier
    return cursor.lastrowid
