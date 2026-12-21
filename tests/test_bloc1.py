import json
import shutil
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from pipeline.audit import JournalAudit
from pipeline.exportation import construire_exports, ecrire_exports
from pipeline.securite import (
    SecuriteDonnees,
    assainir_texte_brut,
    sha256_octets,
    sha256_texte,
)
from pipeline.stockage import Depot, connecter, ouvrir_depot
from pipeline.stockage.base_donnees import (
    DOSSIER_MIGRATIONS,
    MoteurMigration,
    checkpoint_wal,
    migrations_disponibles,
)
from pipeline.stockage.exclusions import GestionExclusions
from pipeline.validation import valider_donnees


def test_connection_pragmas_are_applied(tmp_path: Path) -> None:
    """Vérifie le scénario : connection pragmas are applied.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
    """
    connection = connecter(tmp_path / "threatmap.sqlite3")
    try:
        assert connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert connection.execute("PRAGMA synchronous").fetchone()[0] == 1
        assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert connection.execute("PRAGMA busy_timeout").fetchone()[0] == 5000
        assert connection.execute("PRAGMA cache_size").fetchone()[0] == -64000
        assert connection.execute("PRAGMA mmap_size").fetchone()[0] == 268435456
        assert connection.execute("PRAGMA temp_store").fetchone()[0] == 2
        assert connection.execute("PRAGMA trusted_schema").fetchone()[0] == 0
        assert connection.execute("PRAGMA secure_delete").fetchone()[0] == 1
        assert len(checkpoint_wal(connection, truncate=False)) == 3
    finally:
        connection.close()


def test_migrations_are_idempotent_and_check_checksums(tmp_path: Path) -> None:
    """Vérifie le scénario : migrations are idempotent and check checksums.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
    """
    migration_dir = tmp_path / "migrations"
    shutil.copytree(DOSSIER_MIGRATIONS, migration_dir)
    connection = connecter(tmp_path / "migration.sqlite3")
    try:
        engine = MoteurMigration(connection, migration_dir)
        assert engine.migrer() == 9
        assert engine.migrer() == 0
        columns = {
            row[1] for row in connection.execute("PRAGMA table_info(schema_migrations)").fetchall()
        }
        assert columns == {"version", "applique_le", "checksum"}
        migration = migration_dir / "0001_initial.sql"
        migration.write_text(migration.read_text(encoding="utf-8") + "\n-- changed\n")
        with pytest.raises(RuntimeError, match="checksum"):
            engine.migrer()
    finally:
        connection.close()


def test_legacy_migration_history_is_converted(tmp_path: Path) -> None:
    """Vérifie le scénario : legacy migration history is converted.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
    """
    connection = connecter(tmp_path / "legacy.sqlite3")
    try:
        engine = MoteurMigration(connection)
        assert engine.migrer() == 9
        connection.execute("DROP TABLE schema_migrations")
        connection.execute(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, "
            "name TEXT NOT NULL, applied_at TEXT NOT NULL)"
        )
        for version, path in migrations_disponibles():
            connection.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                (version, path.name, "2026-12-05T00:00:00Z"),
            )
        connection.commit()

        assert engine.migrer() == 0
        columns = {
            row[1] for row in connection.execute("PRAGMA table_info(schema_migrations)").fetchall()
        }
        assert columns == {"version", "applique_le", "checksum"}
    finally:
        connection.close()


def test_json_schema_validator_rejects_corrupted_schema(tmp_path: Path) -> None:
    """Vérifie le scénario : json schema validator rejects corrupted schema.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
    """
    schema_path = tmp_path / "corrompu.schema.json"
    schema_path.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="objet JSON"):
        valider_donnees({}, schema_path)

    schema_path.write_text(json.dumps({"type": "invalide"}), encoding="utf-8")
    with pytest.raises(ValueError, match="Schéma JSON invalide"):
        valider_donnees({}, schema_path)


def test_json_schema_validator_rejects_broken_documents(tmp_path: Path) -> None:
    """Vérifie le scénario : json schema validator rejects broken documents.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
    """
    schema_path = Path(__file__).resolve().parent.parent / "schemas" / "incidents.schema.json"
    valid_document: dict[str, object] = {
        "type": "FeatureCollection",
        "generated_at": "2026-12-05T00:00:00Z",
        "disclaimer": "Une revendication n'est pas un fait.",
        "attribution": [],
        "features": [],
    }
    valider_donnees(valid_document, schema_path)
    valid_document["crs"] = {}
    with pytest.raises(ValueError):
        valider_donnees(valid_document, schema_path)


def test_salted_pseudonymization_and_private_data_redaction() -> None:
    """Vérifie le scénario : salted pseudonymization and private data redaction."""
    first = SecuriteDonnees(b"test-master-key-one")
    second = SecuriteDonnees(b"test-master-key-two")
    assert first.pseudonymiser_identifiant("incident-1") != "incident-1"
    assert first.pseudonymiser_identifiant("incident-1") != second.pseudonymiser_identifiant(
        "incident-1"
    )
    sanitized = assainir_texte_brut("Contact alice@example.org depuis 192.168.1.20")
    assert "alice@example.org" not in sanitized
    assert "192.168.1.20" not in sanitized


def test_security_helpers_handle_empty_long_and_invalid_inputs() -> None:
    """Vérifie le scénario : security helpers handle empty long and invalid inputs."""
    assert assainir_texte_brut(None) == ""
    assert assainir_texte_brut("z" * 1001) == "z" * 1000 + "... [TRUNCATED]"
    assert sha256_texte("public") == sha256_octets(b"public")
    with pytest.raises(ValueError, match="16 octets"):
        SecuriteDonnees(b"short")


def test_audit_rejects_incomplete_entries() -> None:
    """Vérifie le scénario : audit rejects incomplete entries."""
    audit = JournalAudit(ouvrir_depot(":memory:"))
    with pytest.raises(ValueError, match="opérateur"):
        audit.enregistrer(
            identifiant_operateur=" ",
            type_operation="PURGE",
            empreinte_enregistrement="a" * 64,
        )
    with pytest.raises(ValueError, match="SHA-256"):
        audit.enregistrer(
            identifiant_operateur="batch-worker",
            type_operation="PURGE",
            empreinte_enregistrement="empreinte-invalide",
        )


def test_exclusion_validation_expiration_and_revocation() -> None:
    """Vérifie le scénario : exclusion validation expiration and revocation."""
    security = SecuriteDonnees(b"test-master-key-for-lifecycle")
    repo = ouvrir_depot(":memory:", securite=security)
    exclusion = GestionExclusions(repo, security)

    with pytest.raises(ValueError, match="obligatoires"):
        exclusion.exclure("", motif="Droit de réponse", identifiant_operateur="worker")
    with pytest.raises(ValueError, match="obligatoires"):
        exclusion.exclure("target", motif="  ", identifiant_operateur="worker")
    with pytest.raises(ValueError, match="fuseau horaire"):
        exclusion.exclure(
            "target",
            motif="Droit de réponse",
            identifiant_operateur="worker",
            date_expiration=datetime(2026, 12, 6),
        )

    now = datetime.now(UTC)
    exclusion_id = exclusion.exclure(
        "target",
        motif="Droit de réponse",
        identifiant_operateur="worker",
        date_expiration=now + timedelta(days=1),
    )
    assert security.pseudonymiser_identifiant("target") in exclusion.empreintes_actives()
    exclusion.revoquer(exclusion_id, identifiant_operateur="worker")
    assert security.pseudonymiser_identifiant("target") not in exclusion.empreintes_actives()

    with pytest.raises(KeyError, match="inconnue"):
        exclusion.revoquer("inconnue", identifiant_operateur="worker")
    exclusion.revoquer(exclusion_id, identifiant_operateur="worker")
    assert repo.conn.execute("SELECT count(*) FROM audit_log").fetchone()[0] == 2

    exclusion.exclure(
        "expired",
        motif="Droit de réponse expiré",
        identifiant_operateur="worker",
        date_expiration=now - timedelta(days=1),
    )
    assert security.pseudonymiser_identifiant("expired") not in exclusion.empreintes_actives()


def _insert_incident(depot: Depot, incident_id: str) -> None:
    """Prépare un incident pour les scénarios de test.

    Args:
        depot: Dépôt utilisé pour la persistance.
        incident_id: Identifiant de l'incident simulé.
    """
    depot.creer_incident(
        identifiant_incident=incident_id,
        victim_name="Organisation Exemple",
        normalized_name="organisation exemple",
        threat_type="ransomware",
        group_name="groupe-public",
        first_claim_date="2026-12-01",
        verification_status="claimed",
    )
    depot.ajouter_source_incident(
        identifiant_incident=incident_id,
        source_name="CERT-FR",
        source_type="official_authority",
        url=f"https://example.org/incidents/{incident_id}",
        published_at="2026-12-01",
    )


def test_active_exclusion_is_applied_to_all_public_exports() -> None:
    """Vérifie le scénario : active exclusion is applied to all public exports."""
    security = SecuriteDonnees(b"test-master-key-for-exclusions")
    repo = ouvrir_depot(":memory:", securite=security)
    _insert_incident(repo, "incident-to-exclude")
    _insert_incident(repo, "incident-to-keep")

    exclusion = GestionExclusions(repo, security)
    exclusion.exclure(
        "incident-to-exclude", motif="Droit de réponse", identifiant_operateur="batch-worker"
    )
    exports = construire_exports(repo)

    assert "incident-to-exclude" not in exports["incidents.geojson"]
    assert "incident-to-exclude" not in exports["feed.json"]
    stats = json.loads(exports["stats.json"])
    assert stats["incidents_total"] == 1
    assert repo.conn.execute("SELECT count(*) FROM audit_log").fetchone()[0] == 1
    with pytest.raises(sqlite3.IntegrityError):
        repo.conn.execute("UPDATE audit_log SET type_operation = 'modifie' WHERE id = 1")
    repo.securite = None
    with pytest.raises(RuntimeError, match="THREATMAP_HMAC_KEY"):
        list(repo.iterer_incidents())


def test_exports_are_written_using_atomic_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vérifie le scénario : exports are written using atomic replacement.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
        monkeypatch: Fixture pytest qui restaure les substitutions après le test.
    """
    repo = ouvrir_depot(":memory:")
    _insert_incident(repo, "incident-exported")
    replacements: list[tuple[Path, Path]] = []
    import os

    original_replace = os.replace

    def recording_replace(source: str | Path, destination: str | Path) -> None:
        """Enregistre le remplacement atomique observé par le test.

        Args:
            source: Source dont la dernière collecte est consultée.
            destination: Chemin final de l'export.
        """
        replacements.append((Path(source), Path(destination)))
        original_replace(source, destination)

    monkeypatch.setattr("pipeline.exportation.os.replace", recording_replace)
    written = ecrire_exports(repo, tmp_path)
    assert len(replacements) == 4
    assert {path.name for path in written} == {
        "incidents.geojson",
        "departements.geojson",
        "feed.json",
        "stats.json",
    }
    geojson = json.loads((tmp_path / "incidents.geojson").read_text(encoding="utf-8"))
    assert geojson["features"][0]["id"] == "incident-exported"
    assert not list(tmp_path.glob("*.tmp"))
    assert all(not source.exists() for source, _ in replacements)


def test_wal_readers_and_single_writer_complete_without_lock_errors(tmp_path: Path) -> None:
    """Vérifie le scénario : wal readers and single writer complete without lock errors.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
    """
    database = tmp_path / "concurrent.sqlite3"
    initial = connecter(database)
    engine = MoteurMigration(initial)
    engine.migrer()
    initial.close()

    def reader(_: int) -> None:
        """Lit le dépôt pendant l'écriture concurrente du test.

        Args:
            _: Argument imposé par l'interface et ignoré ici.
        """
        connection = connecter(database)
        try:
            for _ in range(20):
                connection.execute("SELECT count(*) FROM incidents").fetchone()
        finally:
            connection.close()

    def writer() -> None:
        """Écrit dans le dépôt pendant les lectures concurrentes du test."""
        connection = connecter(database)
        try:
            for index in range(20):
                connection.execute(
                    "INSERT INTO organizations (name, normalized_name, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?)",
                    (
                        f"org-{index}",
                        f"org-{index}",
                        "2026-12-05T00:00:00Z",
                        "2026-12-05T00:00:00Z",
                    ),
                )
                connection.commit()
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=11) as pool:
        futures = [pool.submit(reader, index) for index in range(10)]
        futures.append(pool.submit(writer))
        for future in futures:
            future.result()
