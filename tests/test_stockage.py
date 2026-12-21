import re
import sqlite3
from pathlib import Path

import pytest

from pipeline.stockage import Depot, connecter, migrer, ouvrir_depot
from pipeline.stockage.base_donnees import version_actuelle

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def repo() -> Depot:
    """Fournit un dépôt isolé pour les tests.

    Returns:
        Dépôt SQLite réservé au scénario.
    """
    return ouvrir_depot(":memory:")


def test_migrations_are_applied_once(tmp_path: Path) -> None:
    """Vérifie le comportement attendu par le test migrations are applied once.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
    """
    conn = connecter(tmp_path / "db.sqlite3")
    assert migrer(conn) == [1, 2, 3, 4, 5, 6, 7, 8, 9]
    assert migrer(conn) == []
    assert version_actuelle(conn) == 9
    assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    conn.close()


def test_incident_can_have_several_sources(repo: Depot) -> None:
    """Vérifie le comportement attendu par le test incident can have several sources.

    Args:
        repo: Dépôt SQLite du pipeline.
    """
    repo.creer_incident(
        identifiant_incident="inc-1",
        victim_name="Exemple SA",
        normalized_name="exemple",
        domain="exemple.fr",
        threat_type="ransomware",
        group_name="groupe-a",
        first_claim_date="2026-10-01",
        verification_status="claimed",
    )
    raw_id, created = repo.inserer_element_brut(source="src", external_id="x1", payload="{}")
    assert created
    assert repo.ajouter_source_incident(
        identifiant_incident="inc-1",
        source_name="src",
        source_type="claim",
        url="https://example.org/a",
        published_at="2026-10-01",
        raw_item_id=raw_id,
    )
    assert repo.ajouter_source_incident(
        identifiant_incident="inc-1",
        source_name="presse",
        source_type="press",
        url="https://example.org/b",
        published_at="2026-10-02",
    )
    assert not repo.ajouter_source_incident(
        identifiant_incident="inc-1",
        source_name="presse",
        source_type="press",
        url="https://example.org/b",
        published_at="2026-10-02",
    )
    assert [s.url for s in repo.lister_sources_incident("inc-1")] == [
        "https://example.org/a",
        "https://example.org/b",
    ]


def test_raw_items_are_not_duplicated(repo: Depot) -> None:
    """Vérifie le comportement attendu par le test raw items are not duplicated.

    Args:
        repo: Dépôt SQLite du pipeline.
    """
    first = repo.inserer_element_brut(source="src", external_id="x1", payload='{"a": 1}')
    second = repo.inserer_element_brut(source="src", external_id="x1", payload='{"a": 1}')
    assert first == (first[0], True)
    assert second == (first[0], False)
    items = repo.lister_elements_bruts_non_traites("src")
    assert len(items) == 1
    assert len(items[0].payload_sha256) == 64
    repo.marquer_element_brut_traite(first[0])
    assert repo.lister_elements_bruts_non_traites("src") == []


def test_organization_upsert_by_siren(repo: Depot) -> None:
    """Vérifie le comportement attendu par le test organization upsert by siren.

    Args:
        repo: Dépôt SQLite du pipeline.
    """
    org_id = repo.enregistrer_organisation(
        name="Exemple SA", normalized_name="exemple", siren="123456789"
    )
    same = repo.enregistrer_organisation(
        name="EXEMPLE SA", normalized_name="exemple", siren="123456789", department_code="75"
    )
    assert org_id == same
    org = repo.obtenir_organisation(org_id)
    assert org is not None and org.department_code == "75"


def test_status_constraint(repo: Depot) -> None:
    """Vérifie le comportement attendu par le test status constraint.

    Args:
        repo: Dépôt SQLite du pipeline.
    """
    with pytest.raises(sqlite3.IntegrityError):
        repo.creer_incident(
            identifiant_incident="inc-x",
            victim_name="X",
            normalized_name="x",
            threat_type="ransomware",
            first_claim_date="2026-10-01",
            verification_status="hacked",
        )


def test_verification_events(repo: Depot) -> None:
    """Vérifie le comportement attendu par le test verification events.

    Args:
        repo: Dépôt SQLite du pipeline.
    """
    repo.creer_incident(
        identifiant_incident="inc-1",
        victim_name="X",
        normalized_name="x",
        threat_type="ransomware",
        first_claim_date="2026-10-01",
        verification_status="claimed",
    )
    repo.ajouter_evenement_verification(
        identifiant_incident="inc-1", status="claimed", reason="Revendication"
    )
    events = repo.lister_evenements_verification("inc-1")
    assert [e.status for e in events] == ["claimed"]


def test_update_incident_rejects_unknown_fields(repo: Depot) -> None:
    """Vérifie le comportement attendu par le test update incident rejects unknown fields.

    Args:
        repo: Dépôt SQLite du pipeline.
    """
    with pytest.raises(ValueError):
        repo.mettre_a_jour_incident("inc-1", id="autre")


SQL_PATTERN = re.compile(
    r"\b(SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|CREATE\s+TABLE)\b",
    re.IGNORECASE,
)


def test_no_sql_outside_storage_layer() -> None:
    """Vérifie le comportement attendu par le test no sql outside storage layer."""
    offenders = []
    for path in ROOT.rglob("*.py"):
        rel = path.relative_to(ROOT)
        if rel.parts[0] in {".venv", "tests"} or (
            rel.parts[:2] in {("pipeline", "storage"), ("pipeline", "stockage")}
        ):
            continue
        if SQL_PATTERN.search(path.read_text(encoding="utf-8")) or ".execute(" in path.read_text(
            encoding="utf-8"
        ):
            offenders.append(str(rel))
    assert offenders == []
