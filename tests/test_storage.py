import re
import sqlite3
from pathlib import Path

import pytest

from pipeline.storage import Repository, connect, migrate, open_repository
from pipeline.storage.db import current_version

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def repo() -> Repository:
    return open_repository(":memory:")


def test_migrations_are_applied_once(tmp_path: Path) -> None:
    conn = connect(tmp_path / "db.sqlite3")
    assert migrate(conn) == [1, 2, 3, 4, 5, 6]
    assert migrate(conn) == []
    assert current_version(conn) == 6


def test_incident_can_have_several_sources(repo: Repository) -> None:
    repo.create_incident(
        incident_id="inc-1",
        victim_name="Exemple SA",
        normalized_name="exemple",
        domain="exemple.fr",
        threat_type="ransomware",
        group_name="groupe-a",
        first_claim_date="2026-10-01",
        verification_status="claimed",
    )
    raw_id, created = repo.insert_raw_item(source="src", external_id="x1", payload="{}")
    assert created
    assert repo.add_incident_source(
        incident_id="inc-1", source_name="src", source_type="claim",
        url="https://example.org/a", published_at="2026-10-01", raw_item_id=raw_id,
    )
    assert repo.add_incident_source(
        incident_id="inc-1", source_name="presse", source_type="press",
        url="https://example.org/b", published_at="2026-10-02",
    )
    assert not repo.add_incident_source(
        incident_id="inc-1", source_name="presse", source_type="press",
        url="https://example.org/b", published_at="2026-10-02",
    )
    assert [s.url for s in repo.list_incident_sources("inc-1")] == [
        "https://example.org/a",
        "https://example.org/b",
    ]


def test_raw_items_are_not_duplicated(repo: Repository) -> None:
    first = repo.insert_raw_item(source="src", external_id="x1", payload='{"a": 1}')
    second = repo.insert_raw_item(source="src", external_id="x1", payload='{"a": 1}')
    assert first == (first[0], True)
    assert second == (first[0], False)
    items = repo.list_unprocessed_raw_items("src")
    assert len(items) == 1
    assert len(items[0].payload_sha256) == 64
    repo.mark_raw_item_processed(first[0])
    assert repo.list_unprocessed_raw_items("src") == []


def test_organization_upsert_by_siren(repo: Repository) -> None:
    org_id = repo.upsert_organization(
        name="Exemple SA", normalized_name="exemple", siren="123456789"
    )
    same = repo.upsert_organization(
        name="EXEMPLE SA", normalized_name="exemple", siren="123456789", department_code="75"
    )
    assert org_id == same
    org = repo.get_organization(org_id)
    assert org is not None and org.department_code == "75"


def test_status_constraint(repo: Repository) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        repo.create_incident(
            incident_id="inc-x", victim_name="X", normalized_name="x", threat_type="ransomware",
            first_claim_date="2026-10-01", verification_status="hacked",
        )


def test_verification_events(repo: Repository) -> None:
    repo.create_incident(
        incident_id="inc-1", victim_name="X", normalized_name="x", threat_type="ransomware",
        first_claim_date="2026-10-01", verification_status="claimed",
    )
    repo.add_verification_event(incident_id="inc-1", status="claimed", reason="Revendication")
    events = repo.list_verification_events("inc-1")
    assert [e.status for e in events] == ["claimed"]


def test_update_incident_rejects_unknown_fields(repo: Repository) -> None:
    with pytest.raises(ValueError):
        repo.update_incident("inc-1", id="autre")


SQL_PATTERN = re.compile(
    r"\b(SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|CREATE\s+TABLE)\b",
    re.IGNORECASE,
)


def test_no_sql_outside_storage_layer() -> None:
    offenders = []
    for path in ROOT.rglob("*.py"):
        rel = path.relative_to(ROOT)
        if rel.parts[0] in {".venv", "tests"} or rel.parts[:2] == ("pipeline", "storage"):
            continue
        if SQL_PATTERN.search(path.read_text(encoding="utf-8")) or ".execute(" in path.read_text(
            encoding="utf-8"
        ):
            offenders.append(str(rel))
    assert offenders == []
