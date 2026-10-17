import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from pipeline.collectors.cert_fr import parse_feed, to_advisory
from pipeline.enrichment.companies import CompanyCandidate
from pipeline.enrichment.geocoding import CommuneLocation
from pipeline.enrichment.resolver import Resolution
from pipeline.export import build_exports, schemas, validate_exports, write_exports
from pipeline.incidents import build_incidents
from pipeline.storage import Repository, open_repository

FIXTURES = Path(__file__).parent / "fixtures"
SCHEMA_DIR = Path(__file__).resolve().parent.parent / "schemas"
NOW = datetime(2026, 10, 17, 12, tzinfo=UTC)


class FakeResolver:
    def resolve(self, victim_name: str, domain: str | None) -> Resolution | None:
        if victim_name != "Exemple Industrie":
            return None
        candidate = CompanyCandidate("123456789", "EXEMPLE INDUSTRIE", None, "25.62B", "C",
                                     "69123", "LYON", "69")
        return Resolution(candidate, "nom_exact", 0.9, CommuneLocation("69123", "Lyon", 45.758,
                                                                       4.8357))


def claim(victim: str, day: str) -> str:
    return json.dumps({"victim": victim, "group": "groupe-a", "attackdate": f"{day}T10:00:00Z",
                       "country": "FR", "permalink": f"https://www.ransomware.live/id/{victim}",
                       "screenshot": "https://exemple.invalid/capture.png"})


@pytest.fixture
def repo() -> Repository:
    repo = open_repository(":memory:")
    for victim, day in (("Exemple Industrie", "2026-10-05"), ("Inconnue", "2026-09-30")):
        repo.insert_raw_item(source="ransomware.live", external_id=victim,
                             payload=claim(victim, day))
    build_incidents(repo, FakeResolver())  # type: ignore[arg-type]
    for payload in parse_feed((FIXTURES / "cert_fr" / "alerte_feed.xml").read_bytes(), "alerte"):
        advisory = to_advisory(payload)
        assert advisory is not None
        repo.upsert_advisory(advisory)
    return repo


def test_exports_are_valid_and_cautious(repo: Repository, tmp_path: Path) -> None:
    write_exports(repo, tmp_path)
    geo = json.loads((tmp_path / "incidents.geojson").read_text())
    assert geo["type"] == "FeatureCollection" and len(geo["features"]) == 2
    located = [f for f in geo["features"] if f["geometry"]]
    assert len(located) == 1
    assert located[0]["geometry"]["coordinates"] == [4.8357, 45.758]
    props = located[0]["properties"]
    assert props["status"] == "claimed" and props["claim_label"] == "Revendiqué par groupe-a"
    assert props["status_label"] == "Revendiqué (non confirmé)"
    assert props["location_precision"] == "commune" and props["commune"] == "Lyon"
    unlocated = [f for f in geo["features"] if not f["geometry"]][0]["properties"]
    assert unlocated["commune"] is None and unlocated["location_precision"] is None
    assert "capture" not in (tmp_path / "incidents.geojson").read_text()
    stats = json.loads((tmp_path / "stats.json").read_text())
    assert stats["incidents_total"] == 2 and stats["incidents_located"] == 1
    assert stats["by_month"] == {"2026-09": 1, "2026-10": 1}
    feed = json.loads((tmp_path / "feed.json").read_text())
    assert len(feed["advisories"]) == 2 and "pas une preuve" in geo["disclaimer"]


def test_invalid_export_fails_validation(repo: Repository, tmp_path: Path) -> None:
    write_exports(repo, tmp_path)
    geo = json.loads((tmp_path / "incidents.geojson").read_text())
    geo["features"][0]["properties"]["status"] = "certain"
    (tmp_path / "incidents.geojson").write_text(json.dumps(geo))
    with pytest.raises(ValidationError):
        validate_exports(tmp_path)


def test_unknown_field_is_rejected(repo: Repository, tmp_path: Path) -> None:
    write_exports(repo, tmp_path)
    stats = json.loads((tmp_path / "stats.json").read_text())
    stats["raw_payload"] = "interdit"
    (tmp_path / "stats.json").write_text(json.dumps(stats))
    with pytest.raises(ValidationError):
        validate_exports(tmp_path)


def test_exports_are_deterministic(repo: Repository) -> None:
    assert build_exports(repo, NOW) == build_exports(repo, NOW)


def test_committed_schemas_are_up_to_date() -> None:
    for name, content in schemas().items():
        assert (SCHEMA_DIR / name).read_text(encoding="utf-8") == content, (
            f"{name} obsolète : lancer `uv run python -m pipeline export --schemas`"
        )
