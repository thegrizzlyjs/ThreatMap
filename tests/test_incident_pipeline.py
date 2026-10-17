import json

import pytest

from pipeline.enrichment.companies import CompanyCandidate
from pipeline.enrichment.geocoding import CommuneLocation
from pipeline.enrichment.resolver import Resolution
from pipeline.incidents import build_incidents
from pipeline.storage import Repository, open_repository


def claim(victim: str, group: str, day: str, website: str | None = None, **extra: str) -> str:
    payload = {"victim": victim, "group": group, "attackdate": f"{day}T10:00:00+00:00",
               "country": "FR", "permalink": f"https://www.ransomware.live/id/{victim}{group}{day}"}
    if website:
        payload["website"] = website
    payload.update(extra)
    return json.dumps(payload)


@pytest.fixture
def repo() -> Repository:
    return open_repository(":memory:")


def add(repo: Repository, external_id: str, payload: str) -> None:
    repo.insert_raw_item(source="ransomware.live", external_id=external_id, payload=payload)


class FakeResolver:
    def resolve(self, victim_name: str, domain: str | None) -> Resolution | None:
        if victim_name != "Exemple Industrie":
            return None
        candidate = CompanyCandidate("123456789", "EXEMPLE INDUSTRIE", None, "25.62B", "C",
                                     "69123", "LYON", "69")
        location = CommuneLocation("69123", "Lyon", 45.758, 4.8357)
        return Resolution(candidate, "nom_exact", 0.9, location)


def test_creates_claimed_incidents_and_never_duplicates(repo: Repository) -> None:
    add(repo, "a", claim("Exemple Industrie", "groupe-a", "2026-10-01", "exemple-industrie.fr"))
    add(repo, "b", claim("Autre SA", "groupe-b", "2026-10-02"))
    first = build_incidents(repo)
    assert (first.created, first.merged) == (2, 0)
    second = build_incidents(repo)
    assert second.processed == 0
    incidents = repo.list_incidents()
    assert len(incidents) == 2
    assert {i.verification_status for i in incidents} == {"claimed"}
    events = repo.list_verification_events(incidents[0].id)
    assert "non confirmé" in events[0].reason


def test_same_victim_within_window_is_merged(repo: Repository) -> None:
    add(repo, "a", claim("Exemple Industrie", "groupe-a", "2026-10-05", "exemple-industrie.fr"))
    add(repo, "b", claim("EXEMPLE INDUSTRIE SAS", "groupe-b", "2026-10-01",
                         press="https://presse.example.org/article"))
    add(repo, "c", claim("Exemple Industrie", "groupe-a", "2026-12-20", "exemple-industrie.fr"))
    report = build_incidents(repo)
    assert (report.created, report.merged) == (2, 1)
    incidents = sorted(repo.list_incidents(), key=lambda i: i.first_claim_date)
    assert incidents[0].first_claim_date == "2026-10-01"
    types = [s.source_type for s in repo.list_incident_sources(incidents[0].id)]
    assert sorted(types) == ["claim_aggregator", "claim_aggregator", "press"]


def test_reprocessing_same_payload_does_not_add_sources(repo: Repository) -> None:
    payload = claim("Exemple Industrie", "groupe-a", "2026-10-05")
    add(repo, "a", payload)
    add(repo, "a-bis", payload)
    build_incidents(repo)
    incident = repo.list_incidents()[0]
    assert len(repo.list_incident_sources(incident.id)) == 1


def test_resolution_links_organization(repo: Repository) -> None:
    add(repo, "a", claim("Exemple Industrie", "groupe-a", "2026-10-05", activity="Manufacturing"))
    add(repo, "b", claim("Inconnue", "groupe-a", "2026-10-05"))
    report = build_incidents(repo, FakeResolver())  # type: ignore[arg-type]
    assert report.located == 1
    linked = [i for i in repo.list_incidents() if i.organization_id is not None]
    assert len(linked) == 1 and linked[0].claimed_sector == "Manufacturing"
    org = repo.get_organization(linked[0].organization_id)  # type: ignore[arg-type]
    assert org is not None and org.department_code == "69" and org.latitude == 45.758


def test_invalid_payload_is_rejected(repo: Repository) -> None:
    add(repo, "x", json.dumps({"victim": "Sans date"}))
    report = build_incidents(repo)
    assert report.rejected == 1
    assert repo.list_incidents() == []
