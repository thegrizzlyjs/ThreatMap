import json
from pathlib import Path

import httpx
import pytest

from pipeline.collectors.http import Fetcher
from pipeline.enrichment.companies import CompanyCandidate, CompanyDirectory, parse_results
from pipeline.enrichment.geocoding import CommuneGeocoder
from pipeline.enrichment.normalize import domain_label, normalize_name
from pipeline.enrichment.resolver import OrganizationResolver, choose
from pipeline.storage import Repository, open_repository

FIXTURES = Path(__file__).parent / "fixtures" / "enrichment"


def candidate(siren: str, name: str, sigle: str | None = None) -> CompanyCandidate:
    return CompanyCandidate(siren, name, sigle, None, None, "69123", "LYON", "69")


@pytest.fixture
def repo() -> Repository:
    return open_repository(":memory:")


def fake_api(calls: list[httpx.Request]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if request.url.host == "recherche-entreprises.api.gouv.fr":
            if "exemple industrie" in request.url.params["q"]:
                body = (FIXTURES / "recherche_entreprises.json").read_bytes()
                return httpx.Response(200, content=body)
            return httpx.Response(200, json={"results": []})
        if request.url.host == "data.geopf.fr":
            return httpx.Response(200, content=(FIXTURES / "geoplateforme_lyon.json").read_bytes())
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def resolver(repo: Repository, calls: list[httpx.Request]) -> OrganizationResolver:
    fetcher = Fetcher(user_agent="test", delay=0.0, transport=fake_api(calls), sleep=lambda _: None)
    return OrganizationResolver(CompanyDirectory(fetcher, repo), CommuneGeocoder(fetcher, repo))


def test_normalization() -> None:
    assert normalize_name("Exemple Industrie S.A.S.") == "exemple industrie"
    assert normalize_name("Société Générale") == "societe generale"
    assert normalize_name("mairie-exemple.fr") == "mairie exemple"
    assert domain_label("www.exemple-industrie.fr") == "exempleindustrie"
    assert domain_label("ville.gouv.fr") == "ville"
    assert domain_label(None) is None


def test_parse_results_excludes_persons_closed_and_private_fields() -> None:
    data = json.loads((FIXTURES / "recherche_entreprises.json").read_text(encoding="utf-8"))
    candidates = parse_results(data)
    assert [c.siren for c in candidates] == ["123456789"]
    serialized = json.dumps([c.__dict__ for c in candidates])
    for forbidden in ("DUPONT", "RUE FICTIVE", "45.76"):
        assert forbidden not in serialized


def test_resolves_and_locates_at_commune_level(repo: Repository) -> None:
    calls: list[httpx.Request] = []
    result = resolver(repo, calls).resolve("Exemple Industrie", "exemple-industrie.fr")
    assert result is not None
    assert result.candidate.siren == "123456789"
    assert result.method == "nom_exact"
    assert result.candidate.department_code == "69"
    assert result.location is not None
    assert (result.location.latitude, result.location.longitude) == (45.758, 4.8357)
    geo = [c for c in calls if c.url.host == "data.geopf.fr"][0]
    assert dict(geo.url.params)["type"] == "municipality"


def test_cache_avoids_second_call(repo: Repository) -> None:
    calls: list[httpx.Request] = []
    resolver(repo, calls).resolve("Exemple Industrie", None)
    count = len(calls)
    resolver(repo, calls).resolve("Exemple Industrie", None)
    assert len(calls) == count


def test_unknown_victim_stays_unlocated(repo: Repository) -> None:
    assert resolver(repo, []).resolve("Société Inconnue", "inconnue.fr") is None


def test_domain_match_and_ambiguity() -> None:
    by_domain = choose("EXIND Group", "exemple-industrie.fr", [candidate("1", "EXEMPLE INDUSTRIE")])
    assert by_domain is not None and by_domain[1] == "domaine_nom"
    ambiguous = [candidate("1", "EXEMPLE"), candidate("2", "EXEMPLE SAS")]
    assert choose("Exemple", None, ambiguous) is None


def test_sigle_alone_is_below_default_threshold() -> None:
    assert choose("EXIND", None, [candidate("1", "EXEMPLE INDUSTRIE", "EXIND")]) is None
    chosen = choose("EXIND", None, [candidate("1", "EXEMPLE INDUSTRIE", "EXIND")], threshold=0.7)
    assert chosen is not None and chosen[1] == "sigle_exact"
