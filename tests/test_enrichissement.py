import json
from pathlib import Path

import httpx
import pytest

from pipeline.collecteurs.http import ClientHttp
from pipeline.enrichissement.entreprises import (
    CandidatEntreprise,
    RepertoireEntreprises,
    analyser_resultats,
)
from pipeline.enrichissement.geocodage import GeocodeurCommunes
from pipeline.enrichissement.normalisation import libelle_domaine, normaliser_nom
from pipeline.enrichissement.resoluteur import ResouteurOrganisations, choisir
from pipeline.stockage import Depot, ouvrir_depot

FIXTURES = Path(__file__).parent / "fixtures" / "enrichment"


def candidate(siren: str, name: str, sigle: str | None = None) -> CandidatEntreprise:
    return CandidatEntreprise(siren, name, sigle, None, None, "69123", "LYON", "69")


@pytest.fixture
def repo() -> Depot:
    return ouvrir_depot(":memory:")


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


def resoluteur(repo: Depot, calls: list[httpx.Request]) -> ResouteurOrganisations:
    fetcher = ClientHttp(
        agent_utilisateur="test", delai=0.0, transport=fake_api(calls), sleep=lambda _: None
    )
    return ResouteurOrganisations(
        RepertoireEntreprises(fetcher, repo), GeocodeurCommunes(fetcher, repo)
    )


def test_normalization() -> None:
    assert normaliser_nom("Exemple Industrie S.A.S.") == "exemple industrie"
    assert normaliser_nom("Société Générale") == "societe generale"
    assert normaliser_nom("mairie-exemple.fr") == "mairie exemple"
    assert libelle_domaine("www.exemple-industrie.fr") == "exempleindustrie"
    assert libelle_domaine("ville.gouv.fr") == "ville"
    assert libelle_domaine(None) is None


def test_parse_results_excludes_persons_closed_and_private_fields() -> None:
    data = json.loads((FIXTURES / "recherche_entreprises.json").read_text(encoding="utf-8"))
    candidates = analyser_resultats(data)
    assert [c.siren for c in candidates] == ["123456789"]
    serialized = json.dumps([c.__dict__ for c in candidates])
    for forbidden in ("DUPONT", "RUE FICTIVE", "45.76"):
        assert forbidden not in serialized


def test_resolves_and_locates_at_commune_level(repo: Depot) -> None:
    calls: list[httpx.Request] = []
    result = resoluteur(repo, calls).resoudre("Exemple Industrie", "exemple-industrie.fr")
    assert result is not None
    assert result.candidate.siren == "123456789"
    assert result.method == "nom_exact"
    assert result.candidate.department_code == "69"
    assert result.location is not None
    assert (result.location.latitude, result.location.longitude) == (45.758, 4.8357)
    geo = [c for c in calls if c.url.host == "data.geopf.fr"][0]
    assert dict(geo.url.params)["type"] == "municipality"


def test_cache_avoids_second_call(repo: Depot) -> None:
    calls: list[httpx.Request] = []
    resoluteur(repo, calls).resoudre("Exemple Industrie", None)
    count = len(calls)
    resoluteur(repo, calls).resoudre("Exemple Industrie", None)
    assert len(calls) == count


def test_unknown_victim_stays_unlocated(repo: Depot) -> None:
    assert resoluteur(repo, []).resoudre("Société Inconnue", "inconnue.fr") is None


def test_domain_match_and_ambiguity() -> None:
    by_domain = choisir(
        "EXIND Group", "exemple-industrie.fr", [candidate("1", "EXEMPLE INDUSTRIE")]
    )
    assert by_domain is not None and by_domain[1] == "domaine_nom"
    ambiguous = [candidate("1", "EXEMPLE"), candidate("2", "EXEMPLE SAS")]
    assert choisir("Exemple", None, ambiguous) is None


def test_sigle_alone_is_below_default_threshold() -> None:
    assert choisir("EXIND", None, [candidate("1", "EXEMPLE INDUSTRIE", "EXIND")]) is None
    chosen = choisir("EXIND", None, [candidate("1", "EXEMPLE INDUSTRIE", "EXIND")], threshold=0.7)
    assert chosen is not None and chosen[1] == "sigle_exact"
