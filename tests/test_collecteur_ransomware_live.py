import asyncio
import json
from datetime import date
from pathlib import Path

import httpx

from pipeline.collecteurs.http import ClientHttpAsync
from pipeline.collecteurs.lanceur import executer_collecteur
from pipeline.collecteurs.ransomware_live import (
    CollecteurRansomwareLive,
    analyser_revendication,
    extraire_victimes,
    mois_recents,
    normaliser_domaine,
    vers_incident,
)
from pipeline.configuration import Parametres
from pipeline.stockage import ouvrir_depot

FIXTURE = Path(__file__).parent / "fixtures" / "ransomware_live" / "victims_fr.json"
ROOT = Path(__file__).resolve().parent.parent


def parametres(**remplacements: object) -> Parametres:
    """Construit les paramètres de configuration du test."""
    values: dict[str, object] = {
        "cle_api_ransomware_live": "cle-de-test",
        "delai_requete": 0.0,
        "fichier_sources": ROOT / "SOURCES.md",
    }
    values.update(remplacements)
    return Parametres(**values)  # type: ignore[arg-type]


def transport(requests: list[httpx.Request]) -> httpx.MockTransport:
    """Construit un transport HTTP factice."""
    body = FIXTURE.read_bytes()

    def handler(request: httpx.Request) -> httpx.Response:
        """Simule une réponse HTTP contrôlée par le scénario de test."""
        requests.append(request)
        return httpx.Response(200, content=body, headers={"content-type": "application/json"})

    return httpx.MockTransport(handler)


def collecter(requetes: list[httpx.Request]) -> list[dict[str, str]]:
    """Exécute le collecteur avec les réponses factices du test."""
    collector = CollecteurRansomwareLive(parametres(), months=1, today=date(2026, 10, 17))

    async def run() -> list[dict[str, str]]:
        """Exécute le scénario asynchrone du test."""
        fetcher = ClientHttpAsync(
            agent_utilisateur="test", delai=0.0, transport=transport(requetes)
        )
        async with fetcher:
            return [item.payload async for item in collector.collecter(fetcher)]

    return asyncio.run(run())


def test_requests_french_victims_with_api_key() -> None:
    """Vérifie le comportement attendu par le test requests french victims with api key."""
    requests: list[httpx.Request] = []
    collecter(requests)
    assert len(requests) == 1
    request = requests[0]
    assert request.url.host == "api-pro.ransomware.live"
    assert request.url.path == "/victims/"
    assert dict(request.url.params) == {"country": "FR", "year": "2026", "month": "10"}
    assert request.headers["x-api-key"] == "cle-de-test"


def test_keeps_only_useful_public_fields() -> None:
    """Vérifie le comportement attendu par le test keeps only useful public fields."""
    payloads = collecter([])
    assert [p["victim"] for p in payloads] == ["Exemple Industrie", "mairie-exemple.fr"]
    serialized = json.dumps(payloads)
    for forbidden in ("screenshot", "infostealer", "description", "onion", "IGNORE"):
        assert forbidden not in serialized
    assert payloads[1]["group"] == "autre-groupe"


def test_mapping_to_incident_is_a_claim() -> None:
    """Vérifie le comportement attendu par le test mapping to incident is a claim."""
    claims = [analyser_revendication(p) for p in collecter([])]
    assert all(claim is not None for claim in claims)
    first = vers_incident(claims[0])  # type: ignore[arg-type]
    assert first.verification_status == "claimed"
    assert first.organization == "Exemple Industrie"
    assert first.domain == "exemple-industrie.fr"
    assert first.group == "groupe-fictif"
    assert first.first_claim_date == date(2026, 10, 14)
    assert str(first.sources[0].url).startswith("https://www.ransomware.live/id/")
    second = vers_incident(claims[1])  # type: ignore[arg-type]
    assert second.sector is None
    assert [s.type for s in second.sources] == ["claim_aggregator", "press"]


def test_missing_api_key_skips_without_request() -> None:
    """Vérifie le comportement attendu par le test missing api key skips without request."""
    requests: list[httpx.Request] = []
    collector = CollecteurRansomwareLive(parametres(cle_api_ransomware_live=None))
    result = asyncio.run(
        executer_collecteur(collector, ouvrir_depot(":memory:"), transport=transport(requests))
    )
    assert result.status == "skipped"
    assert requests == []


def test_runner_stores_items(tmp_path: Path) -> None:
    """Vérifie le comportement attendu par le test runner stores items."""
    requests: list[httpx.Request] = []
    collector = CollecteurRansomwareLive(parametres(), months=2, today=date(2026, 1, 5))
    repo = ouvrir_depot(":memory:")
    result = asyncio.run(executer_collecteur(collector, repo, transport=transport(requests)))
    assert result.status == "success"
    assert [dict(r.url.params)["month"] for r in requests] == ["01", "12"]
    assert result.items_new == 2


def test_helpers() -> None:
    """Vérifie le comportement attendu par le test helpers."""
    assert mois_recents(date(2026, 1, 31), 3) == [(2026, 1), (2025, 12), (2025, 11)]
    assert extraire_victimes({"victims": [{"victim": "x"}, "bruit"]}) == [{"victim": "x"}]
    assert normaliser_domaine("HTTPS://WWW.Exemple.fr/contact") == "exemple.fr"
    assert normaliser_domaine("abc.onion") is None
    assert normaliser_domaine("pas un domaine") is None
    assert analyser_revendication({"victim": "x"}) is None


def test_national_only_is_deduplicated_and_never_stores_claims(tmp_path: Path) -> None:
    """Contrôle le total après retrait et l'absence de noms ou de fiches en sortie."""
    import time
    from uuid import uuid4

    from pipeline.exportation import ecrire_exports
    from pipeline.registre import ajouter, ecrire
    from pipeline.securite import SecuriteDonnees
    from pipeline.stockage.registre import importer, signer

    key = SecuriteDonnees(uuid4().bytes)
    repo = ouvrir_depot(":memory:", securite=key)
    registry = ajouter(signer((), key), key, "organization", "Exemple Industrie", "privacy", None)
    path = tmp_path / "registry.json"
    ecrire(path, registry, key)
    importer(path, repo)
    requests: list[httpx.Request] = []

    def response(request: httpx.Request) -> httpx.Response:
        """Renvoie deux fois les mêmes revendications."""
        requests.append(request)
        return httpx.Response(200, json={"victims": json.loads(FIXTURE.read_bytes()) * 2})

    collector = CollecteurRansomwareLive(parametres(fin_synthese=int(time.time()) + 200))
    result = asyncio.run(
        executer_collecteur(collector, repo, transport=httpx.MockTransport(response))
    )
    assert result.status == "success" and result.items_seen == 1
    assert len(requests) == 1
    assert not repo.lister_elements_bruts_non_traites(result.source)
    docs = {p.name: p.read_text() for p in ecrire_exports(repo, tmp_path / "public", synthese=True)}
    assert json.loads(docs["stats.json"])["national_claims"]["count"] == 1
    assert not json.loads(docs["feed.json"])["incidents"]
    assert not json.loads(docs["incidents.geojson"])["features"]
    for forbidden in ("groupe-fictif", "Exemple Industrie", "mairie-exemple.fr", "autre-groupe"):
        assert not any(forbidden in text for text in docs.values())
    repo.conn.close()


def test_expired_or_failed_synthesis_never_retries() -> None:
    """Une autorisation périmée ne produit aucun appel, un 429 reste isolé."""
    import time

    assert (
        Parametres.depuis_env(
            {"DYNO": "web.1", "RANSOMWARE_LIVE_API_KEY": "test"}
        ).cle_api_ransomware_live
        is None
    )
    requests: list[httpx.Request] = []

    def response(request: httpx.Request) -> httpx.Response:
        """Signale une limite de débit."""
        requests.append(request)
        return httpx.Response(429)

    for remaining, expected in [(-1, 0), (180, 1)]:
        collector = CollecteurRansomwareLive(parametres(fin_synthese=int(time.time()) + remaining))
        repo = ouvrir_depot(":memory:")
        result = asyncio.run(
            executer_collecteur(collector, repo, transport=httpx.MockTransport(response))
        )
        assert result.status == "failed" and len(requests) == expected
        repo.conn.close()
