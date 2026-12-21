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
    """Construit les paramètres de configuration du test.

    Args:
        **remplacements: Paramètres remplaçant les valeurs de test par défaut.

    Returns:
        Paramètres du pipeline adaptés au scénario.
    """
    values: dict[str, object] = {
        "cle_api_ransomware_live": "cle-de-test",
        "delai_requete": 0.0,
        "fichier_sources": ROOT / "SOURCES.md",
    }
    values.update(remplacements)
    return Parametres(**values)  # type: ignore[arg-type]


def transport(requests: list[httpx.Request]) -> httpx.MockTransport:
    """Construit un transport HTTP factice.

    Args:
        requests: Requêtes capturées pendant le scénario.

    Returns:
        Transport HTTP limité aux réponses simulées.
    """
    body = FIXTURE.read_bytes()

    def handler(request: httpx.Request) -> httpx.Response:
        """Simule une réponse HTTP contrôlée par le scénario de test.

        Args:
            request: Requête reçue par le transport simulé.

        Returns:
            Réponse HTTP prévue pour la requête du scénario.
        """
        requests.append(request)
        return httpx.Response(200, content=body, headers={"content-type": "application/json"})

    return httpx.MockTransport(handler)


def collecter(requetes: list[httpx.Request]) -> list[dict[str, str]]:
    """Exécute le collecteur avec les réponses factices du test.

    Args:
        requetes: Requêtes capturées pendant le scénario.

    Returns:
        Éléments produits à partir de la réponse simulée.
    """
    collector = CollecteurRansomwareLive(parametres(), months=1, today=date(2026, 10, 17))

    async def run() -> list[dict[str, str]]:
        """Exécute le scénario asynchrone du test.

        Returns:
            Données collectées auprès du transport de test.
        """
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
    """Vérifie le comportement attendu par le test runner stores items.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
    """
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
