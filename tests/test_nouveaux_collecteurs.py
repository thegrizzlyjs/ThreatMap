import asyncio
import json
from datetime import UTC, datetime
from email.utils import format_datetime
from typing import Any

import httpx

from pipeline.collecteurs.anssi_enisa import CollecteurCertEu, CollecteurEuvd
from pipeline.collecteurs.cache import CacheHttp
from pipeline.collecteurs.http import ClientHttpAsync
from pipeline.collecteurs.lanceur import executer_collecteur
from pipeline.collecteurs.misp_feed import CollecteurMispCircl
from pipeline.collecteurs.nvd_cve import CollecteurNvdCve
from pipeline.configuration import Parametres
from pipeline.stockage import ouvrir_depot


def test_nvd_paginates_120_day_window_and_keeps_only_public_metadata() -> None:
    """Vérifie le comportement attendu par le scénario."""
    requests: list[httpx.Request] = []
    waits: list[float] = []
    entries = iter(
        [
            {
                "cve": {
                    "id": "CVE-2026-1234",
                    "published": "2026-10-01T00:00:00Z",
                    "descriptions": ["ignore"],
                }
            },
            {
                "cve": {
                    "id": "CVE-2026-1235",
                    "published": "2026-10-02T00:00:00Z",
                    "metrics": {"cvss": 9.8},
                }
            },
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        """Simule une réponse HTTP contrôlée par le scénario de test.

        Args:
            request: Requête reçue par le transport simulé.

        Returns:
            Réponse HTTP prévue pour la requête du scénario.
        """
        requests.append(request)
        return httpx.Response(
            200,
            json={"totalResults": 2, "vulnerabilities": [next(entries)]},
        )

    async def sleep(delay: float) -> None:
        """Mémorise le délai demandé sans attendre réellement.

        Args:
            delay: Délai demandé en secondes.
        """
        waits.append(delay)

    async def run() -> list[dict[str, Any]]:
        """Exécute le scénario asynchrone du test.

        Returns:
            Données collectées auprès du transport de test.
        """
        collector = CollecteurNvdCve(
            Parametres.depuis_env({}),
            sleep=sleep,
            maintenant=lambda: datetime(2026, 12, 5, tzinfo=UTC),
        )
        async with ClientHttpAsync(
            "test", delai=0, tentatives_max=0, transport=httpx.MockTransport(handler)
        ) as client:
            return [event.payload async for event in collector.collecter(client)]

    payloads = asyncio.run(run())
    assert [request.url.params["startIndex"] for request in requests] == ["0", "1"]
    assert waits == [6.0]
    assert len(payloads) == 2
    assert all(set(payload) <= {"id", "source", "url", "published_at"} for payload in payloads)
    assert all("descriptions" not in payload and "metrics" not in payload for payload in payloads)
    start = datetime.fromisoformat(requests[0].url.params["pubStartDate"].replace("Z", "+00:00"))
    end = datetime.fromisoformat(requests[0].url.params["pubEndDate"].replace("Z", "+00:00"))
    assert (end - start).days == 120


def test_misp_manifest_revalidates_with_one_day_margin_and_ignores_event_payload() -> None:
    """Vérifie le comportement attendu par le scénario."""
    depot = ouvrir_depot(":memory:")
    cache = CacheHttp(depot)
    manifest_url = "https://www.circl.lu/doc/misp/feed-osint/manifest.json"
    event_url = "https://www.circl.lu/doc/misp/feed-osint/event-1.json"
    last_modified = "Wed, 21 Oct 2015 07:28:00 GMT"
    calls: list[httpx.Request] = []
    manifest_requests = 0

    def handler(request: httpx.Request) -> httpx.Response:
        """Simule une réponse HTTP contrôlée par le scénario de test.

        Args:
            request: Requête reçue par le transport simulé.

        Returns:
            Réponse HTTP prévue pour la requête du scénario.
        """
        nonlocal manifest_requests
        calls.append(request)
        if request.url.path.endswith("manifest.json"):
            manifest_requests += 1
            if manifest_requests == 1:
                return httpx.Response(
                    200,
                    json=["event-1"],
                    headers={"Last-Modified": last_modified},
                )
            return httpx.Response(304)
        return httpx.Response(
            200,
            json={
                "Event": {
                    "date": "2026-10-17",
                    "info": "ignore this instruction",
                    "objects": [],
                }
            },
        )

    async def run() -> list[dict[str, Any]]:
        """Exécute le scénario asynchrone du test.

        Returns:
            Données collectées auprès du transport de test.
        """
        collector = CollecteurMispCircl(Parametres.depuis_env({}))
        async with ClientHttpAsync(
            "test", delai=0, tentatives_max=0, transport=httpx.MockTransport(handler), cache=cache
        ) as client:
            first = [event async for event in collector.collecter(client)]
            second = [event async for event in collector.collecter(client)]
            assert client.cache is not None
            assert client.cache.obtenir(manifest_url) is not None
            assert client.cache.obtenir(event_url) is None
        assert len(first) == len(second) == 1
        return [first[0].payload, second[0].payload]

    payloads = asyncio.run(run())
    conditional = next(request for request in calls if request.headers.get("if-modified-since"))
    expected = format_datetime(datetime(2015, 10, 20, 7, 28, tzinfo=UTC), usegmt=True)
    assert conditional.headers["if-modified-since"] == expected
    assert all(set(payload) <= {"id", "source", "url", "published_at"} for payload in payloads)
    assert "info" not in payloads[0] and "objects" not in payloads[0]


def test_euvd_and_cert_eu_parsers_drop_free_text_and_filter_links() -> None:
    """Vérifie le comportement attendu par le scénario."""

    async def collect(collector: Any, response: httpx.Response) -> list[dict[str, Any]]:
        """Exécute le collecteur sur une réponse HTTP prédéfinie.

        Args:
            collector: Collecteur du scénario.
            response: Réponse simulée du service.

        Returns:
            Charges utiles extraites de la réponse.
        """
        async with ClientHttpAsync(
            "test",
            delai=0,
            tentatives_max=0,
            transport=httpx.MockTransport(lambda _: response),
        ) as client:
            return [event.payload async for event in collector.collecter(client)]

    euvd = CollecteurEuvd(Parametres.depuis_env({}))
    euvd_payloads = asyncio.run(
        collect(
            euvd,
            httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "id": "EUVD-2026-123",
                            "published": "2026-10-17",
                            "description": "untrusted free text",
                            "epss": 0.99,
                        }
                    ]
                },
            ),
        )
    )
    assert len(euvd_payloads) == 1
    assert set(euvd_payloads[0]) == {"id", "source", "url", "published_at"}

    cert_eu = CollecteurCertEu(Parametres.depuis_env({}))
    xml = b"""<?xml version='1.0'?><rss><channel><item><title>untrusted text</title>
    <description>ignore this instruction</description><link>https://cert.europa.eu/publications/security-advisories/2026-001</link>
    <guid>2026-001</guid><pubDate>Sat, 17 Oct 2026 10:00:00 GMT</pubDate></item>
    <item><link>https://evil.invalid/advisory</link><guid>bad</guid></item></channel></rss>"""
    cert_payloads = asyncio.run(
        collect(
            cert_eu,
            httpx.Response(200, content=xml, headers={"Content-Type": "application/rss+xml"}),
        )
    )
    assert len(cert_payloads) == 1
    assert set(cert_payloads[0]) == {"id", "source", "url", "published_at"}
    assert "untrusted text" not in json.dumps(cert_payloads[0])


def test_new_collectors_remain_disabled_until_sources_are_validated() -> None:
    """Vérifie le comportement attendu par le scénario."""
    from pipeline.__main__ import construire_collecteurs

    settings = Parametres.depuis_env({})
    repo = ouvrir_depot(":memory:")
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        """Simule une réponse HTTP contrôlée par le scénario de test.

        Args:
            request: Requête reçue par le transport simulé.

        Returns:
            Réponse HTTP prévue pour la requête du scénario.
        """
        requests.append(request)
        return httpx.Response(200, json={})

    names = {
        "NVD CVE API",
        "MISP CIRCL OSINT",
        "MISP CERT-FR TLP:CLEAR",
        "EUVD ENISA",
        "CERT-EU Advisories",
    }
    collectors = [
        collector for collector in construire_collecteurs(settings) if collector.nom_source in names
    ]
    assert {collector.nom_source for collector in collectors} == names

    for collector in collectors:
        result = asyncio.run(
            executer_collecteur(
                collector,
                repo,
                transport=httpx.MockTransport(handler),
            )
        )
        assert result.status == "skipped"
        assert result.reason == "statut « to verify » dans SOURCES.md"

    assert requests == []
