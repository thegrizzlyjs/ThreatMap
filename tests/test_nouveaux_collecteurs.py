import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from pipeline.collecteurs.anssi_enisa import CollecteurCertEu, CollecteurEuvd
from pipeline.collecteurs.http import ClientHttpAsync
from pipeline.collecteurs.lanceur import executer_collecteur
from pipeline.collecteurs.misp_feed import CollecteurMispCircl
from pipeline.collecteurs.nvd_cve import CollecteurNvdCve
from pipeline.configuration import Parametres
from pipeline.stockage import ouvrir_depot


def test_nvd_paginates_seven_day_window_and_keeps_only_public_metadata() -> None:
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
        """Simule une réponse HTTP contrôlée par le scénario de test."""
        requests.append(request)
        return httpx.Response(
            200,
            json={"totalResults": 2, "vulnerabilities": [next(entries)]},
        )

    async def sleep(delay: float) -> None:
        """Mémorise le délai demandé sans attendre réellement."""
        waits.append(delay)

    async def run() -> list[dict[str, Any]]:
        """Exécute le scénario asynchrone du test."""
        collector = CollecteurNvdCve(
            Parametres.depuis_env({}),
            api_key="",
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
    assert (end - start).days == 7


def test_misp_restricts_sharing_before_storage_and_never_fetches_events() -> None:
    """Vérifie les marquages, les agrégats et l’absence de contenu individuel."""
    from pipeline.exportation import construire_exports

    repo = ouvrir_depot(":memory:")
    public = ["tlp:clear", "pap:clear"]
    tags = [
        public,
        ["TLP:WHITE"],
        ["tlp:green"],
        ["tlp:amber", *public],
        [],
        ["tlp:clear", "pap:red"],
        ["tlp:clear", "tlp:unknown"],
    ]
    manifest = {
        f"01234567-abcd-4567-89ab-{i:012d}": {
            "date": "2026-10-17",
            "info": "private title",
            "Tag": [{"name": tag} for tag in names],
        }
        for i, names in enumerate(tags)
    }
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        """Retourne seulement le manifeste contrôlé."""
        calls.append(str(request.url))
        return httpx.Response(200, json=manifest)

    result = asyncio.run(
        executer_collecteur(
            CollecteurMispCircl(Parametres.depuis_env({})),
            repo,
            transport=httpx.MockTransport(handler),
        )
    )
    assert result.status == "success"
    assert calls == ["https://www.circl.lu/doc/misp/feed-osint/manifest.json"]
    rows = repo.lister_elements_bruts_non_traites(result.source)
    assert len(rows) == 1 and "private title" not in rows[0].payload
    assert "01234567" not in rows[0].payload
    docs = construire_exports(repo)
    assert json.loads(docs["stats.json"])["bulletin_totals"] == {result.source: 2}
    assert json.loads(docs["feed.json"])["bulletins"][0]["count"] == 2


def test_euvd_and_cert_eu_parsers_drop_free_text_and_filter_links() -> None:
    """Vérifie le comportement attendu par le scénario."""

    async def collect(collector: Any, response: httpx.Response) -> list[dict[str, Any]]:
        """Prépare collect pour les tests."""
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
                            "datePublished": "Oct 17, 2026, 8:16:18 AM",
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


def test_new_collectors_remain_disabled_until_sources_are_validated(tmp_path: Path) -> None:
    """Vérifie le comportement attendu par le scénario."""
    from pipeline.__main__ import construire_collecteurs

    repo = ouvrir_depot(":memory:")
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        """Simule une réponse HTTP contrôlée par le scénario de test."""
        requests.append(request)
        return httpx.Response(200, json={})

    names = {
        "NVD CVE API",
        "MISP CIRCL OSINT",
        "MISP CERT-FR TLP:CLEAR",
        "EUVD ENISA",
        "CERT-EU Advisories",
    }
    path = tmp_path / "SOURCES.md"
    path.write_text(
        "| name | status |\n|---|---|\n" + "".join(f"| {n} | to verify |\n" for n in names)
    )
    settings = Parametres(fichier_sources=path)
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


def test_nvd_optional_key_atomic_page_failure_and_cvss() -> None:
    """Vérifie la clé en en-tête et le rejet d'une fenêtre partiellement téléchargée."""
    from pipeline.exportation import construire_exports

    repo = ouvrir_depot(":memory:")
    settings = Parametres(delai_requete=0, tentatives_max=0)

    async def skip_sleep(seconds: float) -> None:
        """Remplace la pause réseau par un contrôle du délai."""
        assert seconds >= 6

    def handler(request: httpx.Request) -> httpx.Response:
        """Retourne une page de CVE et refuse la suivante."""
        assert request.headers["apiKey"] == "test-only"
        assert "test-only" not in str(request.url)
        if request.url.params["startIndex"] != "0":
            return httpx.Response(403)
        items = [
            {
                "cve": {
                    "id": f"CVE-2026-{i:04d}",
                    "published": "2026-10-17",
                    "metrics": {
                        "cvssMetricV31": [
                            {"source": "nvd@nist.gov", "cvssData": {"baseScore": 7.7}}
                        ]
                    },
                }
            }
            for i in range(101)
        ]
        return httpx.Response(200, json={"totalResults": 102, "vulnerabilities": items})

    collector = CollecteurNvdCve(settings, api_key="test-only", sleep=skip_sleep)
    result = asyncio.run(
        executer_collecteur(collector, repo, transport=httpx.MockTransport(handler))
    )
    assert result.status == "failed" and result.items_seen == 101
    assert repo.lister_elements_bruts_non_traites(result.source) == []
    assert (
        result.source not in json.loads(construire_exports(repo)["stats.json"])["bulletin_totals"]
    )
    repo.conn.close()


def test_keyed_headers_never_follow_cross_origin_redirects() -> None:
    """Vérifie que ni NVD ni Ransomware.live ne transmettent de clé à un autre hôte."""
    import pytest

    from pipeline.collecteurs.http import RedirectionRefuseeError, verifier_redirection

    for header in ("apiKey", "X-API-KEY"):
        req = httpx.Request("GET", "https://example.org/", headers={header: "test-only"})
        with pytest.raises(RedirectionRefuseeError):
            verifier_redirection(
                httpx.Response(302, headers={"Location": "https://example.com/"}, request=req)
            )
