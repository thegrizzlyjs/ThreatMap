import asyncio

import httpx
import pytest

from pipeline.collecteurs.cache import CacheHttp
from pipeline.collecteurs.http import (
    ClientHttp,
    ClientHttpAsync,
    _attendre_apres,
)
from pipeline.exceptions import CircuitBreakerOpenException, MaxRetriesException
from pipeline.stockage import ouvrir_depot


def test_retry_after_is_a_minimum_delay() -> None:
    """Vérifie le comportement attendu par le test retry after is a minimum delay."""
    demandes: list[httpx.Request] = []
    attentes: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        """Simule une réponse HTTP contrôlée par le scénario de test."""
        demandes.append(request)
        if len(demandes) == 1:
            return httpx.Response(429, headers={"Retry-After": "5"})
        return httpx.Response(200, content=b"ok")

    async def sleep(delai: float) -> None:
        """Mémorise le délai demandé sans attendre réellement."""
        attentes.append(delai)

    async def run() -> None:
        """Exécute le scénario asynchrone du test."""
        async with ClientHttpAsync(
            "ThreatMap-test",
            delai=0,
            tentatives_max=1,
            jitter=0,
            transport=httpx.MockTransport(handler),
            sleep=sleep,
        ) as client:
            reponse = await client.recuperer("https://example.test/data")
            assert reponse.content == b"ok"

    asyncio.run(run())
    assert attentes == [5.0]


def test_conditional_cache_restores_body_after_304() -> None:
    """Vérifie le comportement attendu par le test conditional cache restores body after 304."""
    depot = ouvrir_depot(":memory:")
    cache = CacheHttp(depot)
    demandes: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        """Simule une réponse HTTP contrôlée par le scénario de test."""
        demandes.append(request)
        if len(demandes) == 1:
            return httpx.Response(
                200,
                content=b'{"items": []}',
                headers={"ETag": '"v1"', "Content-Type": "application/json"},
            )
        assert request.headers["if-none-match"] == '"v1"'
        return httpx.Response(304)

    async def run() -> None:
        """Exécute le scénario asynchrone du test."""
        async with ClientHttpAsync(
            "ThreatMap-test",
            delai=0,
            tentatives_max=0,
            jitter=0,
            transport=httpx.MockTransport(handler),
            cache=cache,
        ) as client:
            initiale = await client.recuperer("https://example.test/data")
            revalidee = await client.recuperer("https://example.test/data")
        assert initiale.content == revalidee.content == b'{"items": []}'
        assert revalidee.status_code == 304

    asyncio.run(run())
    assert len(demandes) == 2
    assert cache.obtenir("https://example.test/data") is not None


def test_circuit_opens_after_five_consecutive_server_errors() -> None:
    """Vérifie le comportement attendu par le scénario."""
    demandes: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        """Simule une réponse HTTP contrôlée par le scénario de test."""
        demandes.append(request)
        return httpx.Response(503)

    async def run() -> None:
        """Exécute le scénario asynchrone du test."""
        async with ClientHttpAsync(
            "ThreatMap-test",
            delai=0,
            tentatives_max=0,
            jitter=0,
            transport=httpx.MockTransport(handler),
        ) as client:
            for _ in range(5):
                with pytest.raises(MaxRetriesException):
                    await client.recuperer("https://example.test/data")
            with pytest.raises(CircuitBreakerOpenException):
                await client.recuperer("https://example.test/data")

    asyncio.run(run())
    assert len(demandes) == 5


def test_retry_after_accepts_http_date() -> None:
    """Vérifie le comportement attendu par le test retry after accepts http date."""
    response = httpx.Response(
        429,
        headers={"Retry-After": "Wed, 21 Oct 2015 07:28:00 GMT"},
        request=httpx.Request("GET", "https://example.test"),
    )
    assert _attendre_apres(response) == 0.0


def test_demo_mode_blocks_sync_and_async_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Vérifie le comportement attendu par le test demo mode blocks sync and async network."""
    monkeypatch.setenv("THREATMAP_DEMO_MODE", "true")
    demandes: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        """Simule une réponse HTTP contrôlée par le scénario de test."""
        demandes.append(request)
        return httpx.Response(200)

    transport = httpx.MockTransport(handler)
    with ClientHttp("ThreatMap-test", transport=transport) as client:
        with pytest.raises(RuntimeError, match="mode démonstration"):
            client.recuperer("https://example.test/data")

    async def run() -> None:
        """Exécute le scénario asynchrone du test."""
        async with ClientHttpAsync("ThreatMap-test", transport=transport) as client:
            with pytest.raises(RuntimeError, match="mode démonstration"):
                await client.recuperer("https://example.test/data")

    asyncio.run(run())
    assert demandes == []
