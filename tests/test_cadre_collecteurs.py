import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest

from pipeline.collecteurs.base import Collecteur, ElementCollecte
from pipeline.collecteurs.http import ClientHttp, ClientHttpAsync
from pipeline.collecteurs.lanceur import executer_collecteur
from pipeline.configuration import Parametres
from pipeline.sources import charger_statuts_sources, est_source_active
from pipeline.stockage import Depot, ouvrir_depot

ROOT = Path(__file__).resolve().parent.parent

SOURCES = """# SOURCES

| name | URL | status (to verify / validated / rejected) | check date |
|---|---|---|---|
| Fausse source | https://example.org | validated | 2026-10-17 |
| Source en attente | https://example.org | to verify | 2026-10-17 |
"""


class FakeCollector(Collecteur):
    nom_source = "Fausse source"

    async def collecter(self, fetcher: ClientHttpAsync) -> AsyncIterator[ElementCollecte]:
        data = (await fetcher.recuperer("https://example.org/items")).json()
        for entry in data["items"]:
            yield ElementCollecte(external_id=entry["id"], payload=entry)


class PendingCollector(FakeCollector):
    nom_source = "Source en attente"


class FailingCollector(FakeCollector):
    async def collecter(self, fetcher: ClientHttpAsync) -> AsyncIterator[ElementCollecte]:
        yield ElementCollecte(external_id="a", payload={"id": "a"})
        raise ValueError("format inattendu")


def no_sleep(_: float) -> None:
    return None


def make_settings(tmp_path: Path, **overrides: object) -> Parametres:
    sources = tmp_path / "SOURCES.md"
    sources.write_text(SOURCES, encoding="utf-8")
    values: dict[str, object] = {
        "fichier_sources": sources,
        "dossier_brut": tmp_path / "raw",
        "delai_requete": 0.0,
    }
    values.update(overrides)
    return Parametres(**values)  # type: ignore[arg-type]


def items_transport(calls: list[httpx.Request]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"items": [{"id": "a"}, {"id": "b"}]})

    return httpx.MockTransport(handler)


@pytest.fixture
def repo() -> Depot:
    return ouvrir_depot(":memory:")


def test_fake_collector_runs_without_network(tmp_path: Path, repo: Depot) -> None:
    calls: list[httpx.Request] = []
    settings = make_settings(tmp_path)
    result = asyncio.run(
        executer_collecteur(FakeCollector(settings), repo, transport=items_transport(calls))
    )
    assert (result.status, result.items_seen, result.items_new) == ("success", 2, 2)
    assert calls[0].headers["user-agent"].startswith("ThreatMap/")
    archived = list((tmp_path / "raw").rglob("*.raw"))
    assert len(archived) == 1
    assert json.loads(archived[0].read_bytes())["items"][0]["id"] == "a"

    second = asyncio.run(
        executer_collecteur(FakeCollector(settings), repo, transport=items_transport(calls))
    )
    assert (second.items_seen, second.items_new) == (2, 0)
    runs = repo.lister_executions_collecteurs("Fausse source")
    assert [run.status for run in runs] == ["success", "success"]


def test_unvalidated_source_is_not_executed(tmp_path: Path, repo: Depot) -> None:
    calls: list[httpx.Request] = []
    result = asyncio.run(
        executer_collecteur(
            PendingCollector(make_settings(tmp_path)), repo, transport=items_transport(calls)
        )
    )
    assert result.status == "skipped"
    assert calls == []
    assert repo.lister_executions_collecteurs()[0].status == "skipped"


def test_disabled_source_is_not_executed(tmp_path: Path, repo: Depot) -> None:
    calls: list[httpx.Request] = []
    settings = make_settings(tmp_path, sources_desactivees=frozenset({"fausse source"}))
    result = asyncio.run(
        executer_collecteur(FakeCollector(settings), repo, transport=items_transport(calls))
    )
    assert result.status == "skipped"
    assert calls == []


def test_failure_is_logged_and_keeps_collected_items(tmp_path: Path, repo: Depot) -> None:
    calls: list[httpx.Request] = []
    result = asyncio.run(
        executer_collecteur(
            FailingCollector(make_settings(tmp_path)), repo, transport=items_transport(calls)
        )
    )
    assert result.status == "failed"
    assert result.reason == "ValueError: format inattendu"
    assert len(repo.lister_elements_bruts_non_traites("Fausse source")) == 1
    assert repo.lister_executions_collecteurs()[0].error == "ValueError: format inattendu"


def test_fetcher_retries_and_honours_retry_after() -> None:
    responses = iter(
        [
            httpx.Response(429, headers={"Retry-After": "7"}),
            httpx.Response(503),
            httpx.Response(200, json={"ok": True}),
        ]
    )
    sleeps: list[float] = []
    fetcher = ClientHttp(
        agent_utilisateur="test",
        delai=0.0,
        tentatives_max=3,
        sleep=sleeps.append,
        transport=httpx.MockTransport(lambda request: next(responses)),
    )
    assert fetcher.recuperer("https://example.org").json() == {"ok": True}
    assert sleeps == [7.0, 2.0]


def test_fetcher_gives_up_after_max_retries() -> None:
    fetcher = ClientHttp(
        agent_utilisateur="test",
        delai=0.0,
        tentatives_max=1,
        sleep=no_sleep,
        transport=httpx.MockTransport(lambda request: httpx.Response(500)),
    )
    with pytest.raises(httpx.HTTPStatusError):
        fetcher.recuperer("https://example.org")


def test_fetcher_waits_between_requests() -> None:
    now = [100.0]
    sleeps: list[float] = []
    fetcher = ClientHttp(
        agent_utilisateur="test",
        delai=2.0,
        sleep=sleeps.append,
        clock=lambda: now[0],
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={})),
    )
    fetcher.recuperer("https://example.org/1")
    now[0] += 0.5
    fetcher.recuperer("https://example.org/2")
    assert sleeps == [1.5]


def test_async_fetcher_retries_without_network() -> None:
    responses = iter(
        [httpx.Response(429, headers={"Retry-After": "5"}), httpx.Response(200, json={"ok": True})]
    )
    sleeps: list[float] = []

    async def sleep(delay: float) -> None:
        sleeps.append(delay)

    async def run() -> None:
        fetcher = ClientHttpAsync(
            agent_utilisateur="test",
            delai=0.0,
            sleep=sleep,
            transport=httpx.MockTransport(lambda request: next(responses)),
        )
        async with fetcher:
            assert (await fetcher.recuperer("https://example.org")).json() == {"ok": True}

    asyncio.run(run())
    assert sleeps == [5.0]


def test_repository_sources_validation_statuses() -> None:
    statuses = charger_statuts_sources(ROOT / "SOURCES.md")
    for name in ("ransomware.live", "cert-fr", "cisa kev"):
        assert name in statuses
    assert est_source_active("absente", statuses) == (False, "absente de SOURCES.md")
    assert statuses["nvd cve api"] == "to verify"
    assert not est_source_active("NVD CVE API", statuses)[0]


def test_settings_from_env() -> None:
    settings = Parametres.depuis_env(
        {
            "CYBERCARTE_REQUEST_DELAY": "2.5",
            "CYBERCARTE_DISABLED_SOURCES": "CERT-FR, CISA KEV",
        }
    )
    assert settings.delai_requete == 2.5
    assert settings.sources_desactivees == frozenset({"cert-fr", "cisa kev"})
    assert settings.cle_api_ransomware_live is None
