import asyncio
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest

from pipeline.collecteurs.base import Collecteur, ElementCollecte
from pipeline.collecteurs.http import ClientHttp, ClientHttpAsync
from pipeline.collecteurs.lanceur import (
    ResultatExecution,
    executer_collecteur,
)
from pipeline.configuration import Parametres
from pipeline.lanceur import executer_collecteurs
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
    """Fournit un collecteur factice pour les scénarios de test."""

    nom_source = "Fausse source"

    async def collecter(self, fetcher: ClientHttpAsync) -> AsyncIterator[ElementCollecte]:
        """Émet les éléments configurés sans effectuer d'appel réseau.

        Args:
            fetcher: Client HTTP utilisé pour les requêtes.

        Yields:
            Éléments produits à partir de la réponse simulée.
        """
        data = (await fetcher.recuperer("https://example.org/items")).json()
        for entry in data["items"]:
            yield ElementCollecte(external_id=entry["id"], payload=entry)


class PendingCollector(FakeCollector):
    """Fournit un collecteur contrôlable pour mesurer la concurrence."""

    nom_source = "Source en attente"


class CadenceCollector(FakeCollector):
    """Fournit un collecteur avec une cadence minimale configurable."""

    cadence_minimale_secondes = 1800


class FailingCollector(FakeCollector):
    """Fournit un collecteur qui échoue après avoir émis un élément."""

    async def collecter(self, fetcher: ClientHttpAsync) -> AsyncIterator[ElementCollecte]:
        """Émet un élément puis déclenche l'échec attendu par le test.

        Args:
            fetcher: Client HTTP utilisé pour les requêtes.

        Yields:
            Éléments produits à partir de la réponse simulée.

        Raises:
            ValueError: Après le premier élément, pour simuler un format inattendu.
        """
        yield ElementCollecte(external_id="a", payload={"id": "a"})
        raise ValueError("format inattendu")


def no_sleep(_: float) -> None:
    """Remplace l'attente réelle par un délai nul dans les tests.

    Args:
        _: Argument imposé par l'interface et ignoré ici.
    """
    return None


def make_settings(tmp_path: Path, **overrides: object) -> Parametres:
    """Construit les paramètres de pipeline isolés pour les tests.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
        **overrides: Paramètres remplaçant les valeurs de test par défaut.

    Returns:
        Configuration isolée dans le répertoire temporaire.
    """
    sources = tmp_path / "SOURCES.md"
    sources.write_text(SOURCES, encoding="utf-8")
    values: dict[str, object] = {
        "fichier_sources": sources,
        "delai_requete": 0.0,
    }
    values.update(overrides)
    return Parametres(**values)  # type: ignore[arg-type]


def items_transport(calls: list[httpx.Request]) -> httpx.MockTransport:
    """Crée un transport HTTP factice qui renvoie les éléments demandés.

    Args:
        calls: Journal des requêtes émises par le client.

    Returns:
        Transport de test fournissant les éléments de collecte.
    """

    def handler(request: httpx.Request) -> httpx.Response:
        """Répond au transport de test sans contacter de serveur.

        Args:
            request: Requête reçue par le transport simulé.

        Returns:
            Réponse HTTP prévue pour la requête du scénario.
        """
        calls.append(request)
        return httpx.Response(200, json={"items": [{"id": "a"}, {"id": "b"}]})

    return httpx.MockTransport(handler)


@pytest.fixture
def repo() -> Depot:
    """Fournit un dépôt SQLite isolé pour les tests.

    Returns:
        Dépôt SQLite réservé au scénario.
    """
    return ouvrir_depot(":memory:")


def test_fake_collector_runs_without_network(tmp_path: Path, repo: Depot) -> None:
    """Vérifie le scénario : fake collector runs without network.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
        repo: Dépôt SQLite du pipeline.
    """
    calls: list[httpx.Request] = []
    settings = make_settings(tmp_path)
    result = asyncio.run(
        executer_collecteur(FakeCollector(settings), repo, transport=items_transport(calls))
    )
    assert (result.status, result.items_seen, result.items_new) == ("success", 2, 2)
    assert calls[0].headers["user-agent"] == (
        "ThreatMap/1.0 (+https://github.com/thegrizzlyjs/ThreatMap)"
    )
    assert not list(tmp_path.rglob("*.raw"))
    second = asyncio.run(
        executer_collecteur(FakeCollector(settings), repo, transport=items_transport(calls))
    )
    assert (second.items_seen, second.items_new) == (2, 0)
    runs = repo.lister_executions_collecteurs("Fausse source")
    assert [run.status for run in runs] == ["success", "success"]


def test_cache_persistant_sans_corps(tmp_path: Path) -> None:
    """Vérifie après réouverture SQLite le cache conditionnel et les données normalisées.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
    """
    from pipeline.collecteurs.cisa_kev import CollecteurCisaKev

    chemin = str(tmp_path / "test.sqlite3")
    settings = Parametres(delai_requete=0)
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        """Simule une réponse avec ETag puis une réponse 304.

        Args:
            request: Requête reçue par le transport simulé.

        Returns:
            Réponse HTTP prévue pour la requête du scénario.
        """
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(
                200,
                json={"vulnerabilities": [{"cveID": "CVE-2025-1234"}]},
                headers={"ETag": '"v1"'},
            )
        return httpx.Response(304)

    for attendus in [1, 0]:
        repo = ouvrir_depot(chemin)
        resultat = asyncio.run(
            executer_collecteur(
                CollecteurCisaKev(settings), repo, transport=httpx.MockTransport(handler)
            )
        )
        assert resultat.status == "success" and resultat.items_new == attendus
        assert len(repo.lister_elements_bruts_non_traites("CISA KEV")) == 1
        assert "body" not in repo.conn.execute("SELECT value FROM lookup_cache").fetchone()[0]
        repo.conn.close()
    assert [r.headers.get("if-none-match") for r in calls] == [None, '"v1"']


def test_collector_respects_minimum_interval_between_runs(tmp_path: Path, repo: Depot) -> None:
    """Vérifie le scénario : collector respects minimum interval between runs.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
        repo: Dépôt SQLite du pipeline.
    """
    settings = make_settings(tmp_path)
    first_calls: list[httpx.Request] = []
    second_calls: list[httpx.Request] = []

    first = asyncio.run(
        executer_collecteur(
            CadenceCollector(settings), repo, transport=items_transport(first_calls)
        )
    )
    second = asyncio.run(
        executer_collecteur(
            CadenceCollector(settings), repo, transport=items_transport(second_calls)
        )
    )

    assert first.status == "success"
    assert second.status == "skipped"
    assert "cadence minimale" in (second.reason or "")
    assert len(first_calls) == 1
    assert second_calls == []


def test_unvalidated_source_is_not_executed(tmp_path: Path, repo: Depot) -> None:
    """Vérifie le scénario : unvalidated source is not executed.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
        repo: Dépôt SQLite du pipeline.
    """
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
    """Vérifie le scénario : disabled source is not executed.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
        repo: Dépôt SQLite du pipeline.
    """
    calls: list[httpx.Request] = []
    settings = make_settings(tmp_path, sources_desactivees=frozenset({"fausse source"}))
    result = asyncio.run(
        executer_collecteur(FakeCollector(settings), repo, transport=items_transport(calls))
    )
    assert result.status == "skipped"
    assert calls == []


def test_failure_is_logged_and_keeps_collected_items(tmp_path: Path, repo: Depot) -> None:
    """Vérifie le scénario : failure is logged and keeps collected items.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
        repo: Dépôt SQLite du pipeline.
    """
    calls: list[httpx.Request] = []
    result = asyncio.run(
        executer_collecteur(
            FailingCollector(make_settings(tmp_path)), repo, transport=items_transport(calls)
        )
    )
    assert result.status == "failed"
    assert result.reason == "ValueError"
    assert len(repo.lister_elements_bruts_non_traites("Fausse source")) == 1
    assert repo.lister_executions_collecteurs()[0].error == "ValueError"


def test_fetcher_retries_and_honours_retry_after() -> None:
    """Vérifie le scénario : fetcher retries and honours retry after."""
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
    """Vérifie le scénario : fetcher gives up after max retries."""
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
    """Vérifie le scénario : fetcher waits between requests."""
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
    """Vérifie le scénario : async fetcher retries without network."""
    responses = iter(
        [httpx.Response(429, headers={"Retry-After": "5"}), httpx.Response(200, json={"ok": True})]
    )
    sleeps: list[float] = []

    async def sleep(delay: float) -> None:
        """Mémorise le délai simulé sans suspendre le test.

        Args:
            delay: Délai demandé en secondes.
        """
        sleeps.append(delay)

    async def run() -> None:
        """Exécute le scénario asynchrone sous test."""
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
    """Vérifie le scénario : repository sources validation statuses."""
    statuses = charger_statuts_sources(ROOT / "SOURCES.md")
    for name in ("ransomware.live", "cert-fr", "cisa kev"):
        assert name in statuses
    assert est_source_active("absente", statuses) == (False, "absente de SOURCES.md")
    assert statuses["nvd cve api"] == "to verify"
    assert not est_source_active("NVD CVE API", statuses)[0]


def test_orchestrator_respects_concurrency_limit(tmp_path: Path, repo: Depot) -> None:
    """Vérifie le scénario : orchestrator respects concurrency limit.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
        repo: Dépôt SQLite du pipeline.
    """
    active = 0
    maximum = 0

    async def execute(collector: Collecteur, _: Depot) -> ResultatExecution:
        """Mesure le nombre de collecteurs actifs pendant le test.

        Args:
            collector: Collecteur du scénario.
            _: Argument imposé par l'interface et ignoré ici.

        Returns:
            Résultat de l'exécution sous contrôle de concurrence.
        """
        nonlocal active, maximum
        active += 1
        maximum = max(maximum, active)
        await asyncio.sleep(0.01)
        active -= 1
        return ResultatExecution(source=collector.nom_source, status="success")

    settings = make_settings(tmp_path)
    collectors = [FakeCollector(settings) for _ in range(5)]
    results = asyncio.run(
        executer_collecteurs(collectors, repo, limite_concurrence=2, executeur=execute)
    )

    assert len(results) == 5
    assert maximum == 2


def test_orchestrator_rejects_non_positive_concurrency_limit(repo: Depot) -> None:
    """Vérifie le scénario : orchestrator rejects non positive concurrency limit.

    Args:
        repo: Dépôt SQLite du pipeline.
    """
    with pytest.raises(ValueError, match="limite de concurrence"):
        asyncio.run(executer_collecteurs([], repo, limite_concurrence=0))


def test_settings_from_env() -> None:
    """Vérifie le scénario : settings from env."""
    settings = Parametres.depuis_env(
        {
            "CYBERCARTE_REQUEST_DELAY": "2.5",
            "CYBERCARTE_DISABLED_SOURCES": "CERT-FR, CISA KEV",
        }
    )
    assert settings.delai_requete == 2.5
    assert settings.sources_desactivees == frozenset({"cert-fr", "cisa kev"})
    assert settings.cle_api_ransomware_live is None
