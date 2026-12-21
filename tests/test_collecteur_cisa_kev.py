import asyncio
from collections.abc import Callable
from pathlib import Path

import httpx

from pipeline.collecteurs.cisa_kev import CollecteurCisaKev, vers_vulnerabilite
from pipeline.collecteurs.lanceur import ResultatExecution, executer_collecteur
from pipeline.configuration import Parametres
from pipeline.stockage import Depot, ouvrir_depot
from pipeline.vulnerabilites import construire_vulnerabilites

FIXTURE = Path(__file__).parent / "fixtures" / "cisa_kev" / "kev_sample.json"
ROOT = Path(__file__).resolve().parent.parent
Handler = Callable[[httpx.Request], httpx.Response]


def run(tmp_path: Path, handler: Handler) -> tuple[ResultatExecution, Depot, list[httpx.Request]]:
    """Lance le collecteur CISA KEV dans le contexte asynchrone du test.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
        handler: Fonction simulant les réponses HTTP.

    Returns:
        Résultat, dépôt et requêtes capturées pendant la collecte.
    """
    requests: list[httpx.Request] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        """Compte les invocations du client factice.

        Args:
            request: Requête reçue par le transport simulé.

        Returns:
            Réponse du gestionnaire après enregistrement de la requête.
        """
        requests.append(request)
        return handler(request)

    settings = Parametres(
        fichier_sources=ROOT / "SOURCES.md",
        delai_requete=0.0,
        tentatives_max=0,
    )
    repo = ouvrir_depot(":memory:")
    result = asyncio.run(
        executer_collecteur(
            CollecteurCisaKev(settings), repo, transport=httpx.MockTransport(wrapped)
        )
    )
    return result, repo, requests


def ok(_: httpx.Request) -> httpx.Response:
    """Retourne une réponse factice valide du catalogue KEV.

    Args:
        _: Argument imposé par l'interface et ignoré ici.

    Returns:
        Réponse HTTP 200 contenant le catalogue de test.
    """
    return httpx.Response(200, content=FIXTURE.read_bytes())


def test_collects_and_builds_vulnerabilities(tmp_path: Path) -> None:
    """Vérifie le scénario : collects and builds vulnerabilities.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
    """
    result, repo, requests = run(tmp_path, ok)
    assert result.status == "success" and result.items_new == 3
    assert requests[0].url.host == "www.cisa.gov"
    assert construire_vulnerabilites(repo) == 3
    assert construire_vulnerabilites(repo) == 0
    vulns = repo.lister_vulnerabilites()
    assert len(vulns) == 3
    assert any(v.known_ransomware_use for v in vulns)
    assert "latitude" not in vulns[0].model_dump()


def test_falls_back_to_official_github_mirror(tmp_path: Path) -> None:
    """Vérifie le scénario : falls back to official github mirror.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
    """

    def handler(request: httpx.Request) -> httpx.Response:
        """Répond au scénario simulé du miroir CISA.

        Args:
            request: Requête reçue par le transport simulé.

        Returns:
            Réponse HTTP prévue pour la requête du scénario.
        """
        if request.url.host == "www.cisa.gov":
            return httpx.Response(403)
        return ok(request)

    result, _, requests = run(tmp_path, handler)
    assert result.status == "success"
    assert [r.url.host for r in requests] == ["www.cisa.gov", "raw.githubusercontent.com"]


def test_invalid_entry_is_ignored() -> None:
    """Vérifie le scénario : invalid entry is ignored."""
    assert vers_vulnerabilite({"cveID": "CVE-2026-0001"}) is None
