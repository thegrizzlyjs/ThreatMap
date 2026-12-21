import asyncio
from pathlib import Path

import httpx

from pipeline.avis import construire_avis
from pipeline.collecteurs.cert_fr import CollecteurCertFr, analyser_flux, extraire_resume
from pipeline.collecteurs.lanceur import executer_collecteur
from pipeline.configuration import Parametres
from pipeline.stockage import ouvrir_depot

FIXTURE = Path(__file__).parent / "fixtures" / "cert_fr" / "alerte_feed.xml"
ROOT = Path(__file__).resolve().parent.parent


def test_parse_feed_keeps_short_extract_only() -> None:
    """Vérifie le scénario : parse feed keeps short extract only."""
    items = analyser_flux(FIXTURE.read_bytes(), "alerte")
    assert [i["url"] for i in items] == [
        "https://www.cert.ssi.gouv.fr/alerte/CERTFR-2024-ALE-004/",
        "https://www.cert.ssi.gouv.fr/alerte/CERTFR-2015-ALE-009/",
    ]
    first = items[0]
    assert first["published_at"] == "2024-02-09"
    assert first["cves"] == ["CVE-2024-21762"]
    assert len(first["excerpt"]) <= 280 and first["excerpt"].endswith("…")
    assert "site officiel" not in first["excerpt"]
    assert first["excerpt"].startswith("[Mise à jour du 19 mars 2024]")


def test_collector_and_build(tmp_path: Path) -> None:
    """Vérifie le scénario : collector and build.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
    """
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        """Répond au transport factice du collecteur CERT-FR.

        Args:
            request: Requête reçue par le transport simulé.

        Returns:
            Réponse HTTP prévue pour la requête du scénario.
        """
        requests.append(request)
        return httpx.Response(200, content=FIXTURE.read_bytes())

    settings = Parametres(fichier_sources=ROOT / "SOURCES.md", delai_requete=0.0)
    repo = ouvrir_depot(":memory:")
    result = asyncio.run(
        executer_collecteur(
            CollecteurCertFr(settings), repo, transport=httpx.MockTransport(handler)
        )
    )
    assert result.status == "success"
    assert [r.url.path for r in requests] == ["/alerte/feed/", "/avis/feed/"]
    assert result.items_new == 2  # même fixture pour les deux flux : pas de doublon
    assert construire_avis(repo) == 2
    advisories = repo.lister_avis()
    assert advisories[0].source_name == "CERT-FR"


def test_excerpt_short_text_unchanged() -> None:
    """Vérifie le scénario : excerpt short text unchanged."""
    assert extraire_resume("Court.") == "Court."
