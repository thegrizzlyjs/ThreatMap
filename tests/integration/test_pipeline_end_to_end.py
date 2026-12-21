"""Tests d'intégration bout-en-bout strictement hors ligne du pipeline ThreatMap."""

import asyncio
import json
import socket
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

from pipeline import __main__ as cli_principal
from pipeline import lanceur as cli_lanceur
from pipeline.avis import construire_avis
from pipeline.collecteurs.cert_fr import CollecteurCertFr
from pipeline.collecteurs.cisa_kev import CollecteurCisaKev
from pipeline.collecteurs.http import ClientHttpAsync
from pipeline.collecteurs.lanceur import executer_collecteur
from pipeline.collecteurs.ransomware_live import CollecteurRansomwareLive
from pipeline.configuration import Parametres
from pipeline.correlateur import (
    IncidentAnalytique,
    calculer_synthese_analytique,
    correler_menaces_vulnerabilites,
)
from pipeline.exportation import ecrire_exports, valider_exports
from pipeline.incidents import construire_incidents
from pipeline.lanceur import executer_collecteurs
from pipeline.modeles import Incident, SignalTechnique
from pipeline.stockage import Depot, ouvrir_depot
from pipeline.vulnerabilites import construire_vulnerabilites

_SOURCES_VALIDEES = """# SOURCES

| name | URL | status (to verify / validated / rejected) | check date |
|---|---|---|---|
| ransomware.live | https://api-pro.ransomware.live | validated | 2026-10-17 |
| CISA KEV | https://www.cisa.gov | validated | 2026-10-17 |
| CERT-FR | https://www.cert.ssi.gouv.fr | validated | 2026-10-17 |
"""


def test_socket_guard_blocks_all_external_network_attempts() -> None:
    """Vérifie que le garde-fou conftest interdit toute connexion socket sortante."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(RuntimeError, match="appel réseau externe"):
            sock.connect(("1.1.1.1", 80))
        with pytest.raises(RuntimeError, match="appel réseau externe"):
            sock.connect_ex(("1.1.1.1", 80))
    finally:
        sock.close()

    with pytest.raises(RuntimeError, match="appel réseau externe"):
        socket.create_connection(("example.com", 443))


def test_end_to_end_collect_correlate_export_and_serve_without_network(
    tmp_path: Path,
    flux_http: dict[str, Any],
) -> None:
    """Valide toute la chaîne du pipeline via les flux HTTP simulés hors ligne.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
        flux_http: Réponses HTTP locales des sources simulées.
    """
    sources_md = tmp_path / "SOURCES.md"
    sources_md.write_text(_SOURCES_VALIDEES, encoding="utf-8")
    chemin_bd = tmp_path / "threatmap.sqlite3"
    dossier_export = tmp_path / "web" / "data"

    parametres = Parametres(
        chemin_bd=str(chemin_bd),
        dossier_export=dossier_export,
        fichier_sources=sources_md,
        delai_requete=0.0,
        tentatives_max=1,
        cle_api_ransomware_live="cle-test-hors-ligne",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        """Retourne les charges utiles statiques simulées pour chaque source.

        Args:
            request: Requête reçue par le transport simulé.

        Returns:
            Réponse HTTP prévue pour la requête du scénario.

        Raises:
            AssertionError: Si la requête ne correspond à aucune source simulée.
        """
        hote = (request.url.host or "").casefold()
        if hote in {"api-pro.ransomware.live", "api.ransomware.live", "www.ransomware.live"}:
            return httpx.Response(200, json=flux_http["ransomware_live"])
        if hote in {"www.cisa.gov", "raw.githubusercontent.com"}:
            return httpx.Response(200, json=flux_http["cisa_kev"])
        if hote in {
            "www.cert.ssi.gouv.fr",
            "cert.ssi.gouv.fr",
            "www.cert.cyber.gouv.fr",
            "cert.cyber.gouv.fr",
        }:
            return httpx.Response(200, content=flux_http["cert_fr"])
        raise AssertionError(f"Hôte inattendu dans le test hermétique : {request.url}")

    transport = httpx.MockTransport(handler)
    depot = ouvrir_depot(str(chemin_bd))
    try:
        collecteurs = [
            CollecteurRansomwareLive(parametres, mois=1, aujourdhui=date(2026, 10, 17)),
            CollecteurCisaKev(parametres),
            CollecteurCertFr(parametres),
        ]

        async def _exec(collecteur: Any, depot_cible: Depot) -> Any:
            """Exécute un collecteur avec transport hermétique et attente nulle.

            Args:
                collecteur: Collecteur à exécuter.
                depot_cible: Dépôt de destination du scénario.

            Returns:
                Résultat de l'exécution du collecteur simulé.
            """

            async def _no_sleep(_: float) -> None:
                """Évite toute attente réelle entre requêtes simulées.

                Args:
                    _: Argument imposé par l'interface et ignoré ici.
                """
                return None

            client = ClientHttpAsync(
                agent_utilisateur=parametres.agent_utilisateur,
                delai=0.0,
                tentatives_max=1,
                jitter=0.0,
                transport=transport,
                sleep=_no_sleep,
            )
            return await executer_collecteur(collecteur, depot_cible, client_http=client)

        resultats = asyncio.run(
            executer_collecteurs(collecteurs, depot, limite_concurrence=3, executeur=_exec)
        )
        assert [r.status for r in resultats] == ["success", "success", "success"]

        rapport_incidents = construire_incidents(depot)
        nb_vulns = construire_vulnerabilites(depot)
        nb_avis = construire_avis(depot)
        assert rapport_incidents.created == 2
        assert nb_vulns == 3
        assert nb_avis == 2

        # Seconde passe de consolidation : strictement idempotente.
        assert construire_incidents(depot).processed == 0
        assert construire_vulnerabilites(depot) == 0
        assert construire_avis(depot) == 0

        # Corrélation multi-sources sur les artefacts persistés.
        vulnerabilites = depot.lister_vulnerabilites()
        avis = depot.lister_avis()
        incidents_modeles = [
            Incident(
                id=inc.id,
                organization=inc.victim_name,
                sector="Santé",
                threat_type=inc.threat_type,
                group=inc.group_name or "Inconnu",
                first_claim_date=date.fromisoformat(inc.first_claim_date),
                technical_signals=(
                    SignalTechnique(
                        signal_type="cve",
                        detected_at=date(2026, 10, 17),
                        cve_id="CVE-2026-59310",
                    ),
                ),
            )
            for inc in depot.lister_incidents()
        ]
        liens = correler_menaces_vulnerabilites(incidents_modeles, avis, vulnerabilites)
        assert any(lien.correlation_reason == "cve_explicit" for lien in liens)

        synthese = calculer_synthese_analytique(
            [
                IncidentAnalytique(
                    id=inc.id,
                    department="75",
                    threat_type=inc.threat_type,
                    group=inc.group,
                    first_claim_date=inc.first_claim_date,
                    verification_status="claimed",
                    sector=inc.sector,
                )
                for inc in incidents_modeles
            ],
            date(2026, 10, 17),
        )
        assert synthese.departments_summary["75"].active_incidents_count == sum(
            1
            for inc in incidents_modeles
            if date(2026, 10, 11) <= inc.first_claim_date <= date(2026, 10, 17)
        )
        assert synthese.departments_summary["75"].active_incidents_count >= 1

        # Export atomique et validation JSON Schema (consommés par Astro).
        ecrire_exports(depot, dossier_export, now=datetime(2026, 10, 17, 12, tzinfo=UTC))
        valider_exports(dossier_export)

        incidents_export = json.loads(
            (dossier_export / "incidents.geojson").read_text(encoding="utf-8")
        )
        stats_export = json.loads((dossier_export / "stats.json").read_text(encoding="utf-8"))
        feed_export = json.loads((dossier_export / "feed.json").read_text(encoding="utf-8"))

        assert incidents_export["type"] == "FeatureCollection"
        assert incidents_export["disclaimer"]
        assert any(
            feat["properties"]["organization"] == "Exemple Industrie"
            for feat in incidents_export["features"]
        )
        assert any("claimed by " in actor["actor"] for actor in stats_export["top_threat_actors"])
        assert feed_export["disclaimer"] == incidents_export["disclaimer"]
    finally:
        depot.conn.close()


def test_offline_cli_workflow(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valide les commandes CLI hors ligne.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
        monkeypatch: Fixture pytest qui restaure les substitutions après le test.
    """
    chemin_bd = tmp_path / "cli.sqlite3"
    dossier_export = tmp_path / "export"
    sources_md = tmp_path / "SOURCES.md"
    sources_md.write_text(_SOURCES_VALIDEES, encoding="utf-8")

    monkeypatch.setenv("CYBERCARTE_DB_PATH", str(chemin_bd))
    monkeypatch.setenv("CYBERCARTE_EXPORT_DIR", str(dossier_export))
    monkeypatch.setenv("CYBERCARTE_SOURCES_FILE", str(sources_md))
    monkeypatch.setattr(cli_principal, "configurer_journalisation", lambda: None)
    monkeypatch.setattr(cli_lanceur, "configurer_journalisation", lambda: None)

    assert cli_principal.principal(["migrer"]) == 0
    # Lance construire-incidents --no-resoudre puis exporter sur une base migrée vide.
    assert cli_principal.principal(["construire-incidents", "--no-resoudre"]) == 0
    assert cli_principal.principal(["exporter"]) == 0
    stats = json.loads((dossier_export / "stats.json").read_text(encoding="utf-8"))
    assert stats["incidents_total"] == 0

    assert cli_principal.principal(["valider-exportations"]) == 0
