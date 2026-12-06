"""Tests d'intégration bout-en-bout strictement hors ligne du pipeline ThreatMap."""

import asyncio
import json
import socket
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app import create_app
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
from pipeline.rendu_web import ecrire_site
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
    flux_demo_statiques: dict[str, Any],
) -> None:
    """Valide toute la chaîne du pipeline via les flux de démonstration hors ligne."""
    sources_md = tmp_path / "SOURCES.md"
    sources_md.write_text(_SOURCES_VALIDEES, encoding="utf-8")
    chemin_bd = tmp_path / "threatmap.sqlite3"
    dossier_brut = tmp_path / "raw"
    dossier_export = tmp_path / "web" / "data"
    dossier_site = tmp_path / "web"

    parametres = Parametres(
        chemin_bd=str(chemin_bd),
        dossier_brut=dossier_brut,
        dossier_export=dossier_export,
        fichier_sources=sources_md,
        delai_requete=0.0,
        tentatives_max=1,
        cle_api_ransomware_live="cle-demo-hors-ligne",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        """Retourne les charges utiles statiques simulées pour chaque source."""
        hote = request.url.host or ""
        if "ransomware.live" in hote:
            return httpx.Response(200, json=flux_demo_statiques["ransomware_live"])
        if "cisa.gov" in hote or "githubusercontent.com" in hote:
            return httpx.Response(200, json=flux_demo_statiques["cisa_kev"])
        if "cert.ssi.gouv.fr" in hote:
            return httpx.Response(200, content=flux_demo_statiques["cert_fr"])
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
            """Exécute un collecteur avec transport hermétique et attente nulle."""

            async def _no_sleep(_: float) -> None:
                """Évite toute attente réelle entre requêtes simulées."""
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
        assert rapport_incidents.created == 6
        assert nb_vulns == 4
        assert nb_avis == 3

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
                        cve_id="CVE-2026-9000000",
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

        # Export atomique, validation JSON Schema et rendu HTML statique sans JS.
        ecrire_exports(depot, dossier_export, now=datetime(2026, 10, 17, 12, tzinfo=UTC))
        valider_exports(dossier_export)
        fichiers_site = ecrire_site(dossier_export, dossier_site)
        assert any(chemin.name == "index.html" for chemin in fichiers_site)
        contenu_index = (dossier_site / "index.html").read_text(encoding="utf-8")
        assert "<script" not in contenu_index.lower()
        assert "claimed by " in contenu_index
    finally:
        depot.conn.close()

    # Vérifie l'application FastAPI sur les exports générés hors ligne.
    limites = Path(__file__).resolve().parents[2] / "web" / "geo" / "departements.geojson"
    app_asgi = create_app(
        dossier_export,
        chemin_limites=limites,
        date_reference=lambda: date(2026, 10, 17),
    )
    with TestClient(app_asgi) as client_http:
        accueil = client_http.get("/")
        assert accueil.status_code == 200
        assert "<script" not in accueil.text.lower()
        assert "Organisation fictive 01" in accueil.text


def test_offline_cli_workflow_and_demo_mode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valide les commandes CLI hors ligne et le mode démonstration déterministe."""
    chemin_bd = tmp_path / "cli.sqlite3"
    dossier_brut = tmp_path / "raw"
    dossier_export = tmp_path / "export"
    sources_md = tmp_path / "SOURCES.md"
    sources_md.write_text(_SOURCES_VALIDEES, encoding="utf-8")

    monkeypatch.setenv("CYBERCARTE_DB_PATH", str(chemin_bd))
    monkeypatch.setenv("CYBERCARTE_RAW_DIR", str(dossier_brut))
    monkeypatch.setenv("CYBERCARTE_EXPORT_DIR", str(dossier_export))
    monkeypatch.setenv("CYBERCARTE_SOURCES_FILE", str(sources_md))
    monkeypatch.setenv("THREATMAP_DEMO_MODE", "false")
    monkeypatch.setattr(cli_principal, "configurer_journalisation", lambda: None)
    monkeypatch.setattr(cli_lanceur, "configurer_journalisation", lambda: None)

    assert cli_principal.principal(["migrer"]) == 0
    assert cli_principal.principal(["exporter-demonstration", "--count", "25"]) == 0
    assert cli_principal.principal(["valider-exportations"]) == 0
    assert (dossier_export / "DEMO").is_file()

    # Lance construire-incidents --no-resoudre puis exporter sur une base migrée vide.
    assert cli_principal.principal(["construire-incidents", "--no-resoudre"]) == 0
    assert cli_principal.principal(["exporter"]) == 0
    stats = json.loads((dossier_export / "stats.json").read_text(encoding="utf-8"))
    assert stats["incidents_total"] == 0

    # Lance le lanceur autonome en mode --demo (aucun appel réseau).
    assert cli_lanceur.principal(["--demo", "--seed", "7", "--concurrency", "2"]) == 0
    demo_meta = json.loads((dossier_export / "DEMO").read_text(encoding="utf-8"))
    assert demo_meta == {"fictif": True, "seed": 7}
