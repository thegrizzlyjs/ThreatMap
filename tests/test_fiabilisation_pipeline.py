"""Tests hermétiques de fiabilisation : SQLite WAL, résilience HTTP et convergence."""

import asyncio
import json
import sqlite3
from collections.abc import AsyncIterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from pydantic import HttpUrl, TypeAdapter

from pipeline.avis import construire_avis
from pipeline.collecteurs.base import Collecteur, ElementCollecte
from pipeline.collecteurs.http import (
    ClientHttp,
    ClientHttpAsync,
    executer_avec_reprise_reseau,
)
from pipeline.collecteurs.lanceur import ResultatExecution, executer_collecteur
from pipeline.configuration import Parametres
from pipeline.correlateur import (
    CampagneCve,
    IncidentAnalytique,
    calculer_score_corroboration,
    calculer_synthese_analytique,
    correler_menaces_vulnerabilites,
    dedupliquer_indicateurs,
    normaliser_indicateur,
)
from pipeline.exceptions import MaxRetriesException, NetworkTransientError
from pipeline.incidents import construire_incidents
from pipeline.lanceur import executer_collecteurs
from pipeline.modeles import (
    Incident,
    SignalTechnique,
    SourceIncident,
    TypeMenace,
    Vulnerabilite,
)
from pipeline.stockage import (
    Depot,
    connecter,
    est_erreur_verrou_sqlite,
    executer_avec_reprise_verrou,
    migrer,
    ouvrir_depot,
)
from pipeline.vulnerabilites import construire_vulnerabilites

_SOURCES_VALIDES = """# SOURCES

| name | URL | status (to verify / validated / rejected) | check date |
|---|---|---|---|
| ransomware.live | https://api-pro.ransomware.live | validated | 2026-10-17 |
| CISA KEV | https://www.cisa.gov | validated | 2026-10-17 |
| CERT-FR | https://www.cert.ssi.gouv.fr | validated | 2026-10-17 |
"""


def _snapshot_tables(depot: Depot) -> dict[str, list[tuple[object, ...]]]:
    """Capture l'état exact des tables métier pour vérifier l'idempotence.

    Args:
        depot: Dépôt utilisé pour la persistance.

    Returns:
        Lignes des tables métier indexées par nom de table.
    """
    tables = (
        "raw_items",
        "incidents",
        "incident_sources",
        "verification_events",
        "vulnerabilities",
        "advisories",
        "organizations",
    )
    etat: dict[str, list[tuple[object, ...]]] = {}
    for table in tables:
        colonnes = [row[1] for row in depot.conn.execute(f"PRAGMA table_info({table})").fetchall()]
        # Exclut les horodatages d'exécution pour comparer l'état logique stable.
        colonnes_stables = [
            col
            for col in colonnes
            if col
            not in {"collected_at", "processed_at", "created_at", "updated_at", "occurred_at"}
        ]
        lignes = depot.conn.execute(
            f"SELECT {', '.join(colonnes_stables)} FROM {table} ORDER BY 1"
        ).fetchall()
        etat[table] = [tuple(ligne) for ligne in lignes]
    return etat


def test_sqlite_concurrent_wal_batch_inserts_without_lock_errors(tmp_path: Path) -> None:
    """Vérifie l'absence totale d'erreurs de verrouillage lors d'écritures WAL concurrentes.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
    """
    chemin_bd = tmp_path / "concurrent_batch.sqlite3"
    conn_init = connecter(chemin_bd)
    migrer(conn_init)
    conn_init.close()

    def ecrivain(worker_id: int) -> int:
        """Exécute des insertions en masse concurrentes sur sa propre connexion WAL.

        Args:
            worker_id: Identifiant du processus de test.

        Returns:
            Nombre de lignes créées par cet écrivain.
        """
        depot = ouvrir_depot(str(chemin_bd))
        try:
            total_nouveaux = 0
            for cycle in range(5):
                lot = [
                    (
                        f"source-{worker_id}",
                        f"ext-{worker_id}-{cycle}-{index}",
                        json.dumps({"worker": worker_id, "cycle": cycle, "index": index}),
                    )
                    for index in range(25)
                ]
                _, nouveaux = depot.inserer_elements_bruts(lot)
                total_nouveaux += nouveaux
            return total_nouveaux
        finally:
            depot.conn.close()

    with ThreadPoolExecutor(max_workers=6) as pool:
        resultats = [future.result() for future in [pool.submit(ecrivain, idx) for idx in range(6)]]

    assert resultats == [125] * 6

    verification = connecter(chemin_bd)
    try:
        assert verification.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert verification.execute("SELECT count(*) FROM raw_items").fetchone()[0] == 750
    finally:
        verification.close()


def _echouer(message: str) -> None:
    """Déclenche une erreur simulée pour tester le rollback transactionnel.

    Args:
        message: Message attendu dans le scénario.

    Raises:
        RuntimeError: Systématiquement, afin de vérifier le retour arrière.
    """
    raise RuntimeError(message)


def test_sqlite_transaction_rollback_and_lock_retry_helper() -> None:
    """Vérifie l'atomicité des rollbacks et le backoff sur OperationalError verrouillée."""
    depot = ouvrir_depot(":memory:")
    with pytest.raises(RuntimeError, match="panne simulée"):
        with depot.transaction():
            depot.inserer_element_brut(source="src", external_id="tx-1", payload='{"ok": true}')
            _echouer("panne simulée")

    assert depot.lister_elements_bruts_non_traites("src") == []

    delais: list[float] = []
    tentatives = 0

    def operation_instable() -> str:
        """Simule deux verrous SQLite transitoires avant de réussir.

        Returns:
            Marqueur de réussite après les échecs transitoires.

        Raises:
            sqlite3.OperationalError: Lors des deux premières tentatives d'écriture.
        """
        nonlocal tentatives
        tentatives += 1
        if tentatives < 3:
            raise sqlite3.OperationalError("database is locked")
        return "ok"

    assert (
        executer_avec_reprise_verrou(
            operation_instable,
            tentatives_max=4,
            delai_initial=0.01,
            delai_max=0.05,
            sleep=delais.append,
        )
        == "ok"
    )
    assert delais == [0.01, 0.02]
    assert est_erreur_verrou_sqlite(sqlite3.OperationalError("database table is locked"))
    assert not est_erreur_verrou_sqlite(sqlite3.OperationalError("syntax error"))


def test_hundred_percent_idempotent_ingestion_and_consolidation() -> None:
    """Vérifie qu'une ré-ingestion complète du même lot produit un état rigoureusement identique."""
    depot = ouvrir_depot(":memory:")
    lot_ransomware = [
        (
            "ransomware.live",
            "rw-1",
            json.dumps(
                {
                    "victim": "Clinique Alpha",
                    "group": "LockBit",
                    "attackdate": "2026-10-10T10:00:00+00:00",
                    "country": "FR",
                    "website": "https://clinique-alpha.fr",
                    "permalink": "https://www.ransomware.live/id/rw-1",
                }
            ),
        ),
        (
            "ransomware.live",
            "rw-2",
            json.dumps(
                {
                    "victim": "Mairie Beta",
                    "group": "Akira",
                    "attackdate": "2026-10-12T08:00:00+00:00",
                    "country": "FR",
                    "permalink": "https://www.ransomware.live/id/rw-2",
                }
            ),
        ),
    ]
    lot_kev = [
        (
            "CISA KEV",
            "CVE-2026-1000",
            json.dumps(
                {
                    "cveID": "CVE-2026-1000",
                    "vendorProject": "Acme",
                    "product": "Gateway",
                    "vulnerabilityName": "Acme Gateway RCE",
                    "shortDescription": "Faille critique.",
                    "requiredAction": "Appliquer le correctif.",
                    "dateAdded": "2026-10-11",
                    "knownRansomwareCampaignUse": "Known",
                    "cwes": ["CWE-94"],
                }
            ),
        )
    ]
    lot_cert = [
        (
            "CERT-FR",
            "https://www.cert.ssi.gouv.fr/alerte/CERTFR-2026-ALE-009/",
            json.dumps(
                {
                    "kind": "alerte",
                    "title": "Alerte Acme Gateway",
                    "url": "https://www.cert.ssi.gouv.fr/alerte/CERTFR-2026-ALE-009/",
                    "published_at": "2026-10-11",
                    "excerpt": "Mise à jour urgente requise.",
                    "cves": ["CVE-2026-1000"],
                }
            ),
        )
    ]

    assert depot.inserer_elements_bruts(lot_ransomware) == (2, 2)
    assert depot.inserer_elements_bruts(lot_kev) == (1, 1)
    assert depot.inserer_elements_bruts(lot_cert) == (1, 1)

    rapport_1 = construire_incidents(depot)
    assert (rapport_1.created, rapport_1.merged, rapport_1.rejected) == (2, 0, 0)
    assert construire_vulnerabilites(depot) == 1
    assert construire_avis(depot) == 1

    etat_apres_passe_1 = _snapshot_tables(depot)

    # Seconde ingestion rigoureusement identique des mêmes lots.
    assert depot.inserer_elements_bruts(lot_ransomware) == (2, 0)
    assert depot.inserer_elements_bruts(lot_kev) == (1, 0)
    assert depot.inserer_elements_bruts(lot_cert) == (1, 0)
    rapport_2 = construire_incidents(depot)
    assert rapport_2.processed == 0
    assert construire_vulnerabilites(depot) == 0
    assert construire_avis(depot) == 0

    assert _snapshot_tables(depot) == etat_apres_passe_1


def test_continuous_60_cycle_network_disconnection_simulation(tmp_path: Path) -> None:
    """Simule 60 cycles d'ingestion avec pannes réseau transitoires sans corruption.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
    """
    sources_md = tmp_path / "SOURCES.md"
    sources_md.write_text(_SOURCES_VALIDES, encoding="utf-8")
    chemin_bd = tmp_path / "soak.sqlite3"
    parametres = Parametres(
        chemin_bd=str(chemin_bd),
        fichier_sources=sources_md,
        delai_requete=0.0,
        tentatives_max=3,
    )

    class CollecteurReseauSimule(Collecteur):
        """Émet des lots en traversant des erreurs réseau et HTTP transitoires injectées."""

        nom_source = "CISA KEV"

        def __init__(self, params: Parametres, cycle: int) -> None:
            """Associe le numéro de cycle courant au collecteur de test.

            Args:
                params: Paramètres de la requête HTTP.
                cycle: Numéro du cycle simulé.
            """
            super().__init__(params)
            self._cycle = cycle

        async def collecter(self, client_http: ClientHttpAsync) -> AsyncIterator[ElementCollecte]:
            """Récupère les données simulées d'un cycle via le client résilient.

            Args:
                client_http: Client HTTP du collecteur.

            Yields:
                Éléments produits à partir de la réponse simulée.
            """
            donnees = (
                await client_http.recuperer(f"https://example.test/cycle/{self._cycle}")
            ).json()
            for entree in donnees["items"]:
                yield ElementCollecte(external_id=entree["id"], payload=entree)

    appels_par_cycle: dict[int, int] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        """Injecte des pannes socket, timeouts, 408, 429 et 503 avant de réussir.

        Args:
            request: Requête reçue par le transport simulé.

        Returns:
            Réponse HTTP prévue pour la requête du scénario.

        Raises:
            httpx.ConnectTimeout: Lors de la simulation du délai de connexion dépassé.
            httpx.RemoteProtocolError: Lors de la fermeture distante simulée.
        """
        cycle = int(request.url.path.rsplit("/", 1)[-1])
        essai = appels_par_cycle.get(cycle, 0) + 1
        appels_par_cycle[cycle] = essai

        if cycle % 5 == 0 and essai == 1:
            raise httpx.ConnectTimeout("latence réseau simulée", request=request)
        if cycle % 7 == 0 and essai == 1:
            raise httpx.RemoteProtocolError("fermeture socket distante", request=request)
        if cycle % 11 == 0 and essai == 1:
            return httpx.Response(429, headers={"Retry-After": "0"}, request=request)
        if cycle % 13 == 0 and essai == 1:
            return httpx.Response(408, request=request)
        if cycle % 17 == 0 and essai == 1:
            return httpx.Response(503, request=request)

        # Injecte volontairement des doublons entre cycles pairs/impairs pour tester l'idempotence.
        cle_stable = f"ioc-{cycle % 20}"
        return httpx.Response(200, json={"items": [{"id": cle_stable, "cycle": cycle % 20}]})

    async def no_async_sleep(_: float) -> None:
        """Évite toute attente réelle pendant la simulation de 60 cycles.

        Args:
            _: Argument imposé par l'interface et ignoré ici.
        """
        return None

    depot = ouvrir_depot(str(chemin_bd))
    try:

        async def _run_soak() -> None:
            """Exécute 60 cycles successifs avec reprise réseau sans attente réelle."""
            transport = httpx.MockTransport(handler)
            for cycle in range(60):
                client = ClientHttpAsync(
                    agent_utilisateur=parametres.agent_utilisateur,
                    delai=0.0,
                    tentatives_max=3,
                    jitter=0.0,
                    transport=transport,
                    sleep=no_async_sleep,
                )

                async def _exec(
                    collecteur: Collecteur,
                    depot_cible: Depot,
                    http_courant: ClientHttpAsync = client,
                ) -> ResultatExecution:
                    """Exécute le collecteur du cycle avec le client de panne injecté.

                    Args:
                        collecteur: Collecteur à exécuter.
                        depot_cible: Dépôt de destination du scénario.
                        http_courant: Client HTTP du scénario.

                    Returns:
                        Résultat de l'exécution du collecteur simulé.
                    """
                    return await executer_collecteur(
                        collecteur, depot_cible, client_http=http_courant
                    )

                resultats = await executer_collecteurs(
                    [CollecteurReseauSimule(parametres, cycle)],
                    depot,
                    limite_concurrence=2,
                    executeur=_exec,
                )
                assert len(resultats) == 1
                assert resultats[0].status == "success"

        asyncio.run(_run_soak())
        assert depot.conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert depot.conn.execute("SELECT count(*) FROM raw_items").fetchone()[0] == 20
        assert (
            depot.conn.execute(
                "SELECT count(*) FROM collector_runs WHERE status = 'success'"
            ).fetchone()[0]
            == 60
        )
    finally:
        depot.conn.close()


def test_http_transient_backoff_and_half_open_probe_release() -> None:
    """Vérifie le backoff exponentiel réseau et la libération de sonde HALF_OPEN interrompue."""
    attentes: list[float] = []
    compteur = 0

    async def sleep_trace(delai: float) -> None:
        """Enregistre chaque temporisation de backoff demandée.

        Args:
            delai: Durée d'attente simulée en secondes.
        """
        attentes.append(delai)

    async def coroutine_instable() -> dict[str, str]:
        """Échoue deux fois sur coupure socket avant de retourner un JSON valide.

        Returns:
            Données reçues après la reprise de la connexion.

        Raises:
            ConnectionResetError: Pendant les deux premières tentatives.
        """
        nonlocal compteur
        compteur += 1
        if compteur < 3:
            raise ConnectionResetError("socket reset by peer")
        return {"status": "ok"}

    async def _run_backoff() -> None:
        """Teste la réussite puis l'épuisement de ``executer_avec_reprise_reseau``."""
        resultat = await executer_avec_reprise_reseau(
            coroutine_instable,
            tentatives_max=3,
            delai_min=2.0,
            delai_max=10.0,
            sleep=sleep_trace,
        )
        assert resultat == {"status": "ok"}
        assert attentes == [2.0, 2.0]

        async def toujours_en_panne() -> None:
            """Lève systématiquement un timeout réseau transitoire.

            Raises:
                TimeoutError: À chaque tentative de connexion simulée.
            """
            raise TimeoutError("timed out")

        with pytest.raises(NetworkTransientError):
            await executer_avec_reprise_reseau(
                toujours_en_panne,
                tentatives_max=2,
                delai_min=2.0,
                delai_max=10.0,
                sleep=sleep_trace,
            )

    asyncio.run(_run_backoff())

    # Vérifie le client synchrone sur TimeoutError persistant -> NetworkTransientError.
    with ClientHttp(
        "ThreatMap-test",
        delai=0.0,
        tentatives_max=1,
        sleep=lambda _: None,
        transport=httpx.MockTransport(
            lambda req: (_ for _ in ()).throw(httpx.ReadTimeout("timeout", request=req))
        ),
    ) as client_sync:
        with pytest.raises(NetworkTransientError):
            client_sync.recuperer("https://example.test/timeout")

    # Vérifie qu'une sonde HALF_OPEN interrompue par une annulation ne reste pas bloquée.
    maintenant = [0.0]

    def handler_circuit(request: httpx.Request) -> httpx.Response:
        """Échoue jusqu'à t=100 puis répond 200 OK.

        Args:
            request: Requête reçue par le transport simulé.

        Returns:
            Réponse simulée en fonction de l'horloge du test.
        """
        if maintenant[0] < 100.0:
            return httpx.Response(503, request=request)
        return httpx.Response(200, content=b"recovered", request=request)

    async def _run_half_open() -> None:
        """Vérifie la récupération après libération d'une sonde HALF_OPEN annulée."""
        async with ClientHttpAsync(
            "ThreatMap-test",
            delai=0.0,
            tentatives_max=0,
            jitter=0.0,
            clock=lambda: maintenant[0],
            transport=httpx.MockTransport(handler_circuit),
        ) as client:
            for _ in range(5):
                with pytest.raises(MaxRetriesException):
                    await client.recuperer("https://example.test/circuit")
            assert client.politique.etats_circuit()["example.test"] == "OPEN"

            maintenant[0] = 100.0
            disjoncteur, sonde = await client.politique.autoriser("example.test", maintenant[0])
            assert sonde is True
            await client.politique.liberer_sonde(disjoncteur, sonde)
            reponse = await client.recuperer("https://example.test/circuit")
            assert reponse.content == b"recovered"
            assert client.politique.etats_circuit()["example.test"] == "CLOSED"

    asyncio.run(_run_half_open())


def test_correlator_indicator_normalization_and_convergence() -> None:
    """Vérifie la normalisation d'indicateurs et l'absence de dérives sur entrées dupliquées."""
    assert normaliser_indicateur(None) is None
    assert normaliser_indicateur("   ") is None
    assert normaliser_indicateur("N/A") is None
    assert normaliser_indicateur("cve-2023-4966") == "CVE-2023-4966"
    assert normaliser_indicateur("  ABCDEF" + "0" * 26 + " ") == "abcdef" + "0" * 26
    assert normaliser_indicateur("::ffff:8.8.8.8") == "8.8.8.8"
    assert normaliser_indicateur("2001:0db8:0000:0000:0000:0000:0000:0001") is None
    assert (
        normaliser_indicateur("2606:4700:4700:0000:0000:0000:0000:1111") == "2606:4700:4700::1111"
    )
    assert normaliser_indicateur("192.168.1.10") is None
    assert normaliser_indicateur("127.0.0.1") is None
    assert normaliser_indicateur("https://www.Exemple.FR/chemin") == "exemple.fr"
    assert normaliser_indicateur("hiddenservice.onion") is None

    assert dedupliquer_indicateurs(
        [
            None,
            "unknown",
            "10.0.0.1",
            "8.8.8.8",
            "::ffff:8.8.8.8",
            "cve-2024-1234",
            "CVE-2024-1234",
            "https://www.exemple.fr/alerte",
            "exemple.fr",
        ]
    ) == ("8.8.8.8", "CVE-2024-1234", "exemple.fr")

    # Incidents dupliqués et campagne avec alias normalisés -> pas de doublon de lien.
    vuln = Vulnerabilite(
        cve_id="CVE-2023-4966",
        vendor_project="Citrix",
        product="NetScaler",
        name="Citrix Bleed",
        short_description="Faille critique.",
        required_action="Mettre à jour.",
        date_added=date(2023, 10, 1),
        known_ransomware_use=True,
        source_name="CISA KEV",
        source_url=TypeAdapter(HttpUrl).validate_python("https://www.cisa.gov/kev"),
    )
    inc_a = Incident(
        id="inc-dup",
        organization="Hôpital Nord",
        threat_type=TypeMenace.RANSOMWARE,
        group="LockBit 3.0",
        first_claim_date=date(2023, 10, 15),
    )
    inc_b = Incident(
        id="inc-dup",
        organization="Hôpital Nord",
        threat_type=TypeMenace.RANSOMWARE,
        group="lockbit 3 0",
        first_claim_date=date(2023, 10, 15),
    )
    campagnes = (
        CampagneCve(
            groupes=("LockBit 3.0", "lockbit-3.0"),
            cve_id="CVE-2023-4966",
            active_from=date(2023, 10, 1),
            active_until=date(2024, 1, 31),
        ),
    )
    liens = correler_menaces_vulnerabilites([inc_a, inc_b], [], [vuln], campagnes_cve=campagnes)
    assert len(liens) == 1

    # Synthèse analytique : les variantes de casse et doublons d'incidents convergent.
    ref = date(2026, 11, 1)
    analytiques = [
        IncidentAnalytique("i-1", "75", "ransomware", "LockBit", ref, "confirmed", "Santé"),
        IncidentAnalytique("i-1", "75", "ransomware", "lockbit ", ref, "confirmed", "Santé"),
        IncidentAnalytique(
            "i-2", "75", "ransomware", "lockbit", ref - timedelta(days=1), "claimed", "Santé"
        ),
        IncidentAnalytique("i-3", "75", "ransomware", None, ref, "claimed", "Santé"),
    ]
    synthese = calculer_synthese_analytique(analytiques, ref)
    assert synthese.departments_summary["75"].active_incidents_count == 3
    assert len(synthese.top_threat_actors) == 1
    assert synthese.top_threat_actors[0].attacks_7d == 2

    # Score de corroboration : ignore signaux dupliqués, sources dupliquées et siren blancs.
    signal = SignalTechnique(signal_type="cve", detected_at=ref, cve_id="cve-2023-4966")
    source_presse = SourceIncident(
        url=TypeAdapter(HttpUrl).validate_python("https://presse.example.org/art"),
        type="press",
        date=ref,
    )
    source_presse_slash = SourceIncident(
        url=TypeAdapter(HttpUrl).validate_python("https://presse.example.org/art/"),
        type="PRESS",
        date=ref,
    )
    inc_score = Incident(
        id="inc-score",
        organization="Exemple",
        siren="   ",
        domain="invalid",
        threat_type="ransomware",
        first_claim_date=ref,
        technical_signals=(signal, signal),
        sources=(source_presse, source_presse_slash),
    )
    score, _, statut = calculer_score_corroboration(inc_score)
    assert score == 25  # +15 pour 1 signal unique + 10 pour 1 source presse unique
    assert statut == "corroborated"
    assert datetime.now(UTC).year >= 2026
