"""Orchestration concurrente des collecteurs et mode démonstration hors ligne."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime

from pipeline.collecteurs.anssi_enisa import CollecteurCertEu, CollecteurEuvd
from pipeline.collecteurs.base import Collecteur
from pipeline.collecteurs.cert_fr import CollecteurCertFr
from pipeline.collecteurs.cisa_kev import CollecteurCisaKev
from pipeline.collecteurs.lanceur import ResultatExecution, executer_collecteur
from pipeline.collecteurs.misp_feed import CollecteurMispCertFr, CollecteurMispCircl
from pipeline.collecteurs.nvd_cve import CollecteurNvdCve
from pipeline.collecteurs.ransomware_live import CollecteurRansomwareLive
from pipeline.configuration import Parametres
from pipeline.observabilite.logger import configurer_journalisation
from pipeline.observabilite.metrics import METRIQUES, servir_metrics
from pipeline.securite import SecuriteDonnees
from pipeline.stockage import Depot, connecter, migrer
from pipeline.stockage import ouvrir_depot as ouvrir_depot_sqlite

ExecuteurCollecteur = Callable[[Collecteur, Depot], Awaitable[ResultatExecution]]
logger = logging.getLogger(__name__)


def construire_collecteurs(parametres: Parametres) -> list[Collecteur]:
    """Construit la liste de tous les collecteurs configurés.

    Args:
        parametres: Configuration globale injectée dans chaque collecteur.

    Returns:
        Liste ordonnée des collecteurs prêts à être filtrés et exécutés.
    """
    return [
        CollecteurRansomwareLive(parametres),
        CollecteurCisaKev(parametres),
        CollecteurCertFr(parametres),
        CollecteurNvdCve(parametres),
        CollecteurMispCircl(parametres),
        CollecteurMispCertFr(parametres),
        CollecteurEuvd(parametres),
        CollecteurCertEu(parametres),
    ]


def ouvrir_depot(parametres: Parametres) -> Depot:
    """Ouvre la base SQLite, applique les migrations et retourne le dépôt.

    Args:
        parametres: Paramètres fournissant le chemin de base et la clé HMAC.

    Returns:
        Instance de dépôt initialisée sur la base migrée.
    """
    conn = connecter(parametres.chemin_bd)
    migrer(conn)
    securite = (
        SecuriteDonnees(parametres.cle_hmac.encode("utf-8"))
        if parametres.cle_hmac is not None
        else None
    )
    return Depot(conn, securite)


async def executer_collecteurs(
    collecteurs: Sequence[Collecteur],
    depot: Depot,
    *,
    limite_concurrence: int = 4,
    executeur: ExecuteurCollecteur = executer_collecteur,
) -> list[ResultatExecution]:
    """Exécute les collecteurs validés sous une limite stricte de concurrence.

    Args:
        collecteurs: Séquence de collecteurs configurés à lancer.
        depot: Dépôt SQLite partagé pour stocker exécutions et éléments bruts.
        limite_concurrence: Nombre maximal de collecteurs exécutés en parallèle.
        executeur: Fonction asynchrone exécutant un collecteur individuel.

    Returns:
        Liste des résultats d'exécution dans l'ordre des collecteurs fournis.

    Raises:
        ValueError: Si ``limite_concurrence`` est inférieur à un.
    """
    if limite_concurrence < 1:
        raise ValueError("La limite de concurrence doit être supérieure à zéro")

    semaphore = asyncio.Semaphore(limite_concurrence)

    async def _executer_un(collecteur: Collecteur) -> ResultatExecution:
        """Exécute un collecteur après obtention d'un créneau de concurrence."""
        async with semaphore:
            return await executeur(collecteur, depot)

    return list(await asyncio.gather(*(_executer_un(c) for c in collecteurs)))


def principal(argv: list[str] | None = None) -> int:
    """Lance les collecteurs ou produit des exports synthétiques sans réseau.

    Args:
        argv: Liste optionnelle d'arguments de ligne de commande.

    Returns:
        Code de sortie du processus (``0`` si aucune source n'a échoué).
    """
    parser = argparse.ArgumentParser(prog="python -m pipeline.lanceur")
    parser.add_argument("--demo", action="store_true", help="Génère des exports fictifs hors ligne")
    parser.add_argument("--sources", nargs="*", default=[], help="Sources à exécuter")
    parser.add_argument("--concurrency", type=int, default=4, help="Collecteurs simultanés")
    parser.add_argument(
        "--metrics-port", type=int, help="Expose /metrics pendant l'exécution des collecteurs"
    )
    parser.add_argument("--seed", type=int, default=42, help="Graine du jeu de démonstration")
    args = parser.parse_args(argv)
    if args.concurrency < 1:
        parser.error("--concurrency doit être supérieur à zéro")
    if args.metrics_port is not None and not 1 <= args.metrics_port <= 65535:
        parser.error("--metrics-port doit être compris entre 1 et 65535")

    configurer_journalisation()

    from pipeline.configuration import Parametres

    parametres = Parametres.depuis_env()
    if args.demo or os.environ.get("THREATMAP_DEMO_MODE", "").lower() == "true":
        from pipeline.demonstration import peupler_depot_demo
        from pipeline.exportation import ecrire_exports

        depot_demo = ouvrir_depot_sqlite(":memory:")
        try:
            peupler_depot_demo(depot_demo, seed=args.seed)
            ecrire_exports(
                depot_demo,
                parametres.dossier_export,
                now=datetime(2026, 10, 17, tzinfo=UTC),
            )
        finally:
            depot_demo.conn.close()
        parametres.dossier_export.mkdir(parents=True, exist_ok=True)
        (parametres.dossier_export / "DEMO").write_text(
            json.dumps({"fictif": True, "seed": args.seed}, ensure_ascii=False),
            encoding="utf-8",
        )
        return 0

    depot = ouvrir_depot(parametres)
    sources_voulues = {source.lower() for source in args.sources}
    collecteurs = [
        collecteur
        for collecteur in construire_collecteurs(parametres)
        if not sources_voulues or collecteur.nom_source.lower() in sources_voulues
    ]
    if args.metrics_port is None:
        resultats = asyncio.run(
            executer_collecteurs(collecteurs, depot, limite_concurrence=args.concurrency)
        )
    else:
        with servir_metrics(METRIQUES, port=args.metrics_port):
            resultats = asyncio.run(
                executer_collecteurs(collecteurs, depot, limite_concurrence=args.concurrency)
            )
    for resultat in resultats:
        logger.info(
            "%s : %d nouveaux%s",
            resultat.status,
            resultat.items_new,
            f" — {resultat.reason}" if resultat.reason else "",
            extra={"collector": resultat.source, "run_id": "-"},
        )
    return int(any(resultat.status == "failed" for resultat in resultats))


if __name__ == "__main__":
    sys.exit(principal())
