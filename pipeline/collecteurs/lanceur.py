"""Exécution journalisée d'un collecteur."""

# Sérialisation et désérialisation JSON
import json

# Journalisation des étapes de collecte
import logging

# Classe de données pour le compte-rendu d'exécution
from dataclasses import dataclass

# Gestion des dates et fuseaux horaires UTC
from datetime import UTC, datetime, timedelta

# Manipulation de chemins de fichiers locaux
from pathlib import Path
from time import perf_counter

# Client HTTP httpx pour les types de transport
import httpx

# Interfaces et modèles des collecteurs
from pipeline.collecteurs.base import Collecteur

# Client HTTP de collecte et ses réponses
from pipeline.collecteurs.cache import CacheHttp
from pipeline.collecteurs.http import ClientHttpAsync, ReponseHttp
from pipeline.observabilite.metrics import METRIQUES

# Fonctions de vérification du statut des sources
from pipeline.sources import charger_statuts_sources, est_source_active

# Accès à la base de données SQLite
from pipeline.stockage import Depot

# Logger du module lanceur
logger: logging.Logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ResultatExecution:
    """Résultat synthétique de l'exécution d'un collecteur."""

    # Nom de la source concernée
    source: str
    # Statut d'exécution (success, skipped, failed)
    status: str
    # Nombre total d'éléments observés
    items_seen: int = 0
    # Nombre d'éléments insérés pour la première fois
    items_new: int = 0
    # Motif d'échec ou d'exclusion si applicable
    reason: str | None = None


async def executer_collecteur(
    collecteur: Collecteur,
    depot: Depot,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    client_http: ClientHttpAsync | None = None,
    fetcher: ClientHttpAsync | None = None,
) -> ResultatExecution:
    """Exécute un collecteur si sa source est validée ; ne lève jamais d'exception.

    Les éléments sont enregistrés au fur et à mesure : une erreur en cours de collecte
    n'efface pas ce qui a déjà été stocké, et la collecte suivante reprend sans doublon.
    """
    parametres = collecteur.parametres
    source: str = collecteur.nom_source
    statuts = charger_statuts_sources(parametres.fichier_sources)
    active, motif = est_source_active(source, statuts, parametres.sources_desactivees)
    if active:
        probleme: str | None = collecteur.verifier_configuration()
        if probleme:
            active, motif = False, probleme
        elif collecteur.cadence_minimale_secondes > 0:
            motif_cadence = _motif_cadence(depot, source, collecteur.cadence_minimale_secondes)
            if motif_cadence is not None:
                active, motif = False, motif_cadence
    if not active:
        debut = perf_counter()
        id_run: int = depot.demarrer_execution_collecteur(source, status="skipped")
        depot.terminer_execution_collecteur(id_run, status="skipped", error=motif)
        depot.valider()
        METRIQUES.enregistrer_run(source, "skipped", perf_counter() - debut)
        logger.info(
            "Source ignorée : %s", motif, extra={"collector": source, "run_id": id_run}
        )
        return ResultatExecution(source=source, status="skipped", reason=motif)

    client = (
        client_http
        or fetcher
        or ClientHttpAsync(
            agent_utilisateur=parametres.agent_utilisateur,
            delai=parametres.delai_requete,
            tentatives_max=parametres.tentatives_max,
            delai_attente=parametres.delai_attente,
            transport=transport,
            cache=CacheHttp(depot),
        )
    )
    debut = perf_counter()
    id_run = depot.demarrer_execution_collecteur(source)
    depot.valider()
    observes: int = 0
    nouveaux: int = 0
    statut: str = "success"
    erreur: str | None = None
    logger.info("Début de collecte", extra={"collector": source, "run_id": id_run})
    try:
        async with client:
            async for element in collecteur.collecter(client):
                observes += 1
                charge_utile: str = json.dumps(element.payload, ensure_ascii=False, sort_keys=True)
                _, cree = depot.inserer_element_brut(
                    source=source, external_id=element.external_id, payload=charge_utile
                )
                nouveaux += int(cree)
                if observes % 100 == 0:
                    depot.valider()
    except Exception as exc:  # noqa: BLE001 - une source en échec ne bloque pas les autres
        statut = "failed"
        erreur = f"{type(exc).__name__}: {exc}"
        logger.error(
            "Échec de collecte : %s", erreur, extra={"collector": source, "run_id": id_run}
        )
    finally:
        _archiver_reponses(parametres.dossier_brut, source, client.responses)
        depot.terminer_execution_collecteur(
            id_run,
            status=statut,
            items_seen=observes,
            items_new=nouveaux,
            responses=len(client.responses),
            error=erreur,
        )
        depot.valider()
        duree = perf_counter() - debut
        METRIQUES.enregistrer_run(source, statut, duree)
        METRIQUES.enregistrer_items(source, _type_source(source), nouveaux)
        for code in client.statuts_http:
            METRIQUES.enregistrer_http(source, code)
        for hote, etat in client.politique.etats_circuit().items():
            METRIQUES.definir_circuit(source, hote, etat)
    logger.info(
        "%s : %d éléments observés, %d nouveaux", statut, observes, nouveaux,
        extra={"collector": source, "run_id": id_run},
    )
    return ResultatExecution(
        source=source, status=statut, items_seen=observes, items_new=nouveaux, reason=erreur
    )


def _archiver_reponses(
    dossier_brut: Path, source: str, reponses: list[ReponseHttp]
) -> None:
    """Archive localement chaque réponse brute sous son empreinte (jamais publiée)."""
    non_archivables = {
        "ransomware-live",
        "nvd-cve-api",
        "misp-circl-osint",
        "misp-cert-fr-tlp-clear",
        "euvd-enisa",
        "cert-eu-advisories",
    }
    if not reponses or _identifiant_source(source) in non_archivables:
        return
    dossier: Path = (
        dossier_brut / _identifiant_source(source) / datetime.now(UTC).strftime("%Y-%m-%d")
    )
    dossier.mkdir(parents=True, exist_ok=True)
    for reponse in reponses:
        chemin: Path = dossier / f"{reponse.sha256}.raw"
        if not chemin.exists():
            chemin.write_bytes(reponse.content)


def _identifiant_source(nom: str) -> str:
    """Transforme un nom de source en identifiant compatible avec un chemin de fichier."""
    return "".join(caractere if caractere.isalnum() else "-" for caractere in nom.lower()).strip(
        "-"
    )


def _type_source(nom: str) -> str:
    """Associe les connecteurs connus à un type de données borné pour les métriques."""
    identifiant = _identifiant_source(nom)
    if "cisa" in identifiant or "nvd" in identifiant:
        return "vulnerability"
    if "cert" in identifiant or "misp" in identifiant or "enisa" in identifiant:
        return "advisory"
    if "ransomware" in identifiant:
        return "incident"
    return "unknown"


def _motif_cadence(depot: Depot, source: str, intervalle_secondes: int) -> str | None:
    """Détermine si la cadence minimale interdit temporairement une nouvelle collecte."""
    executions = depot.lister_executions_collecteurs(source)
    precedente = next((run for run in reversed(executions) if run.status != "skipped"), None)
    if precedente is None:
        return None
    try:
        debut = datetime.fromisoformat(precedente.started_at.replace("Z", "+00:00"))
    except ValueError:
        return None
    if debut.tzinfo is None:
        debut = debut.replace(tzinfo=UTC)
    restant = timedelta(seconds=intervalle_secondes) - (datetime.now(UTC) - debut)
    if restant.total_seconds() <= 0:
        return None
    minutes = max(1, int((restant.total_seconds() + 59) // 60))
    return f"cadence minimale : nouvelle collecte dans environ {minutes} min"
