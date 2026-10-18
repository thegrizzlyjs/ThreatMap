"""Exécution journalisée d'un collecteur."""

# Sérialisation et désérialisation JSON
import json

# Journalisation des étapes de collecte
import logging

# Classe de données pour le compte-rendu d'exécution
from dataclasses import dataclass

# Gestion des dates et fuseaux horaires UTC
from datetime import UTC, datetime

# Manipulation de chemins de fichiers locaux
from pathlib import Path

# Client HTTP httpx pour les types de transport
import httpx

# Interfaces et modèles des collecteurs
from pipeline.collecteurs.base import Collecteur

# Client HTTP de collecte et ses réponses
from pipeline.collecteurs.http import ClientHttp, ReponseHttp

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


ResultatExecution = ResultatExecution


def executer_collecteur(
    collecteur: Collecteur | Collecteur,
    depot: Depot | Depot,
    *,
    transport: httpx.BaseTransport | None = None,
    client_http: ClientHttp | ClientHttp | None = None,
    fetcher: ClientHttp | None = None,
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
    if not active:
        logger.info("Source %s ignorée : %s", source, motif)
        id_run: int = depot.demarrer_execution_collecteur(source, status="skipped")
        depot.terminer_execution_collecteur(id_run, status="skipped", error=motif)
        depot.valider()
        return ResultatExecution(source=source, status="skipped", reason=motif)

    client = (
        client_http
        or fetcher
        or ClientHttp(
            agent_utilisateur=parametres.agent_utilisateur,
            delai=parametres.delai_requete,
            tentatives_max=parametres.tentatives_max,
            delai_attente=parametres.delai_attente,
            transport=transport,
        )
    )
    id_run = depot.demarrer_execution_collecteur(source)
    depot.valider()
    observes: int = 0
    nouveaux: int = 0
    statut: str = "success"
    erreur: str | None = None
    logger.info("Collecte %s : début", source)
    try:
        with client:
            for element in collecteur.collecter(client):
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
        logger.error("Collecte %s : échec (%s)", source, erreur)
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
    logger.info(
        "Collecte %s : %s, %d éléments dont %d nouveaux", source, statut, observes, nouveaux
    )
    return ResultatExecution(
        source=source, status=statut, items_seen=observes, items_new=nouveaux, reason=erreur
    )


def _archiver_reponses(
    dossier_brut: Path, source: str, reponses: list[ReponseHttp] | list[ReponseHttp]
) -> None:
    """Archive localement chaque réponse brute sous son empreinte (jamais publiée)."""
    if not reponses:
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
