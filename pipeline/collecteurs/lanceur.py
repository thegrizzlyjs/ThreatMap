"""Exécution journalisée d'un collecteur."""

# Sérialisation et désérialisation JSON
import json

# Journalisation des étapes de collecte
import logging

# Classe de données pour le compte-rendu d'exécution
from dataclasses import dataclass

# Gestion des dates et fuseaux horaires UTC
from datetime import UTC, datetime, timedelta
from time import perf_counter

# Interfaces et modèles des collecteurs
from typing import get_args

# Client HTTP httpx pour les types de transport
import httpx

from pipeline.collecteurs.base import Collecteur

# Client HTTP de collecte et ses réponses
from pipeline.collecteurs.cache import CacheHttp
from pipeline.collecteurs.http import ClientHttpAsync
from pipeline.collecteurs.ransomware_live import analyser_revendication, identifiant_incident
from pipeline.conformite import ExclusionEngine, minimiser_charge_utile
from pipeline.enrichissement.normalisation import normaliser_nom
from pipeline.modeles_export import SOURCE_BULLETIN, Bulletin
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
    moteur_exclusion: ExclusionEngine | None = None,
) -> ResultatExecution:
    """Exécute un collecteur si sa source est validée ; ne lève jamais d'exception.

    Les éléments sont enregistrés au fur et à mesure : une erreur en cours de collecte
    n'efface pas ce qui a déjà été stocké, et la collecte suivante reprend sans doublon.

    Args:
        collecteur: Instance de collecteur à exécuter.
        depot: Dépôt SQLite pour enregistrer exécutions, cache et éléments bruts.
        transport: Transport asynchrone optionnel (notamment pour les tests).
        client_http: Client HTTP asynchrone préconfiguré optionnel.
        fetcher: Alias de compatibilité pour ``client_http``.
        moteur_exclusion: Moteur d'exclusion/safelist optionnel à appliquer avant stockage.

    Returns:
        Résumé ``ResultatExecution`` indiquant statut, compteurs et motif éventuel.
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
        with depot.transaction():
            id_run: int = depot.demarrer_execution_collecteur(source, status="skipped")
            depot.terminer_execution_collecteur(id_run, status="skipped", error=motif)
        METRIQUES.enregistrer_run(source, "skipped", perf_counter() - debut)
        logger.info("Source ignorée : %s", motif, extra={"collector": source, "run_id": id_run})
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
            cache=CacheHttp(depot) if source in {"CISA KEV", "CERT-FR"} else None,
        )
    )
    exclusion = moteur_exclusion or ExclusionEngine(depot=depot, securite=depot.securite)
    debut = perf_counter()
    with depot.transaction():
        id_run = depot.demarrer_execution_collecteur(source)
    observes: int = 0
    nouveaux: int = 0
    lot: list[tuple[str, str, str]] = []
    synthese = source == "ransomware.live" and parametres.fin_synthese is not None
    noms: set[str] = set()
    snapshot = source in get_args(SOURCE_BULLETIN)
    taille_lot: int = 100
    statut: str = "success"
    erreur: str | None = None
    logger.info("Début de collecte", extra={"collector": source, "run_id": id_run})
    try:
        async with client:
            async for element in collecteur.collecter(client):
                if exclusion.est_element_exclu(element.external_id, element.payload):
                    logger.info(
                        "Élément exclu avant persistance",
                        extra={"collector": source, "run_id": id_run},
                    )
                    continue
                if synthese:
                    # No row, identifier, or name from this source goes to SQLite.
                    claim = analyser_revendication(element.payload)
                    if claim and not exclusion.est_element_exclu(
                        identifiant_incident(claim), element.payload
                    ):
                        nom = normaliser_nom(claim.victim)
                        if nom:
                            noms.add(nom)
                    continue
                observes += 1
                charge_propre = minimiser_charge_utile(element.payload)
                charge_utile: str = json.dumps(charge_propre, ensure_ascii=False, sort_keys=True)
                if snapshot:
                    Bulletin.model_validate_json(charge_utile)
                lot.append((source, element.external_id, charge_utile))
                if not snapshot and len(lot) >= taille_lot:
                    _, inseres = depot.inserer_elements_bruts(lot)
                    nouveaux += inseres
                    lot.clear()
            if synthese:
                observes = len(noms)
    except Exception as exc:  # noqa: BLE001 - une source en échec ne bloque pas les autres
        statut = "failed"
        erreur = type(exc).__name__
        if isinstance(exc, httpx.HTTPStatusError):
            erreur += f" HTTP {exc.response.status_code}"
        logger.error(
            "Échec de collecte : %s", erreur, extra={"collector": source, "run_id": id_run}
        )
    finally:
        if lot and not snapshot:
            _, inseres = depot.inserer_elements_bruts(lot)
            nouveaux += inseres
            lot.clear()
        with depot.transaction():
            if snapshot and statut == "success":
                # Ne remplacer la fenêtre qu’après validation de toutes les pages.
                nouveaux = depot.remplacer_bulletins(source, lot)
            if statut == "success" and client.cache:
                client.cache.valider()
            depot.terminer_execution_collecteur(
                id_run,
                status=statut,
                items_seen=observes,
                items_new=nouveaux,
                responses=len(client.statuts_http),
                error=erreur,
            )
        duree = perf_counter() - debut
        METRIQUES.enregistrer_run(source, statut, duree)
        METRIQUES.enregistrer_items(source, _type_source(source), nouveaux)
        for code in client.statuts_http:
            METRIQUES.enregistrer_http(source, code)
        for hote, etat in client.politique.etats_circuit().items():
            METRIQUES.definir_circuit(source, hote, etat)
    logger.info(
        "%s : %d éléments observés, %d nouveaux",
        statut,
        observes,
        nouveaux,
        extra={"collector": source, "run_id": id_run},
    )
    return ResultatExecution(
        source=source, status=statut, items_seen=observes, items_new=nouveaux, reason=erreur
    )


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
