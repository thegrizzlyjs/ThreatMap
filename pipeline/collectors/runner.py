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
from pipeline.collectors.base import Collector

# Client HTTP de collecte et ses réponses
from pipeline.collectors.http import FetchedResponse, Fetcher

# Fonctions de vérification du statut des sources
from pipeline.sources import is_source_enabled, load_source_statuses

# Accès à la base de données SQLite
from pipeline.storage import Repository

# Logger du module runner
logger: logging.Logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RunResult:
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


def run_collector(
    collector: Collector,
    repo: Repository,
    *,
    transport: httpx.BaseTransport | None = None,
    fetcher: Fetcher | None = None,
) -> RunResult:
    """Exécute un collecteur si sa source est validée ; ne lève jamais d'exception.

    Les éléments sont enregistrés au fur et à mesure : une erreur en cours de collecte
    n'efface pas ce qui a déjà été stocké, et la collecte suivante reprend sans doublon.
    """
    # Récupère la configuration du collecteur
    settings = collector.settings
    # Récupère le nom de la source
    source: str = collector.source_name
    # Charge la table des statuts de sources
    statuses = load_source_statuses(settings.sources_file)
    # Vérifie si la source est validée et activée
    enabled, reason = is_source_enabled(source, statuses, settings.disabled_sources)
    # Si la source est activée, vérifie sa configuration spécifique
    if enabled:
        # Contrôle la présence des prérequis (ex: clé d'API)
        problem: str | None = collector.check_configuration()
        # Désactive la source si un prérequis manque
        if problem:
            enabled, reason = False, problem
    # Ignore la collecte si la source est désactivée
    if not enabled:
        # Journalise l'ignorance de la source
        logger.info("Source %s ignorée : %s", source, reason)
        # Démarre une entrée de run avec le statut 'skipped'
        run_id: int = repo.start_collector_run(source, status="skipped")
        # Clôture l'entrée de run avec la raison
        repo.finish_collector_run(run_id, status="skipped", error=reason)
        # Valide la transaction en base
        repo.commit()
        # Retourne le résultat marqué comme ignoré
        return RunResult(source=source, status="skipped", reason=reason)

    # Instancie le fetcher HTTP s'il n'est pas fourni
    fetcher = fetcher or Fetcher(
        user_agent=settings.user_agent,
        delay=settings.request_delay,
        max_retries=settings.max_retries,
        timeout=settings.timeout,
        transport=transport,
    )
    # Démarre l'exécution dans le repository
    run_id = repo.start_collector_run(source)
    # Enregistre le début du run en base
    repo.commit()
    # Initialise les compteurs d'éléments
    seen: int = 0
    new: int = 0
    # Statut et message d'erreur initiaux
    status: str = "success"
    error: str | None = None
    # Journalise le début de la collecte
    logger.info("Collecte %s : début", source)
    try:
        # Exécute la collecte dans le contexte du client HTTP
        with fetcher:
            # Parcourt chaque élément retourné par le collecteur
            for item in collector.collect(fetcher):
                # Incrémente le compteur d'éléments vus
                seen += 1
                # Sérialise la charge utile en JSON UTF-8
                payload: str = json.dumps(item.payload, ensure_ascii=False, sort_keys=True)
                # Tente l'insertion de l'élément brut dans la base
                _, created = repo.insert_raw_item(
                    source=source, external_id=item.external_id, payload=payload
                )
                # Incrémente le compteur de nouveaux éléments si inséré
                new += int(created)
                # Effectue un commit intermédiaire tous les 100 éléments
                if seen % 100 == 0:
                    repo.commit()
    except Exception as exc:  # noqa: BLE001 - une source en échec ne bloque pas les autres
        # Enregistre le statut d'échec et la description de l'erreur
        status = "failed"
        error = f"{type(exc).__name__}: {exc}"
        # Journalise l'échec de la collecte
        logger.error("Collecte %s : échec (%s)", source, error)
    finally:
        # Archive les réponses HTTP brutes sur disque
        _archive_responses(settings.raw_dir, source, fetcher.responses)
        # Met à jour l'entrée de run avec les métriques finales
        repo.finish_collector_run(
            run_id, status=status, items_seen=seen, items_new=new,
            responses=len(fetcher.responses), error=error,
        )
        # Valide définitivement la transaction
        repo.commit()
    # Journalise la fin de la collecte avec les totaux
    logger.info("Collecte %s : %s, %d éléments dont %d nouveaux", source, status, seen, new)
    # Retourne le compte-rendu complet du run
    return RunResult(source=source, status=status, items_seen=seen, items_new=new, reason=error)


def _archive_responses(raw_dir: Path, source: str, responses: list[FetchedResponse]) -> None:
    """Archive localement chaque réponse brute sous son empreinte (jamais publiée)."""
    # Si aucune réponse n'a été reçue, ne rien faire
    if not responses:
        return
    # Construit le chemin du dossier d'archivage daté
    folder: Path = raw_dir / _slug(source) / datetime.now(UTC).strftime("%Y-%m-%d")
    # Crée l'arborescence de dossiers si nécessaire
    folder.mkdir(parents=True, exist_ok=True)
    # Écrit chaque réponse sous son fichier SHA-256
    for response in responses:
        # Définit le chemin du fichier brut
        path: Path = folder / f"{response.sha256}.raw"
        # N'écrit le fichier que s'il n'existe pas déjà
        if not path.exists():
            # Écrit le contenu binaire sur le disque
            path.write_bytes(response.content)


def _slug(name: str) -> str:
    """Transforme un nom de source en identifiant compatible avec un chemin de fichier."""
    # Remplace tous les caractères non alphanumériques par des tirets
    return "".join(char if char.isalnum() else "-" for char in name.lower()).strip("-")
