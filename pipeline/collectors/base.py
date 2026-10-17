"""Interface commune des collecteurs.

Le contenu collecté est **non fiable** : il est stocké comme donnée, jamais interprété.
"""

# Classe de base abstraite et décorateur pour définir des méthodes obligatoires
from abc import ABC, abstractmethod

# Type Iterable pour les séquences et générateurs
from collections.abc import Iterable

# Décorateur dataclass pour simplifier la définition de classes de données
from dataclasses import dataclass

# Type Any pour des charges utiles génériques
from typing import Any

# Client HTTP utilisé pour effectuer les requêtes de collecte
from pipeline.collectors.http import Fetcher

# Configuration générale de l'application
from pipeline.config import Settings


@dataclass(frozen=True)
class CollectedItem:
    """Un élément d'une source (par exemple une revendication) avec un identifiant stable."""

    # Identifiant unique de l'élément au sein de sa source
    external_id: str
    # Dictionnaire contenant les données brutes extraites
    payload: dict[str, Any]


class Collector(ABC):
    """Classe de base abstraite pour tous les collecteurs de données."""

    # Nom exact de la source dans SOURCES.md
    source_name: str

    def __init__(self, settings: Settings) -> None:
        """Initialise le collecteur avec les paramètres de configuration."""
        # Enregistre la configuration dans l'instance
        self.settings: Settings = settings

    def check_configuration(self) -> str | None:
        """Renvoie un motif si le collecteur ne peut pas s'exécuter (par exemple clé absente)."""
        # Par défaut, aucune configuration spécifique requise
        return None

    @abstractmethod
    def collect(self, fetcher: Fetcher) -> Iterable[CollectedItem]:
        """Interroge la source via ``fetcher`` et renvoie les éléments utiles."""
