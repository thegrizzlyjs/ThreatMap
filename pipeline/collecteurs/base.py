"""Interface commune des collecteurs.

Le contenu collecté est **non fiable** : il est stocké comme donnée, jamais interprété.
"""

# Classe de base abstraite et décorateur pour définir des méthodes obligatoires
from abc import ABC, abstractmethod

# Type Iterable pour les séquences et générateurs
from collections.abc import AsyncIterator

# Décorateur dataclass pour simplifier la définition de classes de données
from dataclasses import dataclass

# Type Any pour des charges utiles génériques
from typing import Any

# Client HTTP utilisé pour effectuer les requêtes de collecte
from pipeline.collecteurs.http import ClientHttpAsync

# Configuration générale de l'application
from pipeline.configuration import Parametres


@dataclass(frozen=True)
class ElementCollecte:
    """Un élément d'une source (par exemple une revendication) avec un identifiant stable."""

    # Identifiant unique de l'élément au sein de sa source
    external_id: str
    # Dictionnaire contenant les données brutes extraites
    payload: dict[str, Any]


class Collecteur(ABC):
    """Classe de base abstraite pour tous les collecteurs de données."""

    # Nom exact de la source dans SOURCES.md
    nom_source: str
    # Intervalle minimal entre deux cycles (0 désactive la régulation temporelle)
    cadence_minimale_secondes: int = 0

    def __init__(self, parametres: Parametres) -> None:
        """Initialise le collecteur avec les paramètres de configuration.

        Args:
            parametres: Paramètres globaux du pipeline.
        """
        self.parametres: Parametres = parametres

    def verifier_configuration(self) -> str | None:
        """Renvoie un motif si le collecteur ne peut pas s'exécuter (par exemple clé absente).

        Returns:
            Message expliquant le blocage de configuration, ou ``None`` si prêt.
        """
        return None

    @abstractmethod
    def collecter(self, client_http: ClientHttpAsync) -> AsyncIterator[ElementCollecte]:
        """Interroge la source de façon asynchrone et renvoie les éléments utiles.

        Args:
            client_http: Client HTTP asynchrone à utiliser pour les requêtes.

        Yields:
            Éléments collectés normalisés sous forme d'``ElementCollecte``.
        """
