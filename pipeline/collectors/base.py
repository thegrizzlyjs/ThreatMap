"""Interface commune des collecteurs.

Le contenu collecté est **non fiable** : il est stocké comme donnée, jamais interprété.
"""

from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from pipeline.collectors.http import Fetcher
from pipeline.config import Settings


@dataclass(frozen=True)
class CollectedItem:
    """Un élément d'une source (par exemple une revendication) avec un identifiant stable."""

    external_id: str
    payload: dict[str, Any]


class Collector(ABC):
    #: Nom exact de la source dans ``SOURCES.md``.
    source_name: str

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def check_configuration(self) -> str | None:
        """Renvoie un motif si le collecteur ne peut pas s'exécuter (par exemple clé absente)."""
        return None

    @abstractmethod
    def collect(self, fetcher: Fetcher) -> Iterable[CollectedItem]:
        """Interroge la source via ``fetcher`` et renvoie les éléments utiles."""
