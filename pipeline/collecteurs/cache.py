"""Cache conditionnel HTTP persistant dans la table SQLite ``lookup_cache``."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pipeline.stockage.depot import Depot


@dataclass(frozen=True)
class EntreeCacheHttp:
    """Corps de réponse en mémoire et validateurs HTTP associés."""

    content: bytes
    etag: str | None
    last_modified: str | None
    content_type: str


class CacheHttp:
    """Garde les corps en mémoire et persiste les validateurs HTTP."""

    def __init__(self, depot: Depot, namespace: str = "http-validators") -> None:
        """Configure le cache HTTP persistant et son espace de noms.

        Args:
            depot: Dépôt utilisé pour la persistance.
            namespace: Espace de noms isolant les entrées du cache.
        """
        self._depot = depot
        self._namespace = namespace
        self._pending: dict[str, EntreeCacheHttp] = {}

    def valider(self) -> None:
        """Persiste uniquement les validateurs après ingestion réussie des métadonnées."""
        for cle, entree in self._pending.items():
            document = {
                "etag": entree.etag,
                "last_modified": entree.last_modified,
                "content_type": entree.content_type,
            }
            self._depot.enregistrer_cache(self._namespace, cle, json.dumps(document))
        self._pending.clear()

    def obtenir(self, url: str) -> EntreeCacheHttp | None:
        """Charge une réponse en cache, ou ignore une entrée invalide.

        Args:
            url: URL cible associée à l'entrée recherchée.

        Returns:
            Entrée ``EntreeCacheHttp`` si valide, sinon ``None``.
        """
        if _cle_cache(url) in self._pending:
            return self._pending[_cle_cache(url)]
        valeur = self._depot.obtenir_cache(self._namespace, _cle_cache(url))
        if valeur is None:
            return None
        try:
            document: Any = json.loads(valeur)
            if not isinstance(document, dict):
                return None
            return EntreeCacheHttp(
                content=b"",
                etag=_option_str(document.get("etag")),
                last_modified=_option_str(document.get("last_modified")),
                content_type=str(document.get("content_type", "")),
            )
        except (KeyError, TypeError, ValueError, OSError):
            return None

    def enregistrer(
        self,
        url: str,
        content: bytes,
        *,
        etag: str | None,
        last_modified: str | None,
        content_type: str,
    ) -> None:
        """Enregistre une réponse 200 en mémoire.

        Args:
            url: URL de la ressource mise en cache.
            content: Corps binaire brut de la réponse HTTP.
            etag: En-tête ``ETag`` optionnel retourné par le serveur.
            last_modified: En-tête ``Last-Modified`` optionnel.
            content_type: Type MIME déclaré dans la réponse.
        """
        self._pending[_cle_cache(url)] = EntreeCacheHttp(content, etag, last_modified, content_type)


def _cle_cache(url: str) -> str:
    """Produit une clé stable sans conserver l'URL en clair dans la table de cache.

    Args:
        url: URL de la ressource distante.

    Returns:
        Clé de cache associée à l'URL.
    """
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def _option_str(valeur: Any) -> str | None:
    """Retourne une valeur uniquement lorsqu'elle est déjà de type chaîne.

    Args:
        valeur: Valeur d'entrée avant traitement.

    Returns:
        Chaîne optionnelle issue de la valeur en cache.
    """
    return valeur if isinstance(valeur, str) else None
