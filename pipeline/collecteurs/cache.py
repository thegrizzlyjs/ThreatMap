"""Cache conditionnel HTTP persistant dans la table SQLite ``lookup_cache``."""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pipeline.stockage.depot import Depot


@dataclass(frozen=True)
class EntreeCacheHttp:
    """Corps de réponse compressé et validateurs HTTP associés."""

    content: bytes
    etag: str | None
    last_modified: str | None
    content_type: str


class CacheHttp:
    """Persiste les réponses utiles à une revalidation conditionnelle."""

    def __init__(self, depot: Depot, namespace: str = "http") -> None:
        """Configure le cache HTTP persistant et son espace de noms."""
        self._depot = depot
        self._namespace = namespace

    def obtenir(self, url: str) -> EntreeCacheHttp | None:
        """Charge et décompresse une réponse en cache, ou ignore une entrée invalide.

        Args:
            url: URL cible associée à l'entrée recherchée.

        Returns:
            Entrée ``EntreeCacheHttp`` décompressée si valide, sinon ``None``.
        """
        valeur = self._depot.obtenir_cache(self._namespace, _cle_cache(url))
        if valeur is None:
            return None
        try:
            document: Any = json.loads(valeur)
            if not isinstance(document, dict):
                return None
            corps = base64.b64decode(document["body"], validate=True)
            return EntreeCacheHttp(
                content=gzip.decompress(corps),
                etag=_option_str(document.get("etag")),
                last_modified=_option_str(document.get("last_modified")),
                content_type=str(document.get("content_type", "")),
            )
        except (KeyError, TypeError, ValueError, gzip.BadGzipFile, OSError):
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
        """Enregistre une réponse 200 après compression gzip.

        Args:
            url: URL de la ressource mise en cache.
            content: Corps binaire brut de la réponse HTTP.
            etag: En-tête ``ETag`` optionnel retourné par le serveur.
            last_modified: En-tête ``Last-Modified`` optionnel.
            content_type: Type MIME déclaré dans la réponse.
        """
        document = {
            "body": base64.b64encode(gzip.compress(content, mtime=0)).decode("ascii"),
            "etag": etag,
            "last_modified": last_modified,
            "content_type": content_type,
        }
        self._depot.enregistrer_cache(
            self._namespace,
            _cle_cache(url),
            json.dumps(document, sort_keys=True, separators=(",", ":")),
        )


def _cle_cache(url: str) -> str:
    """Produit une clé stable sans conserver l'URL en clair dans la table de cache."""
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def _option_str(valeur: Any) -> str | None:
    """Retourne une valeur uniquement lorsqu'elle est déjà de type chaîne."""
    return valeur if isinstance(valeur, str) else None
