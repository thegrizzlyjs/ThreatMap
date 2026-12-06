"""Helpers de normalisation vers une liste fermée de métadonnées publiques."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, date, datetime
from email.utils import parsedate_to_datetime
from typing import Any


def objet_mapping(value: object) -> Mapping[str, Any] | None:
    """Retourne les objets JSON structurés sans interpréter leur contenu libre.

    Args:
        value: Objet Python arbitraire issu d'un décodage JSON ou d'un parseur.

    Returns:
        Le mapping validé si ses clés sont toutes des chaînes, sinon ``None``.
    """
    if isinstance(value, Mapping) and all(isinstance(key, str) for key in value):
        return value
    return None


def date_publique(value: object) -> str | None:
    """Convertit une date reconnue en ISO-8601, en ignorant les valeurs arbitraires.

    Args:
        value: Valeur textuelle représentant une date ISO ou RFC 2822.

    Returns:
        Date normalisée au format ``AAAA-MM-JJ``, ou ``None`` si non reconnue.
    """
    if not isinstance(value, str) or not value.strip():
        return None
    candidate = value.strip()
    try:
        parsed = datetime.fromisoformat(candidate.replace("Z", "+00:00"))
        return parsed.date().isoformat()
    except ValueError:
        try:
            parsed_date = date.fromisoformat(candidate)
            return parsed_date.isoformat()
        except ValueError:
            try:
                parsed_mail_date = parsedate_to_datetime(candidate)
            except (TypeError, ValueError, OverflowError):
                return None
            if parsed_mail_date.tzinfo is None:
                parsed_mail_date = parsed_mail_date.replace(tzinfo=UTC)
            return parsed_mail_date.date().isoformat()


def metadonnees_publiques(
    identifiant: str, publication: object, source: str, lien: str
) -> dict[str, Any]:
    """Construit un payload limité à l'identifiant, la date, la source et le lien.

    Args:
        identifiant: Identifiant externe stable de la publication.
        publication: Date brute éventuelle à normaliser.
        source: Nom officiel de la source.
        lien: URL publique de référence.

    Returns:
        Dictionnaire minimal contenant uniquement les métadonnées publiques autorisées.
    """
    payload: dict[str, Any] = {"id": identifiant, "source": source, "url": lien}
    normalized_date = date_publique(publication)
    if normalized_date is not None:
        payload["published_at"] = normalized_date
    return payload
