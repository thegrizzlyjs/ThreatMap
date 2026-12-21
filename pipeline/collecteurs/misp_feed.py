"""Connecteurs de manifest MISP, stockant uniquement date, source et lien."""

from __future__ import annotations

import re
from collections.abc import AsyncIterator, Mapping
from datetime import UTC, timedelta
from email.utils import format_datetime, parsedate_to_datetime
from typing import Any
from urllib.parse import quote

from pipeline.collecteurs._metadata import metadonnees_publiques, objet_mapping
from pipeline.collecteurs.base import Collecteur, ElementCollecte
from pipeline.collecteurs.http import ClientHttpAsync

URL_CIRCL = "https://www.circl.lu/doc/misp/feed-osint/"
URL_CERT_FR = "https://misp.cert.ssi.gouv.fr/feed-misp/"
_IDENTIFIANT_MANIFEST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")


class CollecteurMispFeed(Collecteur):
    """Lit un manifest et ses événements, sans persister le contenu des événements."""

    nom_source: str
    base_url: str

    async def collecter(self, client_http: ClientHttpAsync) -> AsyncIterator[ElementCollecte]:
        """Parcourt le manifest MISP et émet uniquement les métadonnées des événements.

        Args:
            client_http: Client HTTP asynchrone configuré pour le flux MISP.

        Yields:
            Éléments collectés limités aux métadonnées publiques des événements.
        """
        manifest_url = f"{self.base_url}manifest.json"
        headers = _entetes_manifest(client_http, manifest_url)
        manifest = (await client_http.recuperer(manifest_url, headers=headers)).json()
        identifiers = _identifiants_manifest(manifest)
        for token in identifiers:
            event_url = f"{self.base_url}{quote(token, safe='-_')}.json"
            document = objet_mapping(
                (
                    await client_http.recuperer(
                        event_url,
                        headers={"Accept": "application/json", "Cache-Control": "no-store"},
                    )
                ).json()
            )
            event = objet_mapping(document.get("Event")) if document is not None else None
            if event is None:
                event = document
            if event is None:
                continue
            event_id = event.get("id")
            identifiant = (
                event_id.strip()
                if isinstance(event_id, str) and _IDENTIFIANT_MANIFEST.fullmatch(event_id)
                else token
            )
            yield ElementCollecte(
                external_id=identifiant,
                payload=metadonnees_publiques(
                    identifiant, event.get("date"), self.nom_source, event_url
                ),
            )


class CollecteurMispCircl(CollecteurMispFeed):
    """Flux public CIRCL OSINT."""

    nom_source = "MISP CIRCL OSINT"
    base_url = URL_CIRCL
    cadence_minimale_secondes = 1800


class CollecteurMispCertFr(CollecteurMispFeed):
    """Flux MISP TLP:CLEAR du CERT-FR (à valider avant activation)."""

    nom_source = "MISP CERT-FR TLP:CLEAR"
    base_url = URL_CERT_FR
    cadence_minimale_secondes = 1800


def _entetes_manifest(client: ClientHttpAsync, url: str) -> dict[str, str]:
    """Revalide le manifest avec une marge de 24 heures sur Last-Modified.

    Args:
        client: Client HTTP chargé de la requête.
        url: URL de la ressource distante.

    Returns:
        En-têtes HTTP pour la lecture du manifeste.
    """
    headers = {"Accept": "application/json"}
    cache = client.cache
    entry = cache.obtenir(url) if cache is not None else None
    if entry is not None and entry.last_modified is not None:
        try:
            date_modification = parsedate_to_datetime(entry.last_modified)
            if date_modification.tzinfo is None:
                date_modification = date_modification.replace(tzinfo=UTC)
            headers["If-Modified-Since"] = format_datetime(
                date_modification - timedelta(days=1), usegmt=True
            )
        except (TypeError, ValueError, OverflowError):
            # Ignore une date Last-Modified invalide pour relancer un téléchargement complet.
            pass
    return headers


def _identifiants_manifest(document: object) -> list[str]:
    """Extrait des noms de fichiers sûrs des variantes usuelles de manifest MISP.

    Args:
        document: Document reçu de la source.

    Returns:
        Identifiants des événements retenus.
    """
    candidates: list[object] = []
    if isinstance(document, list):
        candidates.extend(document)
    else:
        mapping = objet_mapping(document)
        if mapping is None:
            return []
        for key in ("files", "events", "manifest"):
            value = mapping.get(key)
            if isinstance(value, list):
                candidates.extend(value)
                break
            if isinstance(value, Mapping):
                candidates.extend(value.keys())
                break
        else:
            candidates.extend(mapping.keys())

    identifiers: list[str] = []
    for candidate in candidates:
        if isinstance(candidate, Mapping):
            item: Mapping[str, Any] | None = objet_mapping(candidate)
            candidate = item.get("uuid", item.get("id")) if item is not None else None
        if not isinstance(candidate, str):
            continue
        token = candidate.removesuffix(".json")
        if _IDENTIFIANT_MANIFEST.fullmatch(token) and token not in identifiers:
            identifiers.append(token)
    return identifiers
