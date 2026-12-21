"""Connecteurs EUVD et CERT-EU limités aux métadonnées publiques."""

from __future__ import annotations

import re
from collections.abc import AsyncIterator, Mapping
from typing import Any
from urllib.parse import urlencode, urlsplit

import feedparser  # type: ignore[import-untyped]

from pipeline.collecteurs._metadata import metadonnees_publiques, objet_mapping
from pipeline.collecteurs.base import Collecteur, ElementCollecte
from pipeline.collecteurs.http import ClientHttpAsync

URL_EUVD = "https://euvdservices.enisa.europa.eu"
URL_CERT_EU_RSS = "https://cert.europa.eu/publications/security-advisories-rss"
NOM_EUVD = "EUVD ENISA"
NOM_CERT_EU = "CERT-EU Advisories"
_EUVD_ID = re.compile(r"^EUVD-[0-9]{4}-[0-9]+$", re.IGNORECASE)


class CollecteurEuvd(Collecteur):
    """Parcourt l'API EUVD et ne conserve que l'identifiant, la date et l'URL."""

    nom_source = NOM_EUVD
    cadence_minimale_secondes = 3600

    async def collecter(self, client_http: ClientHttpAsync) -> AsyncIterator[ElementCollecte]:
        """Parcourt les résultats paginés EUVD et émet leurs métadonnées publiques.

        Args:
            client_http: Client HTTP asynchrone gérant cadence, retries et cache.

        Yields:
            Éléments collectés limités à l'identifiant EUVD, la date et le lien.
        """
        page = 0
        size = 100
        while True:
            url = f"{URL_EUVD}/api/search?{urlencode({'page': page, 'size': size})}"
            document = (
                await client_http.recuperer(
                    url, headers={"Accept": "application/json", "Cache-Control": "no-store"}
                )
            ).json()
            entries = _lignes_euvd(document)
            for entry in entries:
                identifier = _premier_texte(entry, ("enisaId", "euvdId", "id"))
                if identifier is None or _EUVD_ID.fullmatch(identifier) is None:
                    continue
                link = f"{URL_EUVD}/api/enisaid?{urlencode({'id': identifier})}"
                yield ElementCollecte(
                    external_id=identifier,
                    payload=metadonnees_publiques(
                        identifier,
                        _premier_texte(entry, ("published", "publishedDate", "date")),
                        self.nom_source,
                        link,
                    ),
                )
            if len(entries) < size:
                break
            page += 1


class CollecteurCertEu(Collecteur):
    """Lit le flux RSS CERT-EU en ignorant titres et descriptions libres."""

    nom_source = NOM_CERT_EU
    cadence_minimale_secondes = 3600

    async def collecter(self, client_http: ClientHttpAsync) -> AsyncIterator[ElementCollecte]:
        """Émet les identifiants, dates et liens des avis du flux CERT-EU.

        Args:
            client_http: Client HTTP asynchrone utilisé pour récupérer le flux RSS.

        Yields:
            Éléments collectés pour chaque avis CERT-EU valide.
        """
        response = await client_http.recuperer(
            URL_CERT_EU_RSS,
            headers={
                "Accept": "application/rss+xml, application/atom+xml",
                "Cache-Control": "no-store",
            },
        )
        parsed = feedparser.parse(response.content)
        entries: list[Any] = parsed.get("entries", [])
        for index, value in enumerate(entries):
            entry = objet_mapping(value)
            if entry is None:
                continue
            link = entry.get("link")
            if not isinstance(link, str) or not _lien_cert_eu(link):
                continue
            identifier = entry.get("id")
            if not isinstance(identifier, str) or not identifier.strip():
                identifier = link
            publication = entry.get("published")
            if not isinstance(publication, str) or not publication:
                publication = entry.get("updated")
            yield ElementCollecte(
                external_id=identifier,
                payload=metadonnees_publiques(
                    f"cert-eu-{index}-{identifier[:64]}",
                    publication,
                    self.nom_source,
                    link,
                ),
            )


def _lignes_euvd(document: object) -> list[Mapping[str, Any]]:
    """Normalise les variantes usuelles de la liste de résultats EUVD.

    Args:
        document: Document reçu de la source.

    Returns:
        Objets EUVD extraits de la réponse.
    """
    if isinstance(document, list):
        values: object = document
    else:
        mapping = objet_mapping(document)
        if mapping is None:
            return []
        values = next(
            (
                mapping[key]
                for key in ("items", "results", "content", "data", "vulnerabilities")
                if key in mapping
            ),
            [],
        )
    if not isinstance(values, list):
        return []
    return [entry for value in values if (entry := objet_mapping(value)) is not None]


def _premier_texte(mapping: Mapping[str, Any], keys: tuple[str, ...]) -> str | None:
    """Retourne la première valeur textuelle non vide parmi les clés indiquées.

    Args:
        mapping: Champs fournis par la source.
        keys: Clés à examiner par ordre de priorité.

    Returns:
        Texte retenu ou None si aucune clé ne convient.
    """
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _lien_cert_eu(value: str) -> bool:
    """Vérifie qu'un lien HTTPS pointe exactement vers le domaine officiel CERT-EU.

    Args:
        value: Valeur brute à examiner.

    Returns:
        True pour une URL HTTPS du domaine autorisé.
    """
    parsed = urlsplit(value)
    return parsed.scheme == "https" and parsed.hostname == "cert.europa.eu"
