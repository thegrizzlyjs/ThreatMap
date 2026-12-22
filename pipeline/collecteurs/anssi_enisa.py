"""Connecteurs EUVD et CERT-EU limités aux métadonnées publiques."""

from __future__ import annotations

import re
from collections.abc import AsyncIterator, Mapping
from datetime import datetime
from typing import Any
from urllib.parse import urlencode

import feedparser  # type: ignore[import-untyped]

from pipeline.collecteurs._metadata import date_publique, metadonnees_publiques, objet_mapping
from pipeline.collecteurs.base import Collecteur, ElementCollecte
from pipeline.collecteurs.http import ClientHttpAsync

URL_EUVD = "https://euvdservices.enisa.europa.eu"
URL_CERT_EU_RSS = "https://cert.europa.eu/publications/security-advisories-rss"
NOM_EUVD = "EUVD ENISA"
NOM_CERT_EU = "CERT-EU Advisories"
_EUVD_ID = re.compile(r"^EUVD-[0-9]{4}-[0-9]+$", re.IGNORECASE)


class CollecteurEuvd(Collecteur):
    """Consulte la première page EUVD et ne conserve que l'identifiant, la date et l'URL."""

    nom_source = NOM_EUVD
    cadence_minimale_secondes = 3600

    async def collecter(self, client_http: ClientHttpAsync) -> AsyncIterator[ElementCollecte]:
        """Consulte les résultats récents EUVD et émet leurs métadonnées publiques.

        Args:
            client_http: Client HTTP asynchrone gérant cadence, retries et cache.

        Yields:
            Éléments collectés limités à l'identifiant EUVD, la date et le lien.
        """
        url = f"{URL_EUVD}/api/search?{urlencode({'page': 0, 'size': 100})}"
        document = (
            await client_http.recuperer(
                url, headers={"Accept": "application/json", "Cache-Control": "no-store"}
            )
        ).json()
        entries = _lignes_euvd(document)
        if not entries:
            raise ValueError("Page EUVD vide ou inconnue")
        emitted = False
        for entry in entries[:100]:
            identifier = _premier_texte(entry, ("enisaId", "euvdId", "id"))
            if not identifier or not _EUVD_ID.fullmatch(identifier):
                continue
            identifier = identifier.upper()
            stamp = _premier_texte(entry, ("datePublished", "published", "publishedDate", "date"))
            day: str | None
            try:
                day = datetime.strptime(stamp or "", "%b %d, %Y, %I:%M:%S %p").date().isoformat()
            except ValueError:
                day = date_publique(stamp)
            if day is None:
                continue
            payload = metadonnees_publiques(
                identifier,
                day,
                self.nom_source,
                f"https://euvd.enisa.europa.eu/vulnerability/{identifier}",
            )
            aliases = entry.get("aliases")
            if isinstance(aliases, str):
                cves = sorted(set(re.findall(r"\bCVE-[0-9]{4}-[0-9]{4,10}\b", aliases)))[:10]
                if cves:
                    payload["cves"] = cves
            emitted = True
            yield ElementCollecte(external_id=identifier, payload=payload)
        if not emitted:
            raise ValueError("Aucune référence EUVD valide")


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
        emitted = False
        for value in entries[:100]:
            entry = objet_mapping(value)
            if not entry:
                continue
            match = re.fullmatch(
                r"https://(?:www\.)?cert\.europa\.eu/publications/security-advisories/([0-9]{4}-[0-9]{3,5})/?",
                str(entry.get("link")),
            )
            day = date_publique(entry.get("published") or entry.get("updated"))
            if not match or not day:
                continue
            identifier = "CERT-EU-" + match[1]
            emitted = True
            yield ElementCollecte(
                external_id=identifier,
                payload=metadonnees_publiques(identifier, day, self.nom_source, match[0]),
            )
        if not emitted:
            raise ValueError("Aucun avis CERT-EU valide")


def _lignes_euvd(document: object) -> list[Mapping[str, Any]]:
    """Normalise les variantes usuelles de la liste de résultats EUVD."""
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
    """Retourne la première valeur textuelle non vide parmi les clés indiquées."""
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None
