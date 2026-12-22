"""Comptages publics MISP par date, sans téléchargement des événements."""

import re
from collections import Counter
from collections.abc import AsyncIterator
from datetime import date

from pipeline.collecteurs._metadata import objet_mapping
from pipeline.collecteurs.base import Collecteur, ElementCollecte
from pipeline.collecteurs.http import ClientHttpAsync

URL_CIRCL = "https://www.circl.lu/doc/misp/feed-osint/"
URL_CERT_FR = "https://misp.cert.ssi.gouv.fr/feed-misp/"
_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", re.I)
_PUBLIC = {"tlp:clear", "tlp:white", "pap:clear", "pap:white"}


def _public(tags: object) -> bool:
    """Refuse les marquages absents, contradictoires ou inconnus."""
    if not isinstance(tags, list):
        return False
    clear = False
    for tag in tags:
        if not isinstance(tag, dict) or not isinstance(tag.get("name"), str):
            return False
        name = tag["name"].strip().casefold()
        if name.startswith(("tlp", "pap")) and name not in _PUBLIC:
            return False
        clear |= name in {"tlp:clear", "tlp:white"}
    return clear


class CollecteurMispFeed(Collecteur):
    """Réduit le manifeste aux statistiques autorisées avant toute persistance."""

    nom_source: str
    base_url: str
    cadence_minimale_secondes = 1800

    async def collecter(self, client_http: ClientHttpAsync) -> AsyncIterator[ElementCollecte]:
        """Compte les fiches publiques par jour dans un seul manifeste.

        Args:
            client_http: Client HTTP du collecteur.

        Yields:
            Un total par date, sans identifiant ni attribut d'événement.
        """
        response = await client_http.recuperer(
            self.base_url + "manifest.json",
            headers={"Accept": "application/json", "Cache-Control": "no-store"},
        )
        manifest = objet_mapping(response.json())
        if manifest is None or (manifest and not any(_UUID.fullmatch(k) for k in manifest)):
            raise ValueError("Format du manifeste MISP inconnu")
        counts: Counter[str] = Counter()
        for key, raw in manifest.items():
            entry = objet_mapping(raw)
            if not _UUID.fullmatch(key) or not entry or not _public(entry.get("Tag")):
                continue
            if str(entry.get("distribution", "3")) != "3":
                continue
            try:
                day = date.fromisoformat(str(entry.get("date"))).isoformat()
            except ValueError:
                continue
            counts[day] += 1
        for day, count in sorted(counts.items(), reverse=True):
            yield ElementCollecte(
                external_id=day,
                payload={
                    "id": day,
                    "published_at": day,
                    "count": count,
                    "source": self.nom_source,
                    "url": self.base_url,
                },
            )


class CollecteurMispCircl(CollecteurMispFeed):
    """Statistiques publiques CIRCL OSINT."""

    nom_source = "MISP CIRCL OSINT"
    base_url = URL_CIRCL


class CollecteurMispCertFr(CollecteurMispFeed):
    """Statistiques publiques du CERT-FR."""

    nom_source = "MISP CERT-FR TLP:CLEAR"
    base_url = URL_CERT_FR
