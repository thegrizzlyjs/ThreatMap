"""Collecteur CERT-FR (flux RSS publics des alertes et avis).

Licence Ouverte 2.0 : attribution « Source : CERT-FR (ANSSI) » avec lien vers l'original.
On ne conserve que le titre, le lien, la date et un **court extrait** : jamais l'article entier.
"""

# Décodage des entités HTML dans les flux RSS
import html

# Expressions régulières pour extraire les identifiants CVE
import re

# Types pour les itérables et flux de données
from collections.abc import Iterable

# Manipulation des dates calendaires
from datetime import date

# Structure de temps pour parser les dates de flux RSS
from time import struct_time

# Type Any pour les charges utiles génériques
from typing import Any

# Bibliothèque de parsing de flux RSS/Atom
import feedparser  # type: ignore[import-untyped]

# Gestion des erreurs de validation Pydantic
from pydantic import ValidationError

# Classes de base pour les collecteurs
from pipeline.collectors.base import CollectedItem, Collector

# Client HTTP de collecte
from pipeline.collectors.http import Fetcher

# Modèle d'avis de sécurité
from pipeline.models import Advisory

# Nom de la source dans SOURCES.md
SOURCE_NAME: str = "CERT-FR"
# URLs des flux RSS par type d'alerte ou avis
FEEDS: dict[str, str] = {
    "alerte": "https://www.cert.ssi.gouv.fr/alerte/feed/",
    "avis": "https://www.cert.ssi.gouv.fr/avis/feed/",
}
# Domaines autorisés pour la validation des liens CERT-FR
ALLOWED_HOSTS: tuple[str, ...] = (
    "https://www.cert.ssi.gouv.fr/",
    "https://cert.ssi.gouv.fr/",
    "https://www.cert.cyber.gouv.fr/",
    "https://cert.cyber.gouv.fr/",
)
# Longueur maximale d'un extrait de résumé
EXCERPT_LENGTH: int = 280
# Expression régulière de détection des identifiants CVE
CVE_PATTERN: re.Pattern[str] = re.compile(r"\bCVE-\d{4}-\d{4,}\b")


class CertFrCollector(Collector):
    """Collecteur interrogeant les flux RSS officiels du CERT-FR (ANSSI)."""

    # Identifiant officiel de la source
    source_name: str = SOURCE_NAME

    def collect(self, fetcher: Fetcher) -> Iterable[CollectedItem]:
        """Récupère et extrait les publications récentes du CERT-FR."""
        # Parcourt les flux d'alertes et d'avis
        for kind, url in FEEDS.items():
            # Télécharge le flux RSS via le fetcher HTTP
            response = fetcher.get(url, headers={"Accept": "application/rss+xml"})
            # Parse le contenu XML du flux
            for payload in parse_feed(response.content, kind):
                # Émet chaque élément collecté avec l'URL en identifiant unique
                yield CollectedItem(external_id=payload["url"], payload=payload)


def parse_feed(content: bytes, kind: str) -> list[dict[str, Any]]:
    """Parse le flux XML/RSS et retourne les éléments nettoyés et validés."""
    # Décode et parse le flux RSS
    feed = feedparser.parse(content)
    # Lève une exception si le flux est malformé et sans entrées
    if feed.get("bozo") and not feed.get("entries"):
        raise ValueError("Flux CERT-FR illisible")
    # Liste des éléments extraits
    items: list[dict[str, Any]] = []
    # Parcourt les entrées du flux RSS
    for entry in feed.get("entries", []):
        # Récupère l'URL de l'entrée
        link: str = str(entry.get("link") or "")
        # Récupère la date de publication parsée
        published = entry.get("published_parsed") or entry.get("updated_parsed")
        # Nettoie le titre de l'entrée
        title: str = clean_text(str(entry.get("title") or ""))
        # Ignore les entrées sans date valide
        if not isinstance(published, struct_time):
            continue
        # Ignore les liens non officiels ou les titres vides
        if not link.startswith(ALLOWED_HOSTS) or not title:
            continue
        # Nettoie la description résumée
        description: str = clean_text(str(entry.get("summary") or ""))
        # Ajoute l'élément formaté à la liste
        items.append(
            {
                # Type de publication (alerte ou avis)
                "kind": kind,
                # Titre tronqué à 300 caractères
                "title": title[:300],
                # URL du document original
                "url": link,
                # Date de publication au format ISO
                "published_at": date(*published[:3]).isoformat(),
                # Extrait court du résumé
                "excerpt": excerpt(description),
                # Liste ordonnée et dédoublonnée des CVE mentionnés
                "cves": sorted(set(CVE_PATTERN.findall(f"{title} {description}"))),
            }
        )
    # Retourne la liste des éléments extraits
    return items


def clean_text(value: str) -> str:
    """Nettoie les balises HTML et espaces superflus d'une chaîne."""
    # Décode le HTML et supprime les balises
    text: str = html.unescape(re.sub(r"<[^>]+>", " ", value))
    # Nettoie les crochets échappés
    text = text.replace("\\[", "[").replace("\\]", "]")
    # Réduit les espaces consécutifs à un seul
    return re.sub(r"\s+", " ", text).strip()


def excerpt(text: str, length: int = EXCERPT_LENGTH) -> str:
    """Tronque proprement un texte à la limite donnée sans couper les mots."""
    # Retourne le texte complet s'il ne dépasse pas la limite
    if len(text) <= length:
        return text
    # Coupe avant le mot qui dépasse la limite
    cut: str = text[: length - 1].rsplit(" ", 1)[0]
    # Ajoute des points de suspension
    return cut.rstrip(" ,;:.") + "…"


def to_advisory(payload: dict[str, Any]) -> Advisory | None:
    """Valide et convertit un dictionnaire en modèle Advisory."""
    try:
        # Tente la validation Pydantic en ajoutant le nom de source
        return Advisory.model_validate({**payload, "source_name": SOURCE_NAME})
    except ValidationError:
        # Retourne None en cas d'erreur de validation
        return None
