"""Collecteur CERT-FR (flux RSS publics des alertes et avis).

Licence Ouverte 2.0 : attribution « Source : CERT-FR (ANSSI) » avec lien vers l'original.
On ne conserve que le titre, le lien, la date et un **court extrait** : jamais l'article entier.
"""

# Décodage des entités HTML dans les flux RSS
import html

# Expressions régulières pour extraire les identifiants CVE
import re

# Types pour les itérables et flux de données
from collections.abc import AsyncIterator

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
from pipeline.collecteurs.base import Collecteur, ElementCollecte
from pipeline.collecteurs.http import ClientHttpAsync

# Modèle d'avis de sécurité
from pipeline.modeles import AvisSecurite

# Nom de la source dans SOURCES.md
NOM_SOURCE: str = "CERT-FR"

# URLs des flux RSS par type d'alerte ou avis
FLUX: dict[str, str] = {
    "alerte": "https://cert.cyber.gouv.fr/alerte/feed/",
    "avis": "https://cert.cyber.gouv.fr/avis/feed/",
}

# Domaines autorisés pour la validation des liens CERT-FR
HOTES_AUTORISES: tuple[str, ...] = (
    "https://www.cert.ssi.gouv.fr/",
    "https://cert.ssi.gouv.fr/",
    "https://www.cert.cyber.gouv.fr/",
    "https://cert.cyber.gouv.fr/",
)

# Longueur maximale d'un extrait de résumé
LONGUEUR_EXTRAIT: int = 280

# Expression régulière de détection des identifiants CVE
MOTIF_CVE: re.Pattern[str] = re.compile(r"\bCVE-\d{4}-\d{4,}\b")


class CollecteurCertFr(Collecteur):
    """Collecteur interrogeant les flux RSS officiels du CERT-FR (ANSSI)."""

    nom_source: str = NOM_SOURCE

    async def collecter(self, client_http: ClientHttpAsync) -> AsyncIterator[ElementCollecte]:
        """Récupère et extrait les publications récentes du CERT-FR.

        Args:
            client_http: Client HTTP asynchrone utilisé pour lire les flux RSS.

        Yields:
            Éléments collectés pour chaque alerte ou avis CERT-FR valide.
        """
        vus: set[str] = set()
        for genre, url in FLUX.items():
            reponse = await client_http.recuperer(url, headers={"Accept": "application/rss+xml"})
            if reponse.status_code == 304:
                continue
            for charge_utile in analyser_flux(reponse.content, genre):
                if charge_utile["url"] in vus:
                    continue
                vus.add(charge_utile["url"])
                yield ElementCollecte(external_id=charge_utile["url"], payload=charge_utile)


def analyser_flux(contenu: bytes, genre: str) -> list[dict[str, Any]]:
    """Parse le flux XML/RSS et retourne les éléments nettoyés et validés.

    Args:
        contenu: Contenu XML brut du flux RSS/Atom CERT-FR.
        genre: Type de publication (``alerte`` ou ``avis``).

    Returns:
        Liste des dictionnaires normalisés prêts pour le stockage brut.

    Raises:
        ValueError: Si le flux XML est malformé et ne contient aucune entrée.
    """
    flux = feedparser.parse(contenu)
    if flux.get("bozo") and not flux.get("entries"):
        raise ValueError("Flux CERT-FR illisible")
    elements: list[dict[str, Any]] = []
    for entree in flux.get("entries", []):
        lien: str = str(entree.get("link") or "")
        publie = entree.get("published_parsed") or entree.get("updated_parsed")
        titre: str = nettoyer_texte(str(entree.get("title") or ""))
        if not isinstance(publie, struct_time):
            continue
        if not lien.startswith(HOTES_AUTORISES) or not titre:
            continue
        description: str = nettoyer_texte(str(entree.get("summary") or ""))
        elements.append(
            {
                "kind": genre,
                "title": titre[:300],
                "url": lien,
                "published_at": date(*publie[:3]).isoformat(),
                "excerpt": extraire_resume(description),
                "extraire_resume": extraire_resume(description),
                "cves": sorted(set(MOTIF_CVE.findall(f"{titre} {description}"))),
            }
        )
    return elements


def nettoyer_texte(valeur: str) -> str:
    """Nettoie les balises HTML et espaces superflus d'une chaîne.

    Args:
        valeur: Chaîne HTML ou texte issue d'une entrée RSS.

    Returns:
        Texte brut désentité et normalisé sans balises HTML.
    """
    texte: str = html.unescape(re.sub(r"<[^>]+>", " ", valeur))
    texte = texte.replace("\\[", "[").replace("\\]", "]")
    return re.sub(r"\s+", " ", texte).strip()


def extraire_resume(texte: str, longueur: int = LONGUEUR_EXTRAIT) -> str:
    """Tronque proprement un texte à la limite donnée sans couper les mots.

    Args:
        texte: Texte source à abréger.
        longueur: Nombre maximal de caractères autorisé pour l'extrait.

    Returns:
        Extrait conservé tel quel ou tronqué avec points de suspension.
    """
    if len(texte) <= longueur:
        return texte
    coupe: str = texte[: longueur - 1].rsplit(" ", 1)[0]
    return coupe.rstrip(" ,;:.") + "…"


def vers_avis_securite(charge_utile: dict[str, Any]) -> AvisSecurite | None:
    """Valide et convertit un dictionnaire en modèle AvisSecurite.

    Args:
        charge_utile: Dictionnaire extrait d'un flux CERT-FR.

    Returns:
        Modèle ``AvisSecurite`` validé, ou ``None`` si la validation échoue.
    """
    try:
        charge = {cle: valeur for cle, valeur in charge_utile.items() if cle != "extraire_resume"}
        charge["excerpt"] = charge_utile.get("excerpt", charge_utile.get("extraire_resume", ""))
        charge["source_name"] = NOM_SOURCE
        return AvisSecurite.model_validate(charge)
    except ValidationError:
        return None
