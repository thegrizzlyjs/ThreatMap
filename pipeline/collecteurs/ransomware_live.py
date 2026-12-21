"""Collecteur ransomware.live (API PRO).

Documentation officielle : https://api-pro.ransomware.live/docs (Swagger :
https://api-pro.ransomware.live/swagger.json). Authentification par l'en-tête ``X-API-KEY``
(clé gratuite, personnelle, dans ``RANSOMWARE_LIVE_API_KEY``).

Conditions (voir SOURCES.md) : usage non commercial, attribution « Source : Ransomware.live »,
**pas de republication des données brutes**. On ne garde que les champs publics utiles ; les
captures d'écran, données d'infostealer, descriptions et liens ``.onion`` sont écartés.
"""

# Fonctions de hachage SHA-256 pour les identifiants d'incidents
import hashlib

# Types itérables pour les générateurs
from collections.abc import AsyncIterator

# Gestion des dates calendaires et des horodatages UTC
from datetime import UTC, date, datetime

# Type générique pour les données désérialisées
from typing import Any
from urllib.parse import urlsplit

# Modèles et validateurs Pydantic
from pydantic import BaseModel, HttpUrl, ValidationError

# Interfaces de base pour les collecteurs
from pipeline.collecteurs.base import Collecteur, ElementCollecte
from pipeline.collecteurs.http import ClientHttpAsync

# Configuration générale du pipeline
from pipeline.configuration import Parametres
from pipeline.conformite import contient_pii

# Modèles d'incidents et de sources associées
from pipeline.modeles import Incident, SourceIncident
from pipeline.securite import sha256_texte

# URL de base de l'API PRO
BASE_API: str = "https://api-pro.ransomware.live"

# URL du site web public de Ransomware.live
BASE_SITE: str = "https://www.ransomware.live"

# Code pays ciblé (France)
PAYS_CIBLE: str = "FR"

# Champs conservés, avec leurs anciens noms (API v2) entre parenthèses
CHAMPS_CONSERVES: dict[str, tuple[str, ...]] = {
    "victim": ("victim", "post_title"),
    "group": ("group", "group_name"),
    "attackdate": ("attackdate", "published"),
    "discovered": ("discovered",),
    "country": ("country",),
    "activity": ("activity",),
    "website": ("website",),
    "press": ("press",),
    "permalink": ("permalink",),
    "id": ("id",),
}


class CollecteurRansomwareLive(Collecteur):
    """Collecteur des revendications de rançongiciels ciblant la France via Ransomware.live."""

    nom_source: str = "ransomware.live"
    cadence_minimale_secondes = 1800

    def __init__(
        self,
        parametres: Parametres,
        *,
        months: int = 2,
        mois: int | None = None,
        today: date | None = None,
        aujourdhui: date | None = None,
    ) -> None:
        """Initialise le collecteur avec la fenêtre d'historique en mois.

        Args:
            parametres: Configuration du pipeline.
            months: Profondeur historique en mois.
            mois: Profondeur en mois prioritaire sur months.
            today: Date de référence du collecteur.
            aujourdhui: Date de référence fournie en français.
        """
        super().__init__(parametres)
        self.mois: int = mois or months
        self.months: int = self.mois
        self.aujourdhui: date = aujourdhui or today or datetime.now(UTC).date()
        self.today: date = self.aujourdhui

    def verifier_configuration(self) -> str | None:
        """Vérifie la présence de la clé d'API obligatoire.

        Returns:
            Message d'erreur si ``RANSOMWARE_LIVE_API_KEY`` manque, sinon ``None``.
        """
        if not self.parametres.cle_api_ransomware_live:
            return "RANSOMWARE_LIVE_API_KEY absente"
        return None

    async def collecter(self, client_http: ClientHttpAsync) -> AsyncIterator[ElementCollecte]:
        """Interroge l'API mois par mois et émet les victimes françaises.

        Args:
            client_http: Client HTTP asynchrone gérant les en-têtes et reprises.

        Yields:
            Éléments collectés pour les victimes françaises nettoyées.
        """
        en_tetes: dict[str, str] = {
            "Cache-Control": "no-store",
            "X-API-KEY": self.parametres.cle_api_ransomware_live or "",
            "Accept": "application/json",
        }
        for annee, mois_num in mois_recents(self.aujourdhui, self.mois):
            reponse = await client_http.recuperer(
                f"{BASE_API}/victims/",
                params={"country": PAYS_CIBLE, "year": f"{annee:04d}", "month": f"{mois_num:02d}"},
                headers=en_tetes,
            )
            for entree in extraire_victimes(reponse.json()):
                charge_utile = selectionner_champs(entree)
                if charge_utile.get("country", "").upper() != PAYS_CIBLE or not charge_utile.get(
                    "victim"
                ):
                    continue
                yield ElementCollecte(
                    external_id=identifiant_victime(charge_utile), payload=charge_utile
                )


def mois_recents(aujourdhui: date, quantite: int) -> list[tuple[int, int]]:
    """Génère la liste chronologique décroissante des (année, mois) récents.

    Args:
        aujourdhui: Date de référence servant de point de départ.
        quantite: Nombre de mois consécutifs à générer (minimum un).

    Returns:
        Liste de couples ``(annee, mois)`` du plus récent au plus ancien.
    """
    liste_mois: list[tuple[int, int]] = []
    annee: int = aujourdhui.year
    mois_num: int = aujourdhui.month
    for _ in range(max(1, quantite)):
        liste_mois.append((annee, mois_num))
        annee, mois_num = (annee - 1, 12) if mois_num == 1 else (annee, mois_num - 1)
    return liste_mois


def extraire_victimes(donnees: Any) -> list[dict[str, Any]]:
    """Accepte une liste ou un objet ``{"victims": [...]}``.

    Args:
        donnees: Réponse JSON décodée de l'API Ransomware.live.

    Returns:
        Liste filtrée de dictionnaires représentant les entrées de victimes.

    Raises:
        ValueError: Si la charge utile ne contient pas de liste de victimes exploitable.
    """
    if isinstance(donnees, dict):
        donnees = donnees.get("victims", donnees.get("data", []))
    if not isinstance(donnees, list):
        raise ValueError("Réponse ransomware.live inattendue : liste de victimes absente")
    return [entree for entree in donnees if isinstance(entree, dict)]


def selectionner_champs(entree: dict[str, Any]) -> dict[str, str]:
    """Sélectionne et nettoie uniquement les champs autorisés d'une entrée.

    Args:
        entree: Objet brut d'une victime renvoyé par l'API.

    Returns:
        Dictionnaire restreint aux champs publics autorisés et liens HTTPS.
    """
    charge_utile: dict[str, str] = {}
    for nom, alias_liste in CHAMPS_CONSERVES.items():
        for alias in alias_liste:
            valeur = entree.get(alias)
            if isinstance(valeur, str) and valeur.strip():
                charge_utile[nom] = valeur.strip()
                break
    if contient_pii(charge_utile.get("victim")) or contient_pii(charge_utile.get("group")):
        return {}
    if "website" in charge_utile:
        domaine = normaliser_domaine(charge_utile.pop("website"))
        if domaine and not contient_pii(domaine):
            charge_utile["website"] = domaine
    for lien in ("press", "permalink"):
        if lien not in charge_utile:
            continue
        valeur = charge_utile.pop(lien)
        try:
            url = urlsplit(valeur)
            hote = (url.hostname or "").rstrip(".")
            if (
                url.scheme != "https"
                or not hote
                or url.username
                or url.password
                or hote.endswith(".onion")
                or contient_pii(valeur)
            ):
                continue
            if lien == "permalink" and hote not in {"www.ransomware.live", "ransomware.live"}:
                continue
            charge_utile[lien] = url._replace(query="", fragment="").geturl()
        except ValueError:
            continue
    return charge_utile


def identifiant_victime(charge_utile: dict[str, str]) -> str:
    """Calcule un identifiant stable depuis l’identifiant API ou le couple cible et groupe.

    Args:
        charge_utile: Champs sélectionnés d'une revendication.

    Returns:
        Identifiant externe stable utilisé pour la déduplication brute.
    """
    if charge_utile.get("id"):
        return sha256_texte(charge_utile["id"])
    brut: str = f"{charge_utile['victim']}@{charge_utile.get('group', '')}"
    return sha256_texte(brut)


class Revendication(BaseModel):
    """Revendication publique : jamais un fait établi."""

    # Nom de l'organisation ciblée
    victim: str
    # Nom du groupe d'extorsion
    group: str
    # Date annoncée de la revendication
    claim_date: date
    # Nom de domaine web normalisé
    domain: str | None
    # Secteur d'activité déclaré
    sector: str | None
    # URL de la fiche Ransomware.live
    source_url: HttpUrl
    # URL de l'article de presse corroborant
    press_url: HttpUrl | None


def analyser_revendication(charge_utile: dict[str, str]) -> Revendication | None:
    """Valide et parse un dictionnaire de revendication brute.

    Args:
        charge_utile: Dictionnaire issu du stockage brut ``raw_items``.

    Returns:
        Modèle ``Revendication`` validé, ou ``None`` si la validation échoue.
    """
    try:
        date_rev = _analyser_date(charge_utile.get("attackdate") or charge_utile["discovered"])
        return Revendication.model_validate(
            {
                "victim": charge_utile["victim"],
                "group": charge_utile.get("group") or "inconnu",
                "claim_date": date_rev,
                "domain": normaliser_domaine(charge_utile.get("website")),
                "sector": _nettoyer_secteur(charge_utile.get("activity")),
                "source_url": charge_utile.get("permalink") or f"{BASE_SITE}/",
                "press_url": charge_utile.get("press"),
            }
        )
    except (KeyError, ValueError, ValidationError):
        return None


def vers_incident(revendication: Revendication) -> Incident:
    """Convertit une revendication validée en objet Incident complet.

    Args:
        revendication: Revendication publique validée.

    Returns:
        Instance d'``Incident`` au statut ``claimed`` avec ses sources associées.
    """
    sources: list[SourceIncident] = [
        SourceIncident(
            url=revendication.source_url,
            type="claim_aggregator",
            date=revendication.claim_date,
        )
    ]
    if revendication.press_url is not None:
        sources.append(
            SourceIncident(
                url=revendication.press_url,
                type="press",
                date=revendication.claim_date,
            )
        )
    return Incident(
        id=identifiant_incident(revendication),
        organization=revendication.victim,
        domain=revendication.domain,
        sector=revendication.sector,
        threat_type="ransomware",
        group=revendication.group,
        first_claim_date=revendication.claim_date,
        verification_status="claimed",
        sources=tuple(sources),
    )


def identifiant_incident(revendication: Revendication) -> str:
    """Génère un identifiant déterministe pour l'incident.

    Args:
        revendication: Revendication dont les champs identifiants servent au hachage.

    Returns:
        Identifiant préfixé ``inc-`` suivi de 16 caractères hexadécimaux.
    """
    cle: str = (
        f"ransomware|{revendication.domain or revendication.victim.lower()}|"
        f"{revendication.group.lower()}"
    )
    return "inc-" + hashlib.sha256(cle.encode("utf-8")).hexdigest()[:16]


def normaliser_domaine(valeur: str | None) -> str | None:
    """Nettoie et normalise une URL ou un nom de domaine internet.

    Args:
        valeur: Chaîne brute pouvant contenir une URL, un port ou un domaine.

    Returns:
        Nom de domaine normalisé sans ``www.``, ou ``None`` s'il est invalide ou ``.onion``.
    """
    if not valeur:
        return None
    domaine: str = valeur.strip().lower()
    for prefixe in ("https://", "http://"):
        domaine = domaine.removeprefix(prefixe)
    domaine = domaine.split("/", 1)[0].split(":", 1)[0].removeprefix("www.")
    if "." not in domaine or " " in domaine or domaine.endswith(".onion"):
        return None
    return domaine


def _nettoyer_secteur(valeur: str | None) -> str | None:
    """Nettoie le libellé d'un secteur d'activité.

    Args:
        valeur: Valeur d'entrée avant traitement.

    Returns:
        Libellé de secteur nettoyé.
    """
    if not valeur or valeur.strip().lower() in {"not found", "unknown", "n/a"}:
        return None
    return valeur.strip()


def _analyser_date(valeur: str) -> date:
    """Parse une chaîne ISO 8601 en objet date.

    Args:
        valeur: Valeur d'entrée avant traitement.

    Returns:
        Date extraite de la source.
    """
    return datetime.fromisoformat(valeur.replace("Z", "+00:00").replace(" ", "T")).date()
