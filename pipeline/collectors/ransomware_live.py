"""Collecteur ransomware.live (API PRO).

Documentation officielle : https://api-pro.ransomware.live/docs (Swagger :
https://api-pro.ransomware.live/swagger.json). Authentification par l'en-tête ``X-API-KEY``
(clé gratuite, personnelle, dans ``RANSOMWARE_LIVE_API_KEY``).

Conditions (voir SOURCES.md) : usage non commercial, attribution « Source : Ransomware.live »,
**pas de republication des données brutes**. On ne garde que les champs publics utiles ; les
captures d'écran, données d'infostealer, descriptions et liens ``.onion`` sont écartés.
"""

# Décodage et encodage base64 pour les identifiants stables
import base64

# Fonctions de hachage SHA-256 pour les identifiants d'incidents
import hashlib

# Types itérables pour les générateurs
from collections.abc import Iterable

# Gestion des dates calendaires et des horodatages UTC
from datetime import UTC, date, datetime

# Type générique pour les données désérialisées
from typing import Any

# Modèles et validateurs Pydantic
from pydantic import BaseModel, HttpUrl, ValidationError

# Interfaces de base pour les collecteurs
from pipeline.collectors.base import CollectedItem, Collector

# Client HTTP de collecte
from pipeline.collectors.http import Fetcher

# Configuration générale du pipeline
from pipeline.config import Settings

# Modèles d'incidents et de sources associées
from pipeline.models import Incident, IncidentSource

# URL de base de l'API PRO
API_BASE: str = "https://api-pro.ransomware.live"
# URL du site web public de Ransomware.live
SITE_BASE: str = "https://www.ransomware.live"
# Code pays ciblé (France)
COUNTRY: str = "FR"

# Champs conservés, avec leurs anciens noms (API v2) entre parenthèses
KEPT_FIELDS: dict[str, tuple[str, ...]] = {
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


class RansomwareLiveCollector(Collector):
    """Collecteur des revendications de rançongiciels ciblant la France via Ransomware.live."""

    # Nom de la source dans SOURCES.md
    source_name: str = "ransomware.live"

    def __init__(self, settings: Settings, *, months: int = 2, today: date | None = None) -> None:
        """Initialise le collecteur avec la fenêtre d'historique en mois."""
        # Initialise la classe de base
        super().__init__(settings)
        # Nombre de mois récents à collecter
        self.months: int = months
        # Date courante de référence
        self.today: date = today or datetime.now(UTC).date()

    def check_configuration(self) -> str | None:
        """Vérifie la présence de la clé d'API obligatoire."""
        # Contrôle que la clé d'API est bien renseignée
        if not self.settings.ransomware_live_api_key:
            return "RANSOMWARE_LIVE_API_KEY absente"
        # Configuration valide
        return None

    def collect(self, fetcher: Fetcher) -> Iterable[CollectedItem]:
        """Interroge l'API mois par mois et émet les victimes françaises."""
        # Prépare les en-têtes HTTP requis par l'API PRO
        headers: dict[str, str] = {
            "X-API-KEY": self.settings.ransomware_live_api_key or "",
            "Accept": "application/json",
        }
        # Parcourt les années et mois de la période
        for year, month in recent_months(self.today, self.months):
            # Effectue la requête GET pour le pays et le mois
            response = fetcher.get(
                f"{API_BASE}/victims/",
                params={"country": COUNTRY, "year": f"{year:04d}", "month": f"{month:02d}"},
                headers=headers,
            )
            # Extrait la liste des victimes de la réponse
            for entry in extract_victims(response.json()):
                # Filtre les champs autorisés
                payload = select_fields(entry)
                # Vérifie le pays FR et la présence du nom de victime
                if payload.get("country", "").upper() != COUNTRY or not payload.get("victim"):
                    continue
                # Émet l'élément collecté
                yield CollectedItem(external_id=victim_id(payload), payload=payload)


def recent_months(today: date, count: int) -> list[tuple[int, int]]:
    """Génère la liste chronologique décroissante des (année, mois) récents."""
    # Liste des couples (année, mois)
    months: list[tuple[int, int]] = []
    # Année et mois courants
    year: int = today.year
    month: int = today.month
    # Itère pour générer le nombre de mois demandé
    for _ in range(max(1, count)):
        # Ajoute le mois courant à la liste
        months.append((year, month))
        # Décrémente d'un mois en gérant le changement d'année
        year, month = (year - 1, 12) if month == 1 else (year, month - 1)
    # Retourne la liste des périodes
    return months


def extract_victims(data: Any) -> list[dict[str, Any]]:
    """Accepte une liste ou un objet ``{"victims": [...]}``."""
    # Extrait la liste imbriquée si la réponse est un dictionnaire
    if isinstance(data, dict):
        data = data.get("victims", data.get("data", []))
    # Vérifie que les données sont sous forme de liste
    if not isinstance(data, list):
        raise ValueError("Réponse ransomware.live inattendue : liste de victimes absente")
    # Filtre pour ne conserver que les dictionnaires valides
    return [entry for entry in data if isinstance(entry, dict)]


def select_fields(entry: dict[str, Any]) -> dict[str, str]:
    """Sélectionne et nettoie uniquement les champs autorisés d'une entrée."""
    # Dictionnaire des champs nettoyés
    payload: dict[str, str] = {}
    # Parcourt les champs configurés et leurs alias
    for name, aliases in KEPT_FIELDS.items():
        for alias in aliases:
            value = entry.get(alias)
            # Retient la première valeur textuelle non vide
            if isinstance(value, str) and value.strip():
                payload[name] = value.strip()
                break
    # Valide que les liens utilisent le protocole HTTPS
    for link in ("press", "permalink"):
        if link in payload and not payload[link].startswith("https://"):
            del payload[link]
    # Retourne la charge utile filtrée
    return payload


def victim_id(payload: dict[str, str]) -> str:
    """Identifiant stable : celui de l'API, sinon Base64 de ``victim@group`` comme l'API."""
    # Utilise l'identifiant fourni par l'API s'il est présent
    if payload.get("id"):
        return payload["id"]
    # Construit la clé brute victime@groupe
    raw: str = f"{payload['victim']}@{payload.get('group', '')}"
    # Encode en Base64 ASCII
    return base64.b64encode(raw.encode("utf-8")).decode("ascii")


class Claim(BaseModel):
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


def parse_claim(payload: dict[str, str]) -> Claim | None:
    """Valide et parse un dictionnaire de revendication brute."""
    try:
        # Parse la date d'attaque ou de découverte
        claim_date = _parse_date(payload.get("attackdate") or payload["discovered"])
        # Instancie et valide le modèle Claim
        return Claim.model_validate(
            {
                # Nom de la victime
                "victim": payload["victim"],
                # Groupe responsable ou 'inconnu'
                "group": payload.get("group") or "inconnu",
                # Date de la revendication
                "claim_date": claim_date,
                # Domaine nettoyé
                "domain": normalize_domain(payload.get("website")),
                # Secteur nettoyé
                "sector": _clean_sector(payload.get("activity")),
                # URL de référence sur la source
                "source_url": payload.get("permalink") or f"{SITE_BASE}/",
                # Lien presse optionnel
                "press_url": payload.get("press"),
            }
        )
    except (KeyError, ValueError, ValidationError):
        # Retourne None en cas d'erreur de parsing
        return None


def to_incident(claim: Claim) -> Incident:
    """Convertit une revendication validée en objet Incident complet."""
    # Initialise les sources avec l'agrégateur
    sources: list[IncidentSource] = [
        IncidentSource(url=claim.source_url, type="claim_aggregator", date=claim.claim_date)
    ]
    # Ajoute la source de presse si elle existe
    if claim.press_url is not None:
        sources.append(IncidentSource(url=claim.press_url, type="press", date=claim.claim_date))
    # Instancie le modèle Incident
    return Incident(
        # Identifiant unique de l'incident
        id=incident_id(claim),
        # Nom de l'organisation
        organization=claim.victim,
        # Domaine internet
        domain=claim.domain,
        # Secteur d'activité
        sector=claim.sector,
        # Type de menace (rançongiciel)
        threat_type="ransomware",
        # Groupe d'attaquants
        group=claim.group,
        # Date de première revendication
        first_claim_date=claim.claim_date,
        # Statut initial revendiqué
        verification_status="claimed",
        # Liste des sources documentant l'incident
        sources=sources,
    )


def incident_id(claim: Claim) -> str:
    """Génère un identifiant déterministe pour l'incident."""
    # Construit la clé composite stable
    key: str = f"ransomware|{claim.domain or claim.victim.lower()}|{claim.group.lower()}"
    # Hache la clé en SHA-256 tronqué à 16 caractères
    return "inc-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def normalize_domain(value: str | None) -> str | None:
    """Nettoie et normalise une URL ou un nom de domaine internet."""
    # Retourne None si la valeur est vide
    if not value:
        return None
    # Nettoie les espaces et convertit en minuscules
    domain: str = value.strip().lower()
    # Supprime les préfixes de protocole web
    for prefix in ("https://", "http://"):
        domain = domain.removeprefix(prefix)
    # Extrait l'hôte sans chemin ni port et sans préfixe www
    domain = domain.split("/", 1)[0].split(":", 1)[0].removeprefix("www.")
    # Rejette les domaines sans point, contenant des espaces ou des liens .onion
    if "." not in domain or " " in domain or domain.endswith(".onion"):
        return None
    # Retourne le nom de domaine propre
    return domain


def _clean_sector(value: str | None) -> str | None:
    """Nettoie le libellé d'un secteur d'activité."""
    # Ignore les valeurs vides ou indicateurs d'absence
    if not value or value.strip().lower() in {"not found", "unknown", "n/a"}:
        return None
    # Retourne le secteur sans espaces superflus
    return value.strip()


def _parse_date(value: str) -> date:
    """Parse une chaîne ISO 8601 en objet date."""
    # Parse l'horodatage ISO et extrait la date
    return datetime.fromisoformat(value.replace("Z", "+00:00").replace(" ", "T")).date()
