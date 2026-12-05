"""Contrats publics des exports statiques. Les schémas JSON de ``schemas_export/`` en dérivent."""

# Manipulation des dates et horodatages ISO
from datetime import date, datetime

# Type Literal pour les valeurs énumérées strictes
from typing import Literal

# Modèles et validateurs Pydantic
from pydantic import BaseModel, ConfigDict, Field, HttpUrl

# Modèles internes de données
from pipeline.modeles import AvisSecurite, StatutVerification, Vulnerabilite

# Libellés compréhensibles par statut de vérification
STATUS_LABELS: dict[str, str] = {
    "claimed": "Revendiqué (non confirmé)",
    "corroborated": "Corroboré",
    "confirmed": "Confirmé",
    "denied": "Démenti",
}
# Avertissement légal obligatoire sur les revendications cyber
DISCLAIMER: str = (
    "Une revendication publiée par un groupe criminel n'est pas une preuve d'attaque. "
    "Sauf statut « Confirmé », l'incident n'est pas établi."
)
# Mentions légales d'attribution des sources publiques
ATTRIBUTION: list[str] = [
    "Source : Ransomware.live",
    "Source : CERT-FR (ANSSI), Licence Ouverte 2.0",
    "Source : CISA Known Exploited Vulnerabilities Catalog (CC0 1.0)",
    "Rattachement : Recherche d'entreprises (DINUM), Géoplateforme (IGN)",
]


class Strict(BaseModel):
    """Modèle de base interdisant les champs supplémentaires non déclarés."""

    # Configuration Pydantic stricte
    model_config = ConfigDict(extra="forbid", frozen=True)


class SourceExport(Strict):
    """Source d'information rattachée à un incident dans l'export."""

    # Nom de la source émettrice
    name: str
    # Type de la source
    type: str
    # Lien public vers la preuve ou publication
    url: HttpUrl
    # Date de publication ou de collecte
    published_at: date


class ProprietesIncident(Strict):
    """Propriétés GeoJSON associées à un incident publié."""

    # Identifiant unique de l'incident
    id: str
    # Nom de l'organisation concernée
    organization: str
    # Nom du groupe attaquant revendiqué
    claimed_by: str | None
    # Libellé complet de la revendication
    claim_label: str
    # Type de menace cyber
    threat_type: str
    # Statut technique de vérification
    status: StatutVerification
    # Libellé textuel du statut
    status_label: str
    # Date de première revendication
    first_claim_date: date
    # Secteur déclaré par l'attaquant
    sector: str | None
    # Section NAF issue de Sirene
    naf_section: str | None
    # Numéro SIREN
    siren: str | None
    # Nom officiel de la commune
    commune: str | None
    # Code départemental
    department: str | None
    # Précision géographique (commune uniquement)
    location_precision: Literal["commune"] | None
    # Liste des sources documentant l'incident
    sources: tuple[SourceExport, ...] = Field(min_length=1)


class GeometriePoint(Strict):
    """Géométrie GeoJSON de type Point pour une commune."""

    # Type de géométrie fixé à Point
    type: Literal["Point"]
    # Coordonnées (longitude, latitude)
    coordinates: tuple[float, float]


class ElementIncident(Strict):
    """Entité GeoJSON (Feature) représentant un incident."""

    # Type d'entité fixé à Feature
    type: Literal["Feature"]
    # Identifiant stable de la Feature GeoJSON (RFC 7946)
    id: str
    # Géométrie ponctuelle ou None si non localisé
    geometry: GeometriePoint | None
    # Propriétés descriptives de l'incident
    properties: ProprietesIncident


class CollectionIncidents(Strict):
    """Collection GeoJSON complète d'incidents (incidents.geojson)."""

    # Type fixé à FeatureCollection
    type: Literal["FeatureCollection"]
    # Date et heure de génération du fichier
    generated_at: datetime
    # Mention d'avertissement méthodologique
    disclaimer: str
    # Attributions des sources de données
    attribution: list[str]
    # Liste de toutes les entités d'incidents
    features: tuple[ElementIncident, ...]


class Flux(Strict):
    """Flux complet des actualités et alertes cyber (feed.json)."""

    # Horodatage de génération
    generated_at: datetime
    # Avertissement méthodologique
    disclaimer: str
    # Attribution des sources
    attribution: list[str]
    # Liste des derniers incidents récents
    incidents: tuple[ProprietesIncident, ...]
    # Liste des vulnérabilités activement exploitées
    vulnerabilities: tuple[Vulnerabilite, ...]
    # Liste des avis et alertes officiels
    advisories: tuple[AvisSecurite, ...]


class FraicheurSource(Strict):
    """Indicateur de fraîcheur et d'état d'un collecteur."""

    # Nom de la source
    source: str
    # Date et heure du dernier succès de collecte
    last_success: datetime | None
    # Dernier statut d'exécution enregistré
    last_status: str | None


class Statistiques(Strict):
    """Agrégats statistiques publics (stats.json)."""

    # Horodatage de génération
    generated_at: datetime
    # Nombre total d'incidents recensés
    incidents_total: int
    # Nombre d'incidents géolocalisés
    incidents_located: int
    # Répartition par statut de vérification
    by_status: dict[str, int]
    # Répartition par département français
    by_department: dict[str, int]
    # Répartition chronologique par mois (YYYY-MM)
    by_month: dict[str, int]
    # Répartition par groupe d'attaquants
    by_group: dict[str, int]
    # Répartition par secteur d'activité NAF
    by_sector: dict[str, int]
    # Nombre total de vulnérabilités suivies
    vulnerabilities_total: int
    # Nombre total d'avis de sécurité
    advisories_total: int
    # État de fraîcheur des différentes sources
    sources: tuple[FraicheurSource, ...]


# Mappage entre les noms de fichiers d'export et leurs modèles Pydantic
EXPORTS: dict[str, type[BaseModel]] = {
    "incidents.geojson": CollectionIncidents,
    "feed.json": Flux,
    "stats.json": Statistiques,
}
