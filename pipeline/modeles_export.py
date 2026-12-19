"""Contrats publics des exports statiques. Les schémas JSON de ``schemas_export/`` en dérivent."""

# Manipulation des dates et horodatages ISO
from datetime import date, datetime

# Type Literal pour les valeurs énumérées strictes
from typing import Annotated, Literal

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
    # Niveau de précision géographique selon la stratégie L1 à L4
    location_precision: Literal["L1", "L2", "L3", "L4"] | None
    # Liste des sources documentant l'incident
    sources: tuple[SourceExport, ...] = Field(min_length=1)


Position = tuple[Annotated[float, Field(ge=-180, le=180)], Annotated[float, Field(ge=-90, le=90)]]
Anneau = Annotated[tuple[Position, ...], Field(min_length=4)]
Contour = Annotated[tuple[Anneau, ...], Field(min_length=1)]


class Polygone(Strict):
    """Contour simple RFC 7946."""

    type: Literal["Polygon"]
    coordinates: Contour


class MultiPolygone(Strict):
    """Contour composé RFC 7946."""

    type: Literal["MultiPolygon"]
    coordinates: tuple[Contour, ...] = Field(min_length=1)


class IdentiteDepartement(Strict):
    """Code et nom du territoire."""

    code: str = Field(min_length=2)
    nom: str = Field(min_length=1)


class Departement(Strict):
    """Contour administratif public."""

    type: Literal["Feature"]
    properties: IdentiteDepartement
    geometry: Polygone | MultiPolygone


class Departements(Strict):
    """Découpage territorial de référence daté et attribué."""

    type: Literal["FeatureCollection"]
    generated_at: datetime
    attribution: str
    features: tuple[Departement, ...] = Field(min_length=1)


class GeometriePoint(Strict):
    """Géométrie GeoJSON de type Point pour une commune."""

    # Type de géométrie fixé à Point
    type: Literal["Point"]
    # Coordonnées (longitude, latitude)
    coordinates: Position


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


class ResumeDepartement(Strict):
    """Indice de tension et score d'anomalie d'un département français."""

    index: float = Field(ge=0, allow_inf_nan=False)
    status: Literal["normal", "warning", "critical"]
    active_incidents_count: int = Field(ge=0)
    trend_percentage: float = Field(allow_inf_nan=False)
    anomaly_score: float = Field(allow_inf_nan=False)
    anomaly_detected: bool


class ActeurMenaceExport(Strict):
    """Synthèse temporelle d'une attribution de groupe revendiquée."""

    actor: str
    attacks_7d: int = Field(ge=0)
    attacks_30d: int = Field(ge=0)
    trend: Literal["increasing", "decreasing", "stable"]
    rank_change_7d: int | None
    rank_change_30d: int | None
    volume_change_7d_percentage: float | None = Field(allow_inf_nan=False)
    volume_change_30d_percentage: float | None = Field(allow_inf_nan=False)


class AlerteCritiqueExport(Strict):
    """Alerte statistique territoriale avec contexte non présenté comme une certitude."""

    id: str
    severity: Literal["CRITICAL"]
    department: str
    sector: str
    summary: str
    correlated_cve: tuple[str, ...]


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
    # Indices de tension et anomalies par département
    departments_summary: dict[str, ResumeDepartement]
    # Principaux groupes revendiqués et vélocité de leurs volumes
    top_threat_actors: tuple[ActeurMenaceExport, ...]
    # Alertes territoriales générées par le détecteur statistique
    critical_alerts: tuple[AlerteCritiqueExport, ...]
    # Nombre total de vulnérabilités suivies
    vulnerabilities_total: int
    # Nombre total d'avis de sécurité
    advisories_total: int
    # État de fraîcheur des différentes sources
    sources: tuple[FraicheurSource, ...]
    cert_kev_cves: tuple[str, ...] = ()


# Mappage entre les noms de fichiers d'export et leurs modèles Pydantic
EXPORTS: dict[str, type[BaseModel]] = {
    "incidents.geojson": CollectionIncidents,
    "feed.json": Flux,
    "stats.json": Statistiques,
    "departements.geojson": Departements,
}
