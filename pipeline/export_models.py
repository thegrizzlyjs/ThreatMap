"""Contrats publics des exports statiques. Les schémas JSON de ``schemas/`` en dérivent."""

from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, HttpUrl

from pipeline.models import Advisory, VerificationStatus, Vulnerability

STATUS_LABELS: dict[str, str] = {
    "claimed": "Revendiqué (non confirmé)",
    "corroborated": "Corroboré",
    "confirmed": "Confirmé",
    "denied": "Démenti",
}
DISCLAIMER = (
    "Une revendication publiée par un groupe criminel n'est pas une preuve d'attaque. "
    "Sauf statut « Confirmé », l'incident n'est pas établi."
)
ATTRIBUTION = [
    "Source : Ransomware.live",
    "Source : CERT-FR (ANSSI), Licence Ouverte 2.0",
    "Source : CISA Known Exploited Vulnerabilities Catalog (CC0 1.0)",
    "Rattachement : Recherche d'entreprises (DINUM), Géoplateforme (IGN)",
]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ExportSource(Strict):
    name: str
    type: str
    url: HttpUrl
    published_at: date


class IncidentProperties(Strict):
    id: str
    organization: str
    claimed_by: str | None
    claim_label: str
    threat_type: str
    status: VerificationStatus
    status_label: str
    first_claim_date: date
    sector: str | None
    naf_section: str | None
    siren: str | None
    commune: str | None
    department: str | None
    location_precision: Literal["commune"] | None
    sources: list[ExportSource] = Field(min_length=1)


class PointGeometry(Strict):
    type: Literal["Point"]
    coordinates: tuple[float, float]


class IncidentFeature(Strict):
    type: Literal["Feature"]
    geometry: PointGeometry | None
    properties: IncidentProperties


class IncidentCollection(Strict):
    type: Literal["FeatureCollection"]
    generated_at: datetime
    disclaimer: str
    attribution: list[str]
    features: list[IncidentFeature]


class Feed(Strict):
    generated_at: datetime
    disclaimer: str
    attribution: list[str]
    incidents: list[IncidentProperties]
    vulnerabilities: list[Vulnerability]
    advisories: list[Advisory]


class SourceFreshness(Strict):
    source: str
    last_success: datetime | None
    last_status: str | None


class Stats(Strict):
    generated_at: datetime
    incidents_total: int
    incidents_located: int
    by_status: dict[str, int]
    by_department: dict[str, int]
    by_month: dict[str, int]
    by_group: dict[str, int]
    by_sector: dict[str, int]
    vulnerabilities_total: int
    advisories_total: int
    sources: list[SourceFreshness]


EXPORTS: dict[str, type[BaseModel]] = {
    "incidents.geojson": IncidentCollection,
    "feed.json": Feed,
    "stats.json": Stats,
}
