from datetime import date
from typing import Literal

from pydantic import BaseModel, Field, HttpUrl

VerificationStatus = Literal["claimed", "corroborated", "confirmed", "denied"]


class IncidentSource(BaseModel):
    url: HttpUrl
    type: str
    date: date


class Incident(BaseModel):
    id: str
    organization: str
    domain: str | None = None
    siren: str | None = None
    sector: str | None = None
    threat_type: str
    group: str
    first_claim_date: date
    verification_status: VerificationStatus
    sources: list[IncidentSource]
    corroboration_score: int | None = Field(default=None, ge=0, le=100)


class Vulnerability(BaseModel):
    """Vulnérabilité activement exploitée. Jamais rattachée à un lieu."""

    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    vendor_project: str
    product: str
    name: str
    short_description: str
    required_action: str
    date_added: date
    due_date: date | None = None
    known_ransomware_use: bool
    cwes: list[str] = Field(default_factory=list)
    source_name: str
    source_url: HttpUrl


class Advisory(BaseModel):
    """Publication d'une autorité : jamais le texte intégral, seulement un court extrait."""

    source_name: str
    kind: str
    title: str = Field(max_length=300)
    url: HttpUrl
    published_at: date
    excerpt: str = Field(max_length=300)
    cves: list[str] = Field(default_factory=list)
