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
