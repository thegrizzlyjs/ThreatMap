"""Enregistrements manipulés par la couche d'accès (sans SQL)."""

from dataclasses import dataclass


@dataclass(frozen=True)
class OrganizationRecord:
    id: int
    name: str
    normalized_name: str
    domain: str | None
    siren: str | None
    sector: str | None
    naf_code: str | None
    commune_code: str | None
    commune_name: str | None
    department_code: str | None
    latitude: float | None
    longitude: float | None
    match_method: str | None
    match_confidence: float | None


@dataclass(frozen=True)
class RawItemRecord:
    id: int
    source: str
    external_id: str
    payload: str
    payload_sha256: str
    collected_at: str
    processed_at: str | None


@dataclass(frozen=True)
class IncidentRecord:
    id: str
    organization_id: int | None
    victim_name: str
    normalized_name: str
    domain: str | None
    threat_type: str
    group_name: str | None
    first_claim_date: str
    verification_status: str
    corroboration_score: int | None
    claimed_sector: str | None
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class IncidentSourceRecord:
    id: int
    incident_id: str
    raw_item_id: int | None
    source_name: str
    source_type: str
    url: str
    published_at: str


@dataclass(frozen=True)
class VerificationEventRecord:
    id: int
    incident_id: str
    status: str
    occurred_at: str
    reason: str
    source_url: str | None


@dataclass(frozen=True)
class CollectorRunRecord:
    id: int
    source: str
    started_at: str
    finished_at: str | None
    status: str
    items_seen: int
    items_new: int
    responses: int
    error: str | None
