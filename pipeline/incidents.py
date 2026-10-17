"""Pipeline éléments bruts → incidents, avec déduplication.

Toute revendication crée ou complète un incident au statut ``claimed`` : jamais un fait établi.
"""

import hashlib
import json
import logging
from dataclasses import dataclass
from datetime import date

from pipeline.collectors.ransomware_live import Claim, parse_claim
from pipeline.enrichment.normalize import normalize_name
from pipeline.enrichment.resolver import OrganizationResolver
from pipeline.storage import Repository
from pipeline.storage.records import IncidentRecord

logger = logging.getLogger(__name__)

CLAIM_SOURCE = "ransomware.live"
#: Deux revendications visant la même victime à moins de N jours forment un seul incident.
DEDUP_WINDOW_DAYS = 30


@dataclass
class BuildReport:
    processed: int = 0
    created: int = 0
    merged: int = 0
    rejected: int = 0
    located: int = 0


def build_incidents(repo: Repository, resolver: OrganizationResolver | None = None) -> BuildReport:
    report = BuildReport()
    for item in repo.list_unprocessed_raw_items(CLAIM_SOURCE):
        report.processed += 1
        claim = parse_claim(json.loads(item.payload))
        if claim is None:
            logger.warning("Élément %s ignoré : champs obligatoires absents", item.external_id)
            report.rejected += 1
            repo.mark_raw_item_processed(item.id)
            continue
        existing = find_duplicate(repo, claim)
        if existing is None:
            incident_id = create_claimed_incident(repo, claim, resolver, report)
            report.created += 1
        else:
            incident_id = existing.id
            if claim.claim_date.isoformat() < existing.first_claim_date:
                repo.update_incident(incident_id, first_claim_date=claim.claim_date.isoformat())
            report.merged += 1
        attach_sources(repo, incident_id, claim, item.id)
        repo.mark_raw_item_processed(item.id)
        repo.commit()
    return report


def find_duplicate(repo: Repository, claim: Claim) -> IncidentRecord | None:
    normalized = normalize_name(claim.victim)
    for incident in repo.find_incidents(normalized_name=normalized, domain=claim.domain):
        if incident.threat_type != "ransomware":
            continue
        gap = abs((date.fromisoformat(incident.first_claim_date) - claim.claim_date).days)
        if gap <= DEDUP_WINDOW_DAYS:
            return incident
    return None


def create_claimed_incident(
    repo: Repository, claim: Claim, resolver: OrganizationResolver | None, report: BuildReport
) -> str:
    organization_id = None
    if resolver is not None:
        try:
            resolution = resolver.resolve(claim.victim, claim.domain)
        except Exception as exc:  # noqa: BLE001 - l'enrichissement ne bloque jamais la création
            logger.warning("Rattachement impossible pour %s : %s", claim.victim, exc)
            resolution = None
        if resolution is not None:
            candidate, location = resolution.candidate, resolution.location
            organization_id = repo.upsert_organization(
                name=candidate.name,
                normalized_name=normalize_name(candidate.name),
                domain=claim.domain,
                siren=candidate.siren,
                sector=candidate.naf_section,
                naf_code=candidate.naf_code,
                commune_code=candidate.commune_code,
                commune_name=location.commune_name if location else candidate.commune_name,
                department_code=candidate.department_code,
                latitude=location.latitude if location else None,
                longitude=location.longitude if location else None,
                match_method=resolution.method,
                match_confidence=resolution.confidence,
            )
            report.located += int(location is not None)
    incident_id = make_incident_id(claim)
    repo.create_incident(
        incident_id=incident_id,
        organization_id=organization_id,
        victim_name=claim.victim,
        normalized_name=normalize_name(claim.victim),
        domain=claim.domain,
        threat_type="ransomware",
        group_name=claim.group,
        first_claim_date=claim.claim_date.isoformat(),
        verification_status="claimed",
        claimed_sector=claim.sector,
    )
    repo.add_verification_event(
        incident_id=incident_id,
        status="claimed",
        reason=f"Revendiqué par {claim.group} (relevé par {CLAIM_SOURCE}) ; non confirmé",
        source_url=str(claim.source_url),
    )
    return incident_id


def attach_sources(repo: Repository, incident_id: str, claim: Claim, raw_item_id: int) -> None:
    repo.add_incident_source(
        incident_id=incident_id,
        source_name=CLAIM_SOURCE,
        source_type="claim_aggregator",
        url=str(claim.source_url),
        published_at=claim.claim_date.isoformat(),
        raw_item_id=raw_item_id,
    )
    if claim.press_url is not None:
        repo.add_incident_source(
            incident_id=incident_id,
            source_name="presse",
            source_type="press",
            url=str(claim.press_url),
            published_at=claim.claim_date.isoformat(),
        )


def make_incident_id(claim: Claim) -> str:
    key = "|".join(
        ["ransomware", claim.domain or normalize_name(claim.victim), claim.group.lower(),
         claim.claim_date.isoformat()]
    )
    return "inc-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
