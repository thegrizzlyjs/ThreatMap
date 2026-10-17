"""Collecteur ransomware.live (API PRO).

Documentation officielle : https://api-pro.ransomware.live/docs (Swagger :
https://api-pro.ransomware.live/swagger.json). Authentification par l'en-tête ``X-API-KEY``
(clé gratuite, personnelle, dans ``RANSOMWARE_LIVE_API_KEY``).

Conditions (voir SOURCES.md) : usage non commercial, attribution « Source : Ransomware.live »,
**pas de republication des données brutes**. On ne garde que les champs publics utiles ; les
captures d'écran, données d'infostealer, descriptions et liens ``.onion`` sont écartés.
"""

import base64
import hashlib
from collections.abc import Iterable
from datetime import UTC, date, datetime
from typing import Any

from pydantic import BaseModel, HttpUrl, ValidationError

from pipeline.collectors.base import CollectedItem, Collector
from pipeline.collectors.http import Fetcher
from pipeline.config import Settings
from pipeline.models import Incident, IncidentSource

API_BASE = "https://api-pro.ransomware.live"
SITE_BASE = "https://www.ransomware.live"
COUNTRY = "FR"

#: Champs conservés, avec leurs anciens noms (API v2) entre parenthèses.
KEPT_FIELDS = {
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
    source_name = "ransomware.live"

    def __init__(self, settings: Settings, *, months: int = 2, today: date | None = None) -> None:
        super().__init__(settings)
        self.months = months
        self.today = today or datetime.now(UTC).date()

    def check_configuration(self) -> str | None:
        if not self.settings.ransomware_live_api_key:
            return "RANSOMWARE_LIVE_API_KEY absente"
        return None

    def collect(self, fetcher: Fetcher) -> Iterable[CollectedItem]:
        headers = {
            "X-API-KEY": self.settings.ransomware_live_api_key or "",
            "Accept": "application/json",
        }
        for year, month in recent_months(self.today, self.months):
            response = fetcher.get(
                f"{API_BASE}/victims/",
                params={"country": COUNTRY, "year": f"{year:04d}", "month": f"{month:02d}"},
                headers=headers,
            )
            for entry in extract_victims(response.json()):
                payload = select_fields(entry)
                if payload.get("country", "").upper() != COUNTRY or not payload.get("victim"):
                    continue
                yield CollectedItem(external_id=victim_id(payload), payload=payload)


def recent_months(today: date, count: int) -> list[tuple[int, int]]:
    months: list[tuple[int, int]] = []
    year, month = today.year, today.month
    for _ in range(max(1, count)):
        months.append((year, month))
        year, month = (year - 1, 12) if month == 1 else (year, month - 1)
    return months


def extract_victims(data: Any) -> list[dict[str, Any]]:
    """Accepte une liste ou un objet ``{"victims": [...]}``.

    La documentation ne précise pas l'enveloppe de la réponse (À VÉRIFIER avec une vraie clé).
    """
    if isinstance(data, dict):
        data = data.get("victims", data.get("data", []))
    if not isinstance(data, list):
        raise ValueError("Réponse ransomware.live inattendue : liste de victimes absente")
    return [entry for entry in data if isinstance(entry, dict)]


def select_fields(entry: dict[str, Any]) -> dict[str, str]:
    payload: dict[str, str] = {}
    for name, aliases in KEPT_FIELDS.items():
        for alias in aliases:
            value = entry.get(alias)
            if isinstance(value, str) and value.strip():
                payload[name] = value.strip()
                break
    for link in ("press", "permalink"):
        if link in payload and not payload[link].startswith("https://"):
            del payload[link]
    return payload


def victim_id(payload: dict[str, str]) -> str:
    """Identifiant stable : celui de l'API, sinon Base64 de ``victim@group`` comme l'API."""
    if payload.get("id"):
        return payload["id"]
    raw = f"{payload['victim']}@{payload.get('group', '')}"
    return base64.b64encode(raw.encode("utf-8")).decode("ascii")


class Claim(BaseModel):
    """Revendication publique : jamais un fait établi."""

    victim: str
    group: str
    claim_date: date
    domain: str | None
    sector: str | None
    source_url: HttpUrl
    press_url: HttpUrl | None


def parse_claim(payload: dict[str, str]) -> Claim | None:
    try:
        claim_date = _parse_date(payload.get("attackdate") or payload["discovered"])
        return Claim.model_validate(
            {
                "victim": payload["victim"],
                "group": payload.get("group") or "inconnu",
                "claim_date": claim_date,
                "domain": normalize_domain(payload.get("website")),
                "sector": _clean_sector(payload.get("activity")),
                "source_url": payload.get("permalink") or f"{SITE_BASE}/",
                "press_url": payload.get("press"),
            }
        )
    except (KeyError, ValueError, ValidationError):
        return None


def to_incident(claim: Claim) -> Incident:
    sources = [IncidentSource(url=claim.source_url, type="claim_aggregator", date=claim.claim_date)]
    if claim.press_url is not None:
        sources.append(IncidentSource(url=claim.press_url, type="press", date=claim.claim_date))
    return Incident(
        id=incident_id(claim),
        organization=claim.victim,
        domain=claim.domain,
        sector=claim.sector,
        threat_type="ransomware",
        group=claim.group,
        first_claim_date=claim.claim_date,
        verification_status="claimed",
        sources=sources,
    )


def incident_id(claim: Claim) -> str:
    key = f"ransomware|{claim.domain or claim.victim.lower()}|{claim.group.lower()}"
    return "inc-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def normalize_domain(value: str | None) -> str | None:
    if not value:
        return None
    domain = value.strip().lower()
    for prefix in ("https://", "http://"):
        domain = domain.removeprefix(prefix)
    domain = domain.split("/", 1)[0].split(":", 1)[0].removeprefix("www.")
    if "." not in domain or " " in domain or domain.endswith(".onion"):
        return None
    return domain


def _clean_sector(value: str | None) -> str | None:
    if not value or value.strip().lower() in {"not found", "unknown", "n/a"}:
        return None
    return value.strip()


def _parse_date(value: str) -> date:
    return datetime.fromisoformat(value.replace("Z", "+00:00").replace(" ", "T")).date()
