"""Collecteur CISA Known Exploited Vulnerabilities (domaine public, CC0 1.0).

Flux officiel : https://www.cisa.gov/known-exploited-vulnerabilities-catalog (JSON). Le dépôt
officiel ``cisagov/kev-data`` sur GitHub publie le même fichier et sert de repli.
"""

from collections.abc import Iterable
from typing import Any

from pydantic import ValidationError

from pipeline.collectors.base import CollectedItem, Collector
from pipeline.collectors.http import Fetcher
from pipeline.models import Vulnerability

FEED_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
)
CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
SOURCE_NAME = "CISA KEV"
KEPT_FIELDS = (
    "cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "shortDescription",
    "requiredAction", "dueDate", "knownRansomwareCampaignUse", "cwes",
)


class CisaKevCollector(Collector):
    source_name = SOURCE_NAME

    def collect(self, fetcher: Fetcher) -> Iterable[CollectedItem]:
        catalog = self._download(fetcher)
        entries = catalog.get("vulnerabilities")
        if not isinstance(entries, list):
            raise ValueError("Catalogue KEV inattendu : champ « vulnerabilities » absent")
        for entry in entries:
            if isinstance(entry, dict) and isinstance(entry.get("cveID"), str):
                payload = {key: entry[key] for key in KEPT_FIELDS if key in entry}
                yield CollectedItem(external_id=entry["cveID"], payload=payload)

    def _download(self, fetcher: Fetcher) -> dict[str, Any]:
        error: Exception | None = None
        for url in FEED_URLS:
            try:
                data = fetcher.get(url, headers={"Accept": "application/json"}).json()
            except Exception as exc:  # noqa: BLE001 - on tente le miroir officiel
                error = exc
                continue
            if isinstance(data, dict):
                return data
        raise RuntimeError(f"Catalogue KEV indisponible : {error}")


def to_vulnerability(payload: dict[str, Any]) -> Vulnerability | None:
    try:
        return Vulnerability.model_validate(
            {
                "cve_id": payload["cveID"],
                "vendor_project": payload["vendorProject"],
                "product": payload["product"],
                "name": payload["vulnerabilityName"],
                "short_description": payload["shortDescription"],
                "required_action": payload["requiredAction"],
                "date_added": payload["dateAdded"],
                "due_date": payload.get("dueDate") or None,
                "known_ransomware_use": payload.get("knownRansomwareCampaignUse") == "Known",
                "cwes": [c for c in payload.get("cwes", []) if isinstance(c, str)],
                "source_name": SOURCE_NAME,
                "source_url": CATALOG_URL,
            }
        )
    except (KeyError, ValueError, ValidationError):
        return None
