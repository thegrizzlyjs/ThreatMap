"""Collecteur CERT-FR (flux RSS publics des alertes et avis).

Licence Ouverte 2.0 : attribution « Source : CERT-FR (ANSSI) » avec lien vers l'original.
On ne conserve que le titre, le lien, la date et un **court extrait** : jamais l'article entier.
"""

import html
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from time import struct_time
from typing import Any

import feedparser  # type: ignore[import-untyped]
from pydantic import ValidationError

from pipeline.collectors.base import CollectedItem, Collector
from pipeline.collectors.http import Fetcher
from pipeline.models import Advisory

SOURCE_NAME = "CERT-FR"
FEEDS = {
    "alerte": "https://www.cert.ssi.gouv.fr/alerte/feed/",
    "avis": "https://www.cert.ssi.gouv.fr/avis/feed/",
}
ALLOWED_HOSTS = ("https://www.cert.ssi.gouv.fr/", "https://cert.ssi.gouv.fr/",
                 "https://www.cert.cyber.gouv.fr/", "https://cert.cyber.gouv.fr/")
EXCERPT_LENGTH = 280
CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b")


class CertFrCollector(Collector):
    source_name = SOURCE_NAME

    def collect(self, fetcher: Fetcher) -> Iterable[CollectedItem]:
        for kind, url in FEEDS.items():
            response = fetcher.get(url, headers={"Accept": "application/rss+xml"})
            for payload in parse_feed(response.content, kind):
                yield CollectedItem(external_id=payload["url"], payload=payload)


def parse_feed(content: bytes, kind: str) -> list[dict[str, Any]]:
    feed = feedparser.parse(content)
    if feed.get("bozo") and not feed.get("entries"):
        raise ValueError("Flux CERT-FR illisible")
    items: list[dict[str, Any]] = []
    for entry in feed.get("entries", []):
        link = str(entry.get("link") or "")
        published = entry.get("published_parsed") or entry.get("updated_parsed")
        title = clean_text(str(entry.get("title") or ""))
        valid_date = isinstance(published, struct_time)
        if not link.startswith(ALLOWED_HOSTS) or not title or not valid_date:
            continue
        description = clean_text(str(entry.get("summary") or ""))
        items.append(
            {
                "kind": kind,
                "title": title[:300],
                "url": link,
                "published_at": datetime(*published[:6], tzinfo=UTC).date().isoformat(),
                "excerpt": excerpt(description),
                "cves": sorted(set(CVE_PATTERN.findall(f"{title} {description}"))),
            }
        )
    return items


def clean_text(value: str) -> str:
    text = html.unescape(re.sub(r"<[^>]+>", " ", value))
    text = text.replace("\\[", "[").replace("\\]", "]")
    return re.sub(r"\s+", " ", text).strip()


def excerpt(text: str, length: int = EXCERPT_LENGTH) -> str:
    if len(text) <= length:
        return text
    cut = text[: length - 1].rsplit(" ", 1)[0]
    return cut.rstrip(" ,;:.") + "…"


def to_advisory(payload: dict[str, Any]) -> Advisory | None:
    try:
        return Advisory.model_validate({**payload, "source_name": SOURCE_NAME})
    except ValidationError:
        return None
