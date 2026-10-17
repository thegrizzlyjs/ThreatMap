from pathlib import Path

import httpx

from pipeline.advisories import build_advisories
from pipeline.collectors.cert_fr import CertFrCollector, excerpt, parse_feed
from pipeline.collectors.runner import run_collector
from pipeline.config import Settings
from pipeline.storage import open_repository

FIXTURE = Path(__file__).parent / "fixtures" / "cert_fr" / "alerte_feed.xml"
ROOT = Path(__file__).resolve().parent.parent


def test_parse_feed_keeps_short_extract_only() -> None:
    items = parse_feed(FIXTURE.read_bytes(), "alerte")
    assert [i["url"] for i in items] == [
        "https://www.cert.ssi.gouv.fr/alerte/CERTFR-2024-ALE-004/",
        "https://www.cert.ssi.gouv.fr/alerte/CERTFR-2015-ALE-009/",
    ]
    first = items[0]
    assert first["published_at"] == "2024-02-09"
    assert first["cves"] == ["CVE-2024-21762"]
    assert len(first["excerpt"]) <= 280 and first["excerpt"].endswith("…")
    assert "site officiel" not in first["excerpt"]
    assert first["excerpt"].startswith("[Mise à jour du 19 mars 2024]")


def test_collector_and_build(tmp_path: Path) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, content=FIXTURE.read_bytes())

    settings = Settings(sources_file=ROOT / "SOURCES.md", raw_dir=tmp_path, request_delay=0.0)
    repo = open_repository(":memory:")
    result = run_collector(CertFrCollector(settings), repo, transport=httpx.MockTransport(handler))
    assert result.status == "success"
    assert [r.url.path for r in requests] == ["/alerte/feed/", "/avis/feed/"]
    assert result.items_new == 2  # même fixture pour les deux flux : pas de doublon
    assert build_advisories(repo) == 2
    advisories = repo.list_advisories()
    assert advisories[0].source_name == "CERT-FR"


def test_excerpt_short_text_unchanged() -> None:
    assert excerpt("Court.") == "Court."
