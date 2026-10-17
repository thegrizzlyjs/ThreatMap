import json
from datetime import date
from pathlib import Path

import httpx

from pipeline.collectors.http import Fetcher
from pipeline.collectors.ransomware_live import (
    RansomwareLiveCollector,
    extract_victims,
    normalize_domain,
    parse_claim,
    recent_months,
    to_incident,
)
from pipeline.collectors.runner import run_collector
from pipeline.config import Settings
from pipeline.storage import open_repository

FIXTURE = Path(__file__).parent / "fixtures" / "ransomware_live" / "victims_fr.json"
ROOT = Path(__file__).resolve().parent.parent


def settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "ransomware_live_api_key": "cle-de-test", "request_delay": 0.0,
        "sources_file": ROOT / "SOURCES.md",
    }
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


def transport(requests: list[httpx.Request]) -> httpx.MockTransport:
    body = FIXTURE.read_bytes()

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, content=body, headers={"content-type": "application/json"})

    return httpx.MockTransport(handler)


def collect(requests: list[httpx.Request]) -> list[dict[str, str]]:
    collector = RansomwareLiveCollector(settings(), months=1, today=date(2026, 10, 17))
    fetcher = Fetcher(user_agent="test", delay=0.0, transport=transport(requests))
    return [item.payload for item in collector.collect(fetcher)]


def test_requests_french_victims_with_api_key() -> None:
    requests: list[httpx.Request] = []
    collect(requests)
    assert len(requests) == 1
    request = requests[0]
    assert request.url.host == "api-pro.ransomware.live"
    assert request.url.path == "/victims/"
    assert dict(request.url.params) == {"country": "FR", "year": "2026", "month": "10"}
    assert request.headers["x-api-key"] == "cle-de-test"


def test_keeps_only_useful_public_fields() -> None:
    payloads = collect([])
    assert [p["victim"] for p in payloads] == ["Exemple Industrie", "mairie-exemple.fr"]
    serialized = json.dumps(payloads)
    for forbidden in ("screenshot", "infostealer", "description", "onion", "IGNORE"):
        assert forbidden not in serialized
    assert payloads[1]["group"] == "autre-groupe"


def test_mapping_to_incident_is_a_claim() -> None:
    claims = [parse_claim(p) for p in collect([])]
    assert all(claim is not None for claim in claims)
    first = to_incident(claims[0])  # type: ignore[arg-type]
    assert first.verification_status == "claimed"
    assert first.organization == "Exemple Industrie"
    assert first.domain == "exemple-industrie.fr"
    assert first.group == "groupe-fictif"
    assert first.first_claim_date == date(2026, 10, 14)
    assert str(first.sources[0].url).startswith("https://www.ransomware.live/id/")
    second = to_incident(claims[1])  # type: ignore[arg-type]
    assert second.sector is None
    assert [s.type for s in second.sources] == ["claim_aggregator", "press"]


def test_missing_api_key_skips_without_request() -> None:
    requests: list[httpx.Request] = []
    collector = RansomwareLiveCollector(settings(ransomware_live_api_key=None))
    result = run_collector(collector, open_repository(":memory:"), transport=transport(requests))
    assert result.status == "skipped"
    assert requests == []


def test_runner_stores_items(tmp_path: Path) -> None:
    requests: list[httpx.Request] = []
    collector = RansomwareLiveCollector(
        settings(raw_dir=tmp_path), months=2, today=date(2026, 1, 5)
    )
    repo = open_repository(":memory:")
    result = run_collector(collector, repo, transport=transport(requests))
    assert result.status == "success"
    assert [dict(r.url.params)["month"] for r in requests] == ["01", "12"]
    assert result.items_new == 2


def test_helpers() -> None:
    assert recent_months(date(2026, 1, 31), 3) == [(2026, 1), (2025, 12), (2025, 11)]
    assert extract_victims({"victims": [{"victim": "x"}, "bruit"]}) == [{"victim": "x"}]
    assert normalize_domain("HTTPS://WWW.Exemple.fr/contact") == "exemple.fr"
    assert normalize_domain("abc.onion") is None
    assert normalize_domain("pas un domaine") is None
    assert parse_claim({"victim": "x"}) is None
