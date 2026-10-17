from collections.abc import Callable
from pathlib import Path

import httpx

from pipeline.collectors.cisa_kev import CisaKevCollector, to_vulnerability
from pipeline.collectors.runner import RunResult, run_collector
from pipeline.config import Settings
from pipeline.storage import Repository, open_repository
from pipeline.vulnerabilities import build_vulnerabilities

FIXTURE = Path(__file__).parent / "fixtures" / "cisa_kev" / "kev_sample.json"
ROOT = Path(__file__).resolve().parent.parent
Handler = Callable[[httpx.Request], httpx.Response]


def run(tmp_path: Path, handler: Handler) -> tuple[RunResult, Repository, list[httpx.Request]]:
    requests: list[httpx.Request] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return handler(request)

    settings = Settings(
        sources_file=ROOT / "SOURCES.md", raw_dir=tmp_path, request_delay=0.0, max_retries=0
    )
    repo = open_repository(":memory:")
    result = run_collector(CisaKevCollector(settings), repo, transport=httpx.MockTransport(wrapped))
    return result, repo, requests


def ok(_: httpx.Request) -> httpx.Response:
    return httpx.Response(200, content=FIXTURE.read_bytes())


def test_collects_and_builds_vulnerabilities(tmp_path: Path) -> None:
    result, repo, requests = run(tmp_path, ok)
    assert result.status == "success" and result.items_new == 3
    assert requests[0].url.host == "www.cisa.gov"
    assert build_vulnerabilities(repo) == 3
    assert build_vulnerabilities(repo) == 0
    vulns = repo.list_vulnerabilities()
    assert len(vulns) == 3
    assert any(v.known_ransomware_use for v in vulns)
    assert "latitude" not in vulns[0].model_dump()


def test_falls_back_to_official_github_mirror(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "www.cisa.gov":
            return httpx.Response(403)
        return ok(request)

    result, _, requests = run(tmp_path, handler)
    assert result.status == "success"
    assert [r.url.host for r in requests] == ["www.cisa.gov", "raw.githubusercontent.com"]


def test_invalid_entry_is_ignored() -> None:
    assert to_vulnerability({"cveID": "CVE-2026-0001"}) is None
