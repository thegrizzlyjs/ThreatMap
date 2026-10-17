import json
from collections.abc import Iterable
from pathlib import Path

import httpx
import pytest

from pipeline.collectors.base import CollectedItem, Collector
from pipeline.collectors.http import Fetcher
from pipeline.collectors.runner import run_collector
from pipeline.config import Settings
from pipeline.sources import is_source_enabled, load_source_statuses
from pipeline.storage import Repository, open_repository

ROOT = Path(__file__).resolve().parent.parent

SOURCES = """# SOURCES

| name | URL | status (to verify / validated / rejected) | check date |
|---|---|---|---|
| Fausse source | https://example.org | validated | 2026-10-17 |
| Source en attente | https://example.org | to verify | 2026-10-17 |
"""


class FakeCollector(Collector):
    source_name = "Fausse source"

    def collect(self, fetcher: Fetcher) -> Iterable[CollectedItem]:
        data = fetcher.get("https://example.org/items").json()
        for entry in data["items"]:
            yield CollectedItem(external_id=entry["id"], payload=entry)


class PendingCollector(FakeCollector):
    source_name = "Source en attente"


class FailingCollector(FakeCollector):
    def collect(self, fetcher: Fetcher) -> Iterable[CollectedItem]:
        yield CollectedItem(external_id="a", payload={"id": "a"})
        raise ValueError("format inattendu")


def no_sleep(_: float) -> None:
    return None


def make_settings(tmp_path: Path, **overrides: object) -> Settings:
    sources = tmp_path / "SOURCES.md"
    sources.write_text(SOURCES, encoding="utf-8")
    values: dict[str, object] = {
        "sources_file": sources, "raw_dir": tmp_path / "raw", "request_delay": 0.0,
    }
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


def items_transport(calls: list[httpx.Request]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"items": [{"id": "a"}, {"id": "b"}]})

    return httpx.MockTransport(handler)


@pytest.fixture
def repo() -> Repository:
    return open_repository(":memory:")


def test_fake_collector_runs_without_network(tmp_path: Path, repo: Repository) -> None:
    calls: list[httpx.Request] = []
    settings = make_settings(tmp_path)
    result = run_collector(FakeCollector(settings), repo, transport=items_transport(calls))
    assert (result.status, result.items_seen, result.items_new) == ("success", 2, 2)
    assert calls[0].headers["user-agent"].startswith("CyberCarteFR/")
    archived = list((tmp_path / "raw").rglob("*.raw"))
    assert len(archived) == 1
    assert json.loads(archived[0].read_bytes())["items"][0]["id"] == "a"

    second = run_collector(FakeCollector(settings), repo, transport=items_transport(calls))
    assert (second.items_seen, second.items_new) == (2, 0)
    runs = repo.list_collector_runs("Fausse source")
    assert [run.status for run in runs] == ["success", "success"]


def test_unvalidated_source_is_not_executed(tmp_path: Path, repo: Repository) -> None:
    calls: list[httpx.Request] = []
    result = run_collector(
        PendingCollector(make_settings(tmp_path)), repo, transport=items_transport(calls)
    )
    assert result.status == "skipped"
    assert calls == []
    assert repo.list_collector_runs()[0].status == "skipped"


def test_disabled_source_is_not_executed(tmp_path: Path, repo: Repository) -> None:
    calls: list[httpx.Request] = []
    settings = make_settings(tmp_path, disabled_sources=frozenset({"fausse source"}))
    result = run_collector(FakeCollector(settings), repo, transport=items_transport(calls))
    assert result.status == "skipped"
    assert calls == []


def test_failure_is_logged_and_keeps_collected_items(tmp_path: Path, repo: Repository) -> None:
    calls: list[httpx.Request] = []
    result = run_collector(
        FailingCollector(make_settings(tmp_path)), repo, transport=items_transport(calls)
    )
    assert result.status == "failed"
    assert result.reason == "ValueError: format inattendu"
    assert len(repo.list_unprocessed_raw_items("Fausse source")) == 1
    assert repo.list_collector_runs()[0].error == "ValueError: format inattendu"


def test_fetcher_retries_and_honours_retry_after() -> None:
    responses = iter([
        httpx.Response(429, headers={"Retry-After": "7"}),
        httpx.Response(503),
        httpx.Response(200, json={"ok": True}),
    ])
    sleeps: list[float] = []
    fetcher = Fetcher(
        user_agent="test", delay=0.0, max_retries=3, sleep=sleeps.append,
        transport=httpx.MockTransport(lambda request: next(responses)),
    )
    assert fetcher.get("https://example.org").json() == {"ok": True}
    assert sleeps == [7.0, 2.0]


def test_fetcher_gives_up_after_max_retries() -> None:
    fetcher = Fetcher(
        user_agent="test", delay=0.0, max_retries=1, sleep=no_sleep,
        transport=httpx.MockTransport(lambda request: httpx.Response(500)),
    )
    with pytest.raises(httpx.HTTPStatusError):
        fetcher.get("https://example.org")


def test_fetcher_waits_between_requests() -> None:
    now = [100.0]
    sleeps: list[float] = []
    fetcher = Fetcher(
        user_agent="test", delay=2.0, sleep=sleeps.append, clock=lambda: now[0],
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={})),
    )
    fetcher.get("https://example.org/1")
    now[0] += 0.5
    fetcher.get("https://example.org/2")
    assert sleeps == [1.5]


def test_repository_sources_file_lists_the_first_three_sources() -> None:
    statuses = load_source_statuses(ROOT / "SOURCES.md")
    for name in ("ransomware.live", "cert-fr", "cisa kev"):
        assert name in statuses
    assert is_source_enabled("absente", statuses) == (False, "absente de SOURCES.md")


def test_settings_from_env() -> None:
    settings = Settings.from_env({
        "CYBERCARTE_REQUEST_DELAY": "2.5",
        "CYBERCARTE_DISABLED_SOURCES": "CERT-FR, CISA KEV",
    })
    assert settings.request_delay == 2.5
    assert settings.disabled_sources == frozenset({"cert-fr", "cisa kev"})
    assert settings.ransomware_live_api_key is None
