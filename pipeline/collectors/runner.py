"""Exécution journalisée d'un collecteur."""

import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import httpx

from pipeline.collectors.base import Collector
from pipeline.collectors.http import FetchedResponse, Fetcher
from pipeline.sources import is_source_enabled, load_source_statuses
from pipeline.storage import Repository

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RunResult:
    source: str
    status: str
    items_seen: int = 0
    items_new: int = 0
    reason: str | None = None


def run_collector(
    collector: Collector,
    repo: Repository,
    *,
    transport: httpx.BaseTransport | None = None,
    fetcher: Fetcher | None = None,
) -> RunResult:
    """Exécute un collecteur si sa source est validée ; ne lève jamais d'exception.

    Les éléments sont enregistrés au fur et à mesure : une erreur en cours de collecte
    n'efface pas ce qui a déjà été stocké, et la collecte suivante reprend sans doublon.
    """
    settings = collector.settings
    source = collector.source_name
    statuses = load_source_statuses(settings.sources_file)
    enabled, reason = is_source_enabled(source, statuses, settings.disabled_sources)
    if enabled:
        problem = collector.check_configuration()
        if problem:
            enabled, reason = False, problem
    if not enabled:
        logger.info("Source %s ignorée : %s", source, reason)
        run_id = repo.start_collector_run(source, status="skipped")
        repo.finish_collector_run(run_id, status="skipped", error=reason)
        repo.commit()
        return RunResult(source=source, status="skipped", reason=reason)

    fetcher = fetcher or Fetcher(
        user_agent=settings.user_agent,
        delay=settings.request_delay,
        max_retries=settings.max_retries,
        timeout=settings.timeout,
        transport=transport,
    )
    run_id = repo.start_collector_run(source)
    repo.commit()
    seen = new = 0
    status, error = "success", None
    logger.info("Collecte %s : début", source)
    try:
        with fetcher:
            for item in collector.collect(fetcher):
                seen += 1
                payload = json.dumps(item.payload, ensure_ascii=False, sort_keys=True)
                _, created = repo.insert_raw_item(
                    source=source, external_id=item.external_id, payload=payload
                )
                new += int(created)
                if seen % 100 == 0:
                    repo.commit()
    except Exception as exc:  # noqa: BLE001 - une source en échec ne bloque pas les autres
        status, error = "failed", f"{type(exc).__name__}: {exc}"
        logger.error("Collecte %s : échec (%s)", source, error)
    finally:
        _archive_responses(settings.raw_dir, source, fetcher.responses)
        repo.finish_collector_run(
            run_id, status=status, items_seen=seen, items_new=new,
            responses=len(fetcher.responses), error=error,
        )
        repo.commit()
    logger.info("Collecte %s : %s, %d éléments dont %d nouveaux", source, status, seen, new)
    return RunResult(source=source, status=status, items_seen=seen, items_new=new, reason=error)


def _archive_responses(raw_dir: Path, source: str, responses: list[FetchedResponse]) -> None:
    """Archive localement chaque réponse brute sous son empreinte (jamais publiée)."""
    if not responses:
        return
    folder = raw_dir / _slug(source) / datetime.now(UTC).strftime("%Y-%m-%d")
    folder.mkdir(parents=True, exist_ok=True)
    for response in responses:
        path = folder / f"{response.sha256}.raw"
        if not path.exists():
            path.write_bytes(response.content)


def _slug(name: str) -> str:
    return "".join(char if char.isalnum() else "-" for char in name.lower()).strip("-")
