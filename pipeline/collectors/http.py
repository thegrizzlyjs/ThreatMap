"""Client HTTP poli : délai entre requêtes, reprises bornées, empreinte des réponses."""

import hashlib
import logging
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

import httpx

logger = logging.getLogger(__name__)

RETRYABLE_STATUS = {429, 500, 502, 503, 504}


@dataclass(frozen=True)
class FetchedResponse:
    url: str
    status_code: int
    content: bytes
    sha256: str
    content_type: str

    def json(self) -> Any:
        return httpx.Response(200, content=self.content).json()

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")


@dataclass
class Fetcher:
    """Toutes les requêtes d'un collecteur passent par ici.

    - au moins ``delay`` secondes entre deux requêtes ;
    - au plus ``max_retries`` reprises (réseau, 429, 5xx), ``Retry-After`` respecté ;
    - chaque réponse est conservée avec son empreinte SHA-256 pour être archivée.
    """

    user_agent: str
    delay: float = 1.0
    max_retries: int = 3
    timeout: float = 30.0
    transport: httpx.BaseTransport | None = None
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.monotonic
    responses: list[FetchedResponse] = field(default_factory=list)
    _last_request: float | None = None
    _client: httpx.Client | None = None

    def __enter__(self) -> "Fetcher":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    @property
    def client(self) -> httpx.Client:
        if self._client is None:
            self._client = httpx.Client(
                headers={"User-Agent": self.user_agent},
                timeout=self.timeout,
                follow_redirects=True,
                transport=self.transport,
            )
        return self._client

    def get(
        self,
        url: str,
        *,
        params: Mapping[str, str | int] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> FetchedResponse:
        attempt = 0
        while True:
            self._wait_turn()
            try:
                response = self.client.get(url, params=params, headers=headers)
            except httpx.TransportError as error:
                if attempt >= self.max_retries:
                    raise
                attempt += 1
                wait = self._backoff(attempt)
                logger.warning("Erreur réseau sur %s (%s), reprise %d dans %.1fs",
                               url, type(error).__name__, attempt, wait)
                self.sleep(wait)
                continue
            if response.status_code in RETRYABLE_STATUS and attempt < self.max_retries:
                attempt += 1
                wait = _retry_after(response) or self._backoff(attempt)
                logger.warning("HTTP %d sur %s, reprise %d dans %.1fs",
                               response.status_code, url, attempt, wait)
                self.sleep(wait)
                continue
            response.raise_for_status()
            fetched = FetchedResponse(
                url=str(response.url),
                status_code=response.status_code,
                content=response.content,
                sha256=hashlib.sha256(response.content).hexdigest(),
                content_type=response.headers.get("content-type", ""),
            )
            self.responses.append(fetched)
            return fetched

    def _wait_turn(self) -> None:
        now = self.clock()
        if self._last_request is not None:
            remaining = self.delay - (now - self._last_request)
            if remaining > 0:
                self.sleep(remaining)
        self._last_request = self.clock()

    def _backoff(self, attempt: int) -> float:
        return float(min(60.0, max(self.delay, 1.0) * 2 ** (attempt - 1)))


def _retry_after(response: httpx.Response) -> float | None:
    value = response.headers.get("retry-after")
    if value is None:
        return None
    try:
        return min(300.0, max(0.0, float(value)))
    except ValueError:
        return None
