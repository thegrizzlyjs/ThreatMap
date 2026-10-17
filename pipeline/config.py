"""Configuration par variables d'environnement (voir ``.env.example``)."""

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_USER_AGENT = "CyberCarteFR/0.1 (+https://github.com/thegrizzlyjs/ThreatMap)"


@dataclass(frozen=True)
class Settings:
    db_path: str = "data/cybercarte.sqlite3"
    raw_dir: Path = Path("data/raw")
    export_dir: Path = Path("web/data")
    sources_file: Path = Path("SOURCES.md")
    request_delay: float = 1.0
    max_retries: int = 3
    timeout: float = 30.0
    user_agent: str = DEFAULT_USER_AGENT
    disabled_sources: frozenset[str] = field(default_factory=frozenset)
    ransomware_live_api_key: str | None = None

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Settings":
        env = os.environ if env is None else env
        disabled = env.get("CYBERCARTE_DISABLED_SOURCES", "")
        return cls(
            db_path=env.get("CYBERCARTE_DB_PATH", cls.db_path),
            raw_dir=Path(env.get("CYBERCARTE_RAW_DIR", str(cls.raw_dir))),
            export_dir=Path(env.get("CYBERCARTE_EXPORT_DIR", str(cls.export_dir))),
            sources_file=Path(env.get("CYBERCARTE_SOURCES_FILE", str(cls.sources_file))),
            request_delay=float(env.get("CYBERCARTE_REQUEST_DELAY", cls.request_delay)),
            max_retries=int(env.get("CYBERCARTE_MAX_RETRIES", cls.max_retries)),
            timeout=float(env.get("CYBERCARTE_TIMEOUT", cls.timeout)),
            user_agent=env.get("CYBERCARTE_USER_AGENT", cls.user_agent),
            disabled_sources=frozenset(
                name.strip().lower() for name in disabled.split(",") if name.strip()
            ),
            ransomware_live_api_key=env.get("RANSOMWARE_LIVE_API_KEY") or None,
        )
