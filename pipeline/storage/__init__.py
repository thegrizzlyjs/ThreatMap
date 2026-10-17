"""Stockage : SQLite aujourd'hui, remplaçable par PostgreSQL via cette seule couche."""

from pipeline.storage.db import connect, migrate
from pipeline.storage.repository import Repository


def open_repository(path: str) -> Repository:
    conn = connect(path)
    migrate(conn)
    return Repository(conn)


__all__ = ["Repository", "connect", "migrate", "open_repository"]
