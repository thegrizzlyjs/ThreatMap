"""Configuration globale et garde-fou réseau hermétique pour la suite pytest."""

from collections.abc import Iterator
from typing import Any

import pytest

from pipeline.demonstration import flux_demonstration
from pipeline.stockage import Depot, ouvrir_depot


@pytest.fixture(autouse=True)
def no_external_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    """Interdit toute ouverture de connexion socket vers l'extérieur durant les tests."""

    def block_socket(*args: object, **kwargs: object) -> None:
        """Lève une erreur explicite lors de toute tentative de connexion socket."""
        raise RuntimeError("Tentative d'appel réseau externe non autorisée lors des tests.")

    monkeypatch.setattr("socket.socket.connect", block_socket)
    monkeypatch.setattr("socket.socket.connect_ex", block_socket)
    monkeypatch.setattr("socket.create_connection", block_socket)


@pytest.fixture
def depot_isole() -> Iterator[Depot]:
    """Fournit un dépôt SQLite en mémoire et garantit sa fermeture en fin de test."""
    depot = ouvrir_depot(":memory:")
    try:
        yield depot
    finally:
        depot.conn.close()


@pytest.fixture
def flux_demo_statiques() -> dict[str, Any]:
    """Retourne les charges utiles statiques des flux simulés pour tests hors ligne."""
    return flux_demonstration(seed=42)
