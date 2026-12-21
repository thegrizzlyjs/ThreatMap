"""Configuration globale et garde-fou réseau hermétique pour la suite pytest."""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from pipeline.stockage import Depot, ouvrir_depot


@pytest.fixture(autouse=True)
def no_external_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    """Interdit toute ouverture de connexion socket vers l'extérieur durant les tests.

    Args:
        monkeypatch: Fixture pytest qui restaure les substitutions après le test.
    """

    def block_socket(*args: object, **kwargs: object) -> None:
        """Lève une erreur explicite lors de toute tentative de connexion socket.

        Args:
            *args: Arguments positionnels de l'appel intercepté.
            **kwargs: Arguments nommés de l'appel intercepté.

        Raises:
            RuntimeError: À chaque tentative de connexion réseau.
        """
        raise RuntimeError("Tentative d'appel réseau externe non autorisée lors des tests.")

    monkeypatch.setattr("socket.socket.connect", block_socket)
    monkeypatch.setattr("socket.socket.connect_ex", block_socket)
    monkeypatch.setattr("socket.create_connection", block_socket)


@pytest.fixture
def depot_isole() -> Iterator[Depot]:
    """Fournit un dépôt SQLite en mémoire et garantit sa fermeture en fin de test.

    Yields:
        Dépôt en mémoire fermé à la fin du test.
    """
    depot = ouvrir_depot(":memory:")
    try:
        yield depot
    finally:
        depot.conn.close()


@pytest.fixture
def flux_http() -> dict[str, Any]:
    """Retourne les charges utiles statiques des flux simulés pour tests hors ligne.

    Returns:
        Charges utiles locales indexées par source.
    """
    racine = Path(__file__).parent / "fixtures"
    return {
        "ransomware_live": json.loads((racine / "ransomware_live/victims_fr.json").read_text()),
        "cisa_kev": json.loads((racine / "cisa_kev/kev_sample.json").read_text()),
        "cert_fr": (racine / "cert_fr/alerte_feed.xml").read_bytes(),
    }
