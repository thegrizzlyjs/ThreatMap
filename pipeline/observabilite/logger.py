"""Journalisation structurée JSON pour le pipeline ThreatMap."""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime


class FormateurJson(logging.Formatter):
    """Formate chaque événement avec les champs requis pour l'observabilité."""

    def format(self, record: logging.LogRecord) -> str:
        """Sérialise un enregistrement de journal au format JSON compact.

        Args:
            record: Enregistrement de journalisation standard à formater.

        Returns:
            Chaîne JSON sur une ligne incluant horodatage, niveau et message.
        """
        entree = {
            "timestamp": datetime.fromtimestamp(record.created, UTC)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z"),
            "level": record.levelname,
            "collector": getattr(record, "collector", "-"),
            "run_id": str(getattr(record, "run_id", "-")),
            "message": record.getMessage(),
        }
        return json.dumps(entree, ensure_ascii=False, separators=(",", ":"))


def configurer_journalisation(niveau: int = logging.INFO) -> None:
    """Configure la racine de journalisation pour écrire des événements JSON sur stdout.

    Args:
        niveau: Seuil de journalisation minimal appliqué au logger racine.
    """
    root = logging.getLogger()
    root.handlers.clear()
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(FormateurJson())
    root.addHandler(handler)
    root.setLevel(niveau)
