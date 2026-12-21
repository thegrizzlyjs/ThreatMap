"""Journal d'audit append-only des opérations de conformité."""

from __future__ import annotations

from typing import Protocol


class DepotAudit(Protocol):
    """Contrat minimal d'écriture dans le journal d'audit relationnel."""

    def ajouter_evenement_audit(
        self,
        *,
        identifiant_operateur: str,
        type_operation: str,
        empreinte_enregistrement: str,
    ) -> int:
        """Insère un événement dans le journal d'audit.

        Args:
            identifiant_operateur: Identifiant pseudonyme de l'opérateur.
            type_operation: Nature de l'opération à journaliser.
            empreinte_enregistrement: Empreinte SHA-256 de l'enregistrement.

        Returns:
            Identifiant de la ligne insérée dans le journal.
        """


class JournalAudit:
    """Enregistre les opérations sensibles sans conserver leur identifiant source."""

    def __init__(self, depot: DepotAudit) -> None:
        """Relie le journal d'audit au dépôt persistant.

        Args:
            depot: Dépôt utilisé pour la persistance.
        """
        self._depot = depot

    def enregistrer(
        self,
        *,
        identifiant_operateur: str,
        type_operation: str,
        empreinte_enregistrement: str,
    ) -> int:
        """Valide et persiste l'empreinte d'une opération sensible.

        Args:
            identifiant_operateur: Identifiant pseudonyme de l'opérateur.
            type_operation: Libellé de l'opération tracée (ajout, révocation, etc.).
            empreinte_enregistrement: Empreinte SHA-256 hexadécimale sur 64 caractères.

        Returns:
            Identifiant numérique de l'événement inséré dans ``audit_log``.

        Raises:
            ValueError: Si l'opérateur, le type ou le format de l'empreinte est invalide.
        """
        if not identifiant_operateur.strip() or not type_operation.strip():
            raise ValueError("L'opérateur et le type d'opération sont obligatoires.")
        if len(empreinte_enregistrement) != 64:
            raise ValueError("L'empreinte d'audit doit être une empreinte SHA-256 hexadécimale.")
        return self._depot.ajouter_evenement_audit(
            identifiant_operateur=identifiant_operateur,
            type_operation=type_operation,
            empreinte_enregistrement=empreinte_enregistrement,
        )


__all__ = ["JournalAudit"]
