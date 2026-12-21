"""Gestion persistante du droit de réponse et des exclusions de publication."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from typing import Protocol
from uuid import uuid4

from pipeline.audit import DepotAudit, JournalAudit
from pipeline.securite import SecuriteDonnees


class DepotExclusions(DepotAudit, Protocol):
    """Expose les opérations nécessaires au retrait et à sa traçabilité."""

    conn: sqlite3.Connection
    securite: SecuriteDonnees | None

    def empreintes_exclusions_actives(self) -> set[str]:
        """Retourne les empreintes des retraits actifs et non expirés.

        Returns:
            Empreintes des retraits applicables à la publication.
        """


class GestionExclusions:
    """Inscrit les demandes de retrait sous forme de HMAC, sans stocker la cible."""

    def __init__(self, repo: DepotExclusions, securite: SecuriteDonnees) -> None:
        """Configure le dépôt et la clé de pseudonymisation des exclusions.

        Args:
            repo: Dépôt SQLite du pipeline.
            securite: Service de pseudonymisation des exclusions.
        """
        self._repo = repo
        self._securite = securite
        self._repo.securite = securite

    def exclure(
        self,
        identifiant_cible: str,
        *,
        motif: str,
        identifiant_operateur: str,
        date_expiration: datetime | None = None,
    ) -> str:
        """Enregistre une exclusion pseudonymisée et son événement d'audit.

        Args:
            identifiant_cible: Identifiant de l'entité à exclure (jamais stocké en clair).
            motif: Justification administrative ou juridique du retrait.
            identifiant_operateur: Identifiant pseudonyme de l'opérateur validant l'action.
            date_expiration: Échéance optionnelle horodatée (avec fuseau horaire) du retrait.

        Returns:
            Identifiant unique (UUID) de l'exclusion enregistrée.

        Raises:
            ValueError: Si la cible, le motif ou le fuseau d'expiration est invalide.
            RuntimeError: Si l'enregistrement persisté ne peut être relu après insertion.
        """
        if not identifiant_cible or not motif.strip():
            raise ValueError("La cible et le motif de l'exclusion sont obligatoires.")
        expiration = _formater_date(date_expiration)
        empreinte = self._securite.pseudonymiser_identifiant(identifiant_cible)
        identifiant_exclusion = str(uuid4())
        connexion = self._repo.conn
        _ouvrir_point_sauvegarde(connexion)
        try:
            connexion.execute(
                "INSERT INTO exclusions_droit_reponse "
                "(id_exclusion, empreinte_cible, motif, date_demande, date_expiration, statut) "
                "VALUES (?, ?, ?, ?, ?, 'ACTIF') "
                "ON CONFLICT (empreinte_cible) DO UPDATE SET motif = excluded.motif, "
                "date_demande = excluded.date_demande, date_expiration = excluded.date_expiration, "
                "statut = 'ACTIF'",
                (
                    identifiant_exclusion,
                    empreinte,
                    motif,
                    datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    expiration,
                ),
            )
            ligne = connexion.execute(
                "SELECT id_exclusion FROM exclusions_droit_reponse WHERE empreinte_cible = ?",
                (empreinte,),
            ).fetchone()
            if ligne is None:
                raise RuntimeError("L'exclusion n'a pas été persistée.")
            JournalAudit(self._repo).enregistrer(
                identifiant_operateur=identifiant_operateur,
                type_operation="EXCLUSION_AJOUTEE",
                empreinte_enregistrement=empreinte,
            )
            _fermer_point_sauvegarde(connexion)
            return str(ligne[0])
        except Exception:
            _annuler_point_sauvegarde(connexion)
            raise

    def revoquer(self, identifiant_exclusion: str, *, identifiant_operateur: str) -> None:
        """Révoque une exclusion existante et journalise le changement de statut.

        Args:
            identifiant_exclusion: Identifiant UUID de la règle d'exclusion à révoquer.
            identifiant_operateur: Identifiant pseudonyme de l'opérateur effectuant la révocation.

        Raises:
            KeyError: Si aucune exclusion ne correspond à ``identifiant_exclusion``.
        """
        connexion = self._repo.conn
        _ouvrir_point_sauvegarde(connexion)
        try:
            ligne = connexion.execute(
                "SELECT empreinte_cible, statut FROM exclusions_droit_reponse "
                "WHERE id_exclusion = ?",
                (identifiant_exclusion,),
            ).fetchone()
            if ligne is None:
                raise KeyError("Exclusion inconnue.")
            if ligne["statut"] == "ACTIF":
                connexion.execute(
                    "UPDATE exclusions_droit_reponse SET statut = 'REVOQUE' WHERE id_exclusion = ?",
                    (identifiant_exclusion,),
                )
                JournalAudit(self._repo).enregistrer(
                    identifiant_operateur=identifiant_operateur,
                    type_operation="EXCLUSION_REVOQUEE",
                    empreinte_enregistrement=str(ligne["empreinte_cible"]),
                )
            _fermer_point_sauvegarde(connexion)
        except Exception:
            _annuler_point_sauvegarde(connexion)
            raise

    def empreintes_actives(self) -> set[str]:
        """Retourne les empreintes des exclusions actives et non expirées.

        Returns:
            Ensemble des empreintes HMAC actuellement opposables à l'export.
        """
        return self._repo.empreintes_exclusions_actives()


def _formater_date(valeur: datetime | None) -> str | None:
    """Convertit une expiration horodatée en UTC ou retourne None.

    Args:
        valeur: Valeur d'entrée avant traitement.

    Returns:
        Date sérialisée ou None en l'absence d'échéance.

    Raises:
        ValueError: Si l'échéance ne précise aucun fuseau horaire.
    """
    if valeur is None:
        return None
    if valeur.tzinfo is None:
        raise ValueError("La date d'expiration doit inclure son fuseau horaire.")
    return valeur.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ouvrir_point_sauvegarde(connexion: sqlite3.Connection) -> None:
    """Ouvre le point de sauvegarde transactionnel des exclusions.

    Args:
        connexion: Connexion SQLite portant le point de sauvegarde.
    """
    connexion.execute("SAVEPOINT gestion_exclusion")


def _fermer_point_sauvegarde(connexion: sqlite3.Connection) -> None:
    """Valide et libère le point de sauvegarde des exclusions.

    Args:
        connexion: Connexion SQLite portant le point de sauvegarde.
    """
    connexion.execute("RELEASE SAVEPOINT gestion_exclusion")


def _annuler_point_sauvegarde(connexion: sqlite3.Connection) -> None:
    """Annule les écritures effectuées depuis le point de sauvegarde.

    Args:
        connexion: Connexion SQLite portant le point de sauvegarde.
    """
    if connexion.in_transaction:
        connexion.execute("ROLLBACK TO SAVEPOINT gestion_exclusion")
        connexion.execute("RELEASE SAVEPOINT gestion_exclusion")


__all__ = ["GestionExclusions"]
