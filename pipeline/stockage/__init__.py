"""Couche de stockage SQLite et persistance des données."""

from pipeline.securite import SecuriteDonnees
from pipeline.stockage.base_donnees import (
    DOSSIER_MIGRATIONS,
    MIGRATIONS_DIR,
    MoteurMigration,
    checkpoint_wal,
    connecter,
    migrations_disponibles,
    migrer,
    version_actuelle,
)
from pipeline.stockage.depot import Depot
from pipeline.stockage.enregistrements import (
    EnregistrementElementBrut,
    EnregistrementEvenementVerification,
    EnregistrementExecutionCollecteur,
    EnregistrementIncident,
    EnregistrementOrganisation,
    EnregistrementSourceIncident,
)


def ouvrir_depot(
    chemin: str = ":memory:", securite: SecuriteDonnees | None = None
) -> Depot:
    """Ouvre une connexion SQLite, applique les migrations et retourne un dépôt prêt à l'emploi."""
    conn = connecter(chemin)
    migrer(conn)
    return Depot(conn, securite)


__all__ = [
    "DOSSIER_MIGRATIONS",
    "Depot",
    "EnregistrementElementBrut",
    "EnregistrementEvenementVerification",
    "EnregistrementExecutionCollecteur",
    "EnregistrementIncident",
    "EnregistrementOrganisation",
    "EnregistrementSourceIncident",
    "MIGRATIONS_DIR",
    "MoteurMigration",
    "SecuriteDonnees",
    "checkpoint_wal",
    "connecter",
    "migrations_disponibles",
    "migrer",
    "ouvrir_depot",
    "version_actuelle",
]
