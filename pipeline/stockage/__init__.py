"""Couche de stockage SQLite et persistance des données."""

from pipeline.stockage.base_donnees import (
    DOSSIER_MIGRATIONS,
    MIGRATIONS_DIR,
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


def ouvrir_depot(chemin: str = ":memory:") -> Depot:
    """Ouvre une connexion SQLite, applique les migrations et retourne un dépôt prêt à l'emploi."""
    conn = connecter(chemin)
    migrer(conn)
    return Depot(conn)


__all__ = [
    "EnregistrementExecutionCollecteur",
    "DOSSIER_MIGRATIONS",
    "Depot",
    "EnregistrementElementBrut",
    "EnregistrementEvenementVerification",
    "EnregistrementExecutionCollecteur",
    "EnregistrementIncident",
    "EnregistrementOrganisation",
    "EnregistrementSourceIncident",
    "EnregistrementIncident",
    "EnregistrementSourceIncident",
    "MIGRATIONS_DIR",
    "EnregistrementOrganisation",
    "EnregistrementElementBrut",
    "Depot",
    "EnregistrementEvenementVerification",
    "migrations_disponibles",
    "connecter",
    "connecter",
    "version_actuelle",
    "migrer",
    "migrations_disponibles",
    "migrer",
    "ouvrir_depot",
    "ouvrir_depot",
    "version_actuelle",
]
