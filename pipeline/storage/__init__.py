"""Stockage : SQLite aujourd'hui, remplaçable par PostgreSQL via cette seule couche."""

# Fonctions d'ouverture de connexion et d'exécution des migrations de schéma
from pipeline.storage.db import connect, migrate

# Classe d'accès aux données persistées
from pipeline.storage.repository import Repository


def open_repository(path: str) -> Repository:
    """Ouvre une base SQLite, applique les migrations et retourne le repository."""
    # Établit la connexion avec la base de données SQLite
    conn = connect(path)
    # Applique les migrations SQL nécessaires
    migrate(conn)
    # Instancie et retourne la couche d'accès aux données
    return Repository(conn)


# Déclaration des symboles exportés publiquement par le module
__all__: list[str] = ["Repository", "connect", "migrate", "open_repository"]
