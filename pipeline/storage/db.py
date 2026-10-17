"""Connexion SQLite et migrations versionnées."""

# Module standard d'accès à SQLite
import sqlite3

# Gestion des dates et fuseaux horaires UTC
from datetime import UTC, datetime

# Manipulation des chemins de fichiers de migration
from pathlib import Path

# Répertoire contenant les fichiers de migration SQL
MIGRATIONS_DIR: Path = Path(__file__).parent / "migrations"


def connect(path: str | Path) -> sqlite3.Connection:
    """Ouvre la base (``":memory:"`` accepté) avec les clés étrangères actives."""
    # Crée le dossier parent si la base est un fichier sur disque
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    # Établit la connexion SQLite
    conn: sqlite3.Connection = sqlite3.connect(str(path))
    # Active l'accès aux colonnes par leur nom
    conn.row_factory = sqlite3.Row
    # Active la vérification des contraintes de clés étrangères
    conn.execute("PRAGMA foreign_keys = ON")
    # Retourne la connexion configurée
    return conn


def available_migrations() -> list[tuple[int, Path]]:
    """Liste et ordonne tous les scripts de migration disponibles."""
    # Liste des tuples (numéro_version, chemin_fichier)
    migrations: list[tuple[int, Path]] = []
    # Parcourt les fichiers SQL triés par nom
    for path in sorted(MIGRATIONS_DIR.glob("*.sql")):
        # Extrait le numéro de version depuis le préfixe du nom de fichier
        version: int = int(path.name.split("_", 1)[0])
        # Ajoute la migration à la liste
        migrations.append((version, path))
    # Liste de tous les numéros de version
    versions: list[int] = [version for version, _ in migrations]
    # Vérifie l'absence de doublons de version
    if len(versions) != len(set(versions)):
        raise RuntimeError("Deux migrations portent le même numéro de version.")
    # Retourne la liste des migrations validées
    return migrations


def current_version(conn: sqlite3.Connection) -> int:
    """Récupère le numéro de version de schéma actuel dans la base."""
    # Crée la table de suivi des migrations si elle n'existe pas encore
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations ("
        "version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)"
    )
    # Récupère la version maximale enregistrée
    row = conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()
    # Retourne la version courante ou 0 si aucune migration n'a été appliquée
    return int(row[0]) if row[0] is not None else 0


def migrate(conn: sqlite3.Connection) -> list[int]:
    """Applique les migrations manquantes, chacune dans une transaction. Renvoie les versions."""
    # Liste des versions nouvellement appliquées
    applied: list[int] = []
    # Récupère la version actuelle du schéma
    version: int = current_version(conn)
    # Parcourt les migrations disponibles
    for number, path in available_migrations():
        # Ignore les migrations déjà appliquées
        if number <= version:
            continue
        # Lit le script SQL de la migration
        script: str = path.read_text(encoding="utf-8")
        try:
            # Démarre une transaction
            conn.execute("BEGIN")
            # Exécute chaque instruction SQL du script
            for statement in _split_statements(script):
                conn.execute(statement)
            # Enregistre la migration dans la table de suivi
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) "
                "VALUES (?, ?, ?)",
                (number, path.name, datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")),
            )
            # Valide la transaction
            conn.execute("COMMIT")
        except Exception:
            # Annule les modifications en cas d'erreur
            conn.execute("ROLLBACK")
            # Relance l'exception
            raise
        # Enregistre la version appliquée
        applied.append(number)
    # Retourne la liste des versions appliquées
    return applied


def _split_statements(script: str) -> list[str]:
    """Découpe un script SQL en instructions complètes individuelles."""
    # Liste des instructions extraites
    statements: list[str] = []
    # Tampon de construction de l'instruction courante
    buffer: str = ""
    # Parcourt chaque ligne du script SQL
    for line in script.splitlines(keepends=True):
        # Ignore les lignes de commentaires purs
        if line.strip().startswith("--"):
            continue
        # Concatène la ligne au tampon
        buffer += line
        # Vérifie si l'instruction SQL est syntaxiquement complète
        if sqlite3.complete_statement(buffer):
            # Ajoute l'instruction si elle n'est pas vide
            if buffer.strip():
                statements.append(buffer.strip())
            # Réinitialise le tampon
            buffer = ""
    # Lève une erreur si des fragments SQL non terminés subsistent
    if buffer.strip():
        raise ValueError("Instruction SQL incomplète dans une migration.")
    # Retourne la liste des instructions SQL
    return statements
