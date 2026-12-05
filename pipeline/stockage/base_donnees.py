"""Connexion SQLite et migrations versionnées."""

# Module standard d'accès à SQLite
import sqlite3

# Gestion des dates et fuseaux horaires UTC
from datetime import UTC, datetime

# Manipulation des chemins de fichiers de migration
from pathlib import Path

# Répertoire contenant les fichiers de migration SQL
DOSSIER_MIGRATIONS: Path = Path(__file__).resolve().parent / "migrations"
MIGRATIONS_DIR: Path = DOSSIER_MIGRATIONS


def connecter(chemin: str | Path) -> sqlite3.Connection:
    """Ouvre la base (``":memory:"`` accepté) avec les clés étrangères actives."""
    # Crée le dossier parent si la base est un fichier sur disque
    if str(chemin) != ":memory:":
        Path(chemin).parent.mkdir(parents=True, exist_ok=True)
    # Établit la connexion SQLite
    conn: sqlite3.Connection = sqlite3.connect(str(chemin))
    # Active l'accès aux colonnes par leur nom
    conn.row_factory = sqlite3.Row
    if str(chemin) != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL")
    # Active la vérification des contraintes de clés étrangères
    conn.execute("PRAGMA foreign_keys = ON")
    # Retourne la connexion configurée
    return conn


def migrations_disponibles() -> list[tuple[int, Path]]:
    """Liste et ordonne tous les scripts de migration disponibles."""
    # Liste des tuples (numéro_version, chemin_fichier)
    migrations: list[tuple[int, Path]] = []
    # Parcourt les fichiers SQL triés par nom
    for chemin in sorted(DOSSIER_MIGRATIONS.glob("*.sql")):
        # Extrait le numéro de version depuis le préfixe du nom de fichier
        version: int = int(chemin.name.split("_", 1)[0])
        # Ajoute la migration à la liste
        migrations.append((version, chemin))
    # Liste de tous les numéros de version
    versions: list[int] = [version for version, _ in migrations]
    # Vérifie l'absence de doublons de version
    if len(versions) != len(set(versions)):
        raise RuntimeError("Deux migrations portent le même numéro de version.")
    # Retourne la liste des migrations validées
    return migrations


def version_actuelle(conn: sqlite3.Connection) -> int:
    """Récupère le numéro de version de schéma actuel dans la base."""
    # Crée la table de suivi des migrations si elle n'existe pas encore
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations ("
        "version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)"
    )
    # Récupère la version maximale enregistrée
    ligne = conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()
    # Retourne la version courante ou 0 si aucune migration n'a été appliquée
    return int(ligne[0]) if ligne[0] is not None else 0


def migrer(conn: sqlite3.Connection) -> list[int]:
    """Applique les migrations manquantes, chacune dans une transaction. Renvoie les versions."""
    # Liste des versions nouvellement appliquées
    appliquees: list[int] = []
    # Récupère la version actuelle du schéma
    version: int = version_actuelle(conn)
    # Parcourt les migrations disponibles
    for numero, chemin in migrations_disponibles():
        # Ignore les migrations déjà appliquées
        if numero <= version:
            continue
        # Lit le script SQL de la migration
        script: str = chemin.read_text(encoding="utf-8")
        try:
            # Démarre une transaction
            conn.execute("BEGIN")
            # Exécute chaque instruction SQL du script
            for instruction in _decouper_instructions(script):
                conn.execute(instruction)
            # Enregistre la migration dans la table de suivi
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) " "VALUES (?, ?, ?)",
                (numero, chemin.name, datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")),
            )
            # Valide la transaction
            conn.execute("COMMIT")
        except Exception:
            # Annule les modifications en cas d'erreur
            conn.execute("ROLLBACK")
            # Relance l'exception
            raise
        # Enregistre la version appliquée
        appliquees.append(numero)
    # Retourne la liste des versions appliquées
    return appliquees


def _decouper_instructions(script: str) -> list[str]:
    """Découpe un script SQL en instructions complètes individuelles."""
    # Liste des instructions extraites
    instructions: list[str] = []
    # Tampon de construction de l'instruction courante
    tampon: str = ""
    # Parcourt chaque ligne du script SQL
    for ligne in script.splitlines(keepends=True):
        # Ignore les lignes de commentaires purs
        if ligne.strip().startswith("--"):
            continue
        # Concatène la ligne au tampon
        tampon += ligne
        # Vérifie si l'instruction SQL est syntaxiquement complète
        if sqlite3.complete_statement(tampon):
            # Ajoute l'instruction si elle n'est pas vide
            if tampon.strip():
                instructions.append(tampon.strip())
            # Réinitialise le tampon
            tampon = ""
    # Lève une erreur si des fragments SQL non terminés subsistent
    if tampon.strip():
        raise ValueError("Instruction SQL incomplète dans une migration.")
    # Retourne la liste des instructions SQL
    return instructions
