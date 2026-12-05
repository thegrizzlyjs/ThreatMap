"""Connexion SQLite et moteur de migrations versionnées et vérifiées."""

import hashlib
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

DOSSIER_MIGRATIONS: Final[Path] = Path(__file__).resolve().parent / "migrations"
MIGRATIONS_DIR: Final[Path] = DOSSIER_MIGRATIONS


def connecter(chemin: str | Path) -> sqlite3.Connection:
    """Ouvre une connexion SQLite avec les réglages de concurrence du projet."""
    valeur_chemin = str(chemin)
    if valeur_chemin != ":memory:":
        Path(chemin).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(valeur_chemin, timeout=5.0)
    conn.row_factory = sqlite3.Row
    if valeur_chemin != ":memory:":
        mode = conn.execute("PRAGMA journal_mode = WAL").fetchone()
        if mode is None or str(mode[0]).lower() != "wal":
            conn.close()
            raise RuntimeError("SQLite ne peut pas activer le mode WAL sur ce chemin.")
    conn.execute("PRAGMA synchronous = NORMAL")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    conn.execute("PRAGMA cache_size = -64000")
    conn.execute("PRAGMA mmap_size = 268435456")
    conn.execute("PRAGMA temp_store = MEMORY")
    conn.execute("PRAGMA trusted_schema = OFF")
    conn.execute("PRAGMA secure_delete = ON")
    return conn


def checkpoint_wal(conn: sqlite3.Connection, *, truncate: bool = True) -> tuple[int, int, int]:
    """Effectue un checkpoint WAL explicite à la fin d'un lot d'écritures."""
    mode = "TRUNCATE" if truncate else "PASSIVE"
    resultat = conn.execute(f"PRAGMA wal_checkpoint({mode})").fetchone()
    if resultat is None:
        raise RuntimeError("SQLite n'a pas renvoyé le résultat du checkpoint WAL.")
    return int(resultat[0]), int(resultat[1]), int(resultat[2])


def migrations_disponibles(
    dossier: str | Path = DOSSIER_MIGRATIONS,
) -> list[tuple[int, Path]]:
    """Liste et ordonne les scripts SQL numérotés sans doublon."""
    migrations: list[tuple[int, Path]] = []
    for chemin in sorted(Path(dossier).glob("*.sql")):
        try:
            version = int(chemin.name.split("_", 1)[0])
        except ValueError as exc:
            raise RuntimeError(f"Nom de migration invalide : {chemin.name}") from exc
        migrations.append((version, chemin))
    versions = [version for version, _ in migrations]
    if len(versions) != len(set(versions)):
        raise RuntimeError("Deux migrations portent le même numéro de version.")
    if versions != list(range(1, len(versions) + 1)):
        raise RuntimeError("La séquence des migrations doit être continue à partir de 0001.")
    return migrations


def _checksum(chemin: Path) -> str:
    """Calcule l'empreinte SHA-256 du contenu d'un fichier de migration."""
    return hashlib.sha256(chemin.read_bytes()).hexdigest()


def _assurer_table_migrations(
    conn: sqlite3.Connection, dossier: Path = DOSSIER_MIGRATIONS
) -> None:
    """Crée ou convertit la table de suivi des migrations vers son schéma courant."""
    table = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'"
    ).fetchone()
    if table is None:
        conn.execute(
            "CREATE TABLE schema_migrations ("
            "version TEXT PRIMARY KEY, applique_le TEXT NOT NULL, checksum TEXT NOT NULL)"
        )
        return

    colonnes = {
        str(ligne[1]) for ligne in conn.execute("PRAGMA table_info(schema_migrations)").fetchall()
    }
    if colonnes == {"version", "applique_le", "checksum"}:
        return
    if not {"version", "applied_at", "name"}.issubset(colonnes):
        raise RuntimeError("Structure de schema_migrations inconnue.")

    migrations = {version: path for version, path in migrations_disponibles(dossier)}
    anciennes_lignes = conn.execute(
        "SELECT version, name, applied_at FROM schema_migrations ORDER BY version"
    ).fetchall()
    if conn.in_transaction:
        raise RuntimeError("Terminez la transaction courante avant de migrer le schéma.")
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("ALTER TABLE schema_migrations RENAME TO schema_migrations_legacy")
        conn.execute(
            "CREATE TABLE schema_migrations ("
            "version TEXT PRIMARY KEY, applique_le TEXT NOT NULL, checksum TEXT NOT NULL)"
        )
        for ligne in anciennes_lignes:
            version = int(ligne["version"])
            chemin = migrations.get(version)
            if chemin is None or chemin.name != ligne["name"]:
                raise RuntimeError(f"Migration historique {version:04d} introuvable.")
            conn.execute(
                "INSERT INTO schema_migrations (version, applique_le, checksum) VALUES (?, ?, ?)",
                (f"{version:04d}", str(ligne["applied_at"]), _checksum(chemin)),
            )
        conn.execute("DROP TABLE schema_migrations_legacy")
        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def version_actuelle(conn: sqlite3.Connection) -> int:
    """Récupère le numéro entier de la dernière migration appliquée."""
    _assurer_table_migrations(conn)
    ligne = conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()
    return int(ligne[0]) if ligne is not None and ligne[0] is not None else 0


class MoteurMigration:
    """Applique chaque migration dans une transaction immédiate et vérifie son empreinte."""

    def __init__(
        self, conn: sqlite3.Connection, dossier: str | Path = DOSSIER_MIGRATIONS
    ) -> None:
        """Configure le moteur avec sa connexion et son répertoire de scripts SQL."""
        self.conn = conn
        self.dossier = Path(dossier)

    def migrer(self) -> int:
        """Applique les migrations manquantes et renvoie leur nombre."""
        if self.conn.in_transaction:
            raise RuntimeError("Terminez la transaction courante avant de migrer le schéma.")
        _assurer_table_migrations(self.conn, self.dossier)
        migrations = migrations_disponibles(self.dossier)
        disponibles = {version: chemin for version, chemin in migrations}
        appliquees = {
            int(ligne["version"]): str(ligne["checksum"])
            for ligne in self.conn.execute(
                "SELECT version, checksum FROM schema_migrations ORDER BY version"
            ).fetchall()
        }
        for version, checksum in appliquees.items():
            chemin = disponibles.get(version)
            if chemin is None:
                raise RuntimeError(f"Migration appliquée inconnue : {version:04d}.")
            if checksum != _checksum(chemin):
                raise RuntimeError(f"Écart de checksum pour la migration {version:04d}.")

        nombre_applique = 0
        for numero, chemin in migrations:
            if numero in appliquees:
                continue
            attendu = max(appliquees, default=0) + 1
            if numero != attendu:
                raise RuntimeError(f"Migration manquante avant {numero:04d}.")
            instructions = _decouper_instructions(chemin.read_text(encoding="utf-8"))
            try:
                self.conn.execute("BEGIN IMMEDIATE")
                for instruction in instructions:
                    self.conn.execute(instruction)
                self.conn.execute(
                    "INSERT INTO schema_migrations (version, applique_le, checksum) "
                    "VALUES (?, ?, ?)",
                    (
                        f"{numero:04d}",
                        datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        _checksum(chemin),
                    ),
                )
                self.conn.execute("COMMIT")
            except Exception:
                if self.conn.in_transaction:
                    self.conn.execute("ROLLBACK")
                raise
            appliquees[numero] = _checksum(chemin)
            nombre_applique += 1
        return nombre_applique


def migrer(conn: sqlite3.Connection) -> list[int]:
    """Compatibilité : applique les scripts et retourne les numéros nouvellement migrés."""
    avant = version_actuelle(conn)
    nombre = MoteurMigration(conn).migrer()
    return list(range(avant + 1, avant + nombre + 1))


def _decouper_instructions(script: str) -> list[str]:
    """Découpe un script SQL en instructions complètes individuelles."""
    instructions: list[str] = []
    tampon = ""
    for ligne in script.splitlines(keepends=True):
        if ligne.strip().startswith("--"):
            continue
        tampon += ligne
        if sqlite3.complete_statement(tampon):
            if tampon.strip():
                instructions.append(tampon.strip())
            tampon = ""
    if tampon.strip():
        raise ValueError("Instruction SQL incomplète dans une migration.")
    return instructions


__all__ = [
    "DOSSIER_MIGRATIONS",
    "MIGRATIONS_DIR",
    "MoteurMigration",
    "checkpoint_wal",
    "connecter",
    "migrations_disponibles",
    "migrer",
    "version_actuelle",
]
