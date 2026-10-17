"""Lecture du registre ``SOURCES.md`` : une source ne s'exécute que si elle est ``validated``."""

# Classe Path pour la manipulation de chemins de fichiers
from pathlib import Path


def load_source_statuses(path: Path) -> dict[str, str]:
    """Renvoie ``{nom de la source en minuscules: statut}`` depuis le tableau principal."""
    # Dictionnaire associant chaque nom de source à son statut
    statuses: dict[str, str] = {}
    # Liste des noms de colonnes de l'en-tête du tableau Markdown
    header: list[str] | None = None
    # Parcourt chaque ligne du fichier SOURCES.md
    for line in path.read_text(encoding="utf-8").splitlines():
        # Supprime les espaces superflus en début et fin de ligne
        stripped: str = line.strip()
        # Ignore les lignes qui ne sont pas des lignes de tableau Markdown
        if not stripped.startswith("|"):
            # Arrête la lecture si le tableau principal est déjà terminé
            if header is not None and statuses:
                break
            continue
        # Découpe la ligne en cellules et nettoie chaque valeur
        cells: list[str] = [cell.strip() for cell in stripped.strip("|").split("|")]
        # Identifie l'en-tête du tableau
        if header is None:
            # Normalise les noms des colonnes
            lowered: list[str] = [_column_key(cell) for cell in cells]
            # Vérifie si les colonnes nécessaires 'name' et 'status' sont présentes
            if "name" in lowered and "status" in lowered:
                header = lowered
            continue
        # Ignore la ligne de séparation du tableau (|---|---|)
        if set("".join(cells)) <= set("-: "):
            continue
        # Associe les cellules aux en-têtes
        row: dict[str, str] = dict(zip(header, cells, strict=False))
        # Enregistre le nom normalisé et le statut
        statuses[row["name"].lower()] = row["status"].lower()
    # Retourne le dictionnaire complet des statuts
    return statuses


def is_source_enabled(
    name: str, statuses: dict[str, str], disabled: frozenset[str] = frozenset()
) -> tuple[bool, str]:
    """Indique si une source est activée et retourne la raison associée."""
    # Convertit le nom de la source en minuscules
    key: str = name.lower()
    # Vérifie si la source a été désactivée explicitement par configuration
    if key in disabled:
        return False, "désactivée par configuration"
    # Récupère le statut de la source dans SOURCES.md
    status: str | None = statuses.get(key)
    # Vérifie si la source est répertoriée
    if status is None:
        return False, "absente de SOURCES.md"
    # Vérifie si la source possède le statut 'validated'
    if status != "validated":
        return False, f"statut « {status} » dans SOURCES.md"
    # La source est validée et activée
    return True, "validated"


def is_source_validated(name: str, path: Path | None = None) -> bool:
    """Vérifie si une source est marquée comme ``validated`` dans SOURCES.md."""
    # Utilise le fichier SOURCES.md à la racine du projet par défaut
    if path is None:
        path = Path(__file__).resolve().parent.parent / "SOURCES.md"
    # Retourne False si le fichier de registre n'existe pas
    if not path.exists():
        return False
    # Charge la table des statuts depuis le fichier
    statuses: dict[str, str] = load_source_statuses(path)
    # Vérifie la validation de la source
    enabled, _ = is_source_enabled(name, statuses)
    # Retourne le résultat booléen
    return enabled


def _column_key(cell: str) -> str:
    """Normalise le nom d'une colonne de tableau Markdown."""
    # Extrait le premier mot de la cellule en minuscules
    word: str = cell.lower().split(" ", 1)[0]
    # Mappe les alias français / anglais vers les clés standard
    return {"source": "name", "nom": "name", "statut": "status"}.get(word, word)
