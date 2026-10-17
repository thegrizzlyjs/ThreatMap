"""Lecture du registre ``SOURCES.md`` : une source ne s'exécute que si elle est ``validated``."""

from pathlib import Path


def load_source_statuses(path: Path) -> dict[str, str]:
    """Renvoie ``{nom de la source en minuscules: statut}`` depuis le tableau principal."""
    statuses: dict[str, str] = {}
    header: list[str] | None = None
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            if header is not None and statuses:
                break
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if header is None:
            lowered = [_column_key(cell) for cell in cells]
            if "name" in lowered and "status" in lowered:
                header = lowered
            continue
        if set("".join(cells)) <= set("-: "):
            continue
        row = dict(zip(header, cells, strict=False))
        statuses[row["name"].lower()] = row["status"].lower()
    return statuses


def is_source_enabled(
    name: str, statuses: dict[str, str], disabled: frozenset[str] = frozenset()
) -> tuple[bool, str]:
    key = name.lower()
    if key in disabled:
        return False, "désactivée par configuration"
    status = statuses.get(key)
    if status is None:
        return False, "absente de SOURCES.md"
    if status != "validated":
        return False, f"statut « {status} » dans SOURCES.md"
    return True, "validated"


def _column_key(cell: str) -> str:
    word = cell.lower().split(" ", 1)[0]
    return {"source": "name", "nom": "name", "statut": "status"}.get(word, word)
