"""Validation des documents JSON contre les schémas versionnés du projet."""

import json
from functools import lru_cache
from pathlib import Path
from typing import TypeAlias

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError

JsonSchema: TypeAlias = dict[str, object]


@lru_cache(maxsize=16)
def _charger_schema(chemin: Path) -> JsonSchema:
    """Charge et vérifie une fois un schéma JSON local.

    Args:
        chemin: Chemin du fichier à lire.

    Returns:
        Schéma JSON décodé.

    Raises:
        ValueError: Si le document ne décrit pas un schéma JSON valide.
    """
    donnees = json.loads(chemin.read_text(encoding="utf-8"))
    if not isinstance(donnees, dict):
        raise ValueError(f"Le schéma {chemin.name} doit être un objet JSON.")
    schema = {str(cle): valeur for cle, valeur in donnees.items()}
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        raise ValueError(f"Schéma JSON invalide : {chemin.name}") from exc
    return schema


def valider_donnees(
    donnees: object, chemin_schema: str | Path, *, reference: str | None = None
) -> None:
    """Lève ``ValueError`` si un document ne respecte pas un schéma JSON local.

    Args:
        donnees: Objet Python désérialisé à valider contre le schéma.
        chemin_schema: Chemin du fichier JSON Schema local.
        reference: Référence ``$ref`` optionnelle vers une définition interne du schéma.

    Raises:
        ValueError: Si le schéma est invalide ou si ``donnees`` n'est pas conforme.
    """
    chemin = Path(chemin_schema).resolve()
    schema = _charger_schema(chemin)
    schema_validation = schema
    if reference is not None:
        schema_validation = {"$ref": reference, "$defs": schema.get("$defs", {})}
    validateur = Draft202012Validator(schema_validation, format_checker=FormatChecker())
    erreur = next(iter(validateur.iter_errors(donnees)), None)
    if erreur is not None:
        emplacement = ".".join(str(partie) for partie in erreur.absolute_path)
        suffixe = f" à {emplacement}" if emplacement else ""
        raise ValueError(f"Document JSON invalide{suffixe} : {erreur.message}")


__all__ = ["valider_donnees"]
