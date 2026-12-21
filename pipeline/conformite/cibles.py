"""Normalisation partagée par le registre privé et les deux filtres du pipeline."""

import re
from collections.abc import Iterator
from typing import Literal
from urllib.parse import urlsplit

from pipeline.enrichissement.normalisation import normaliser_nom

TypeCible = Literal["organization", "domain", "siren", "incident"]


def cibles(type_cible: TypeCible, valeur: str) -> Iterator[str]:
    """Retourne la cible canonique, puis les domaines parents pour les sous-domaines."""
    texte = valeur.strip().casefold()
    if type_cible == "organization":
        texte = normaliser_nom(texte) or " ".join(texte.split())
    elif type_cible == "domain":
        try:
            url = urlsplit(texte if "://" in texte else "//" + texte)
            domaine = (url.hostname or "").rstrip(".").removeprefix("www.")
            domaine = domaine.encode("idna").decode("ascii")
        except ValueError:
            return
        if not re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*", domaine):
            return
        while "." in domaine:
            yield f"registry:domain:{domaine}"
            domaine = domaine.split(".", 1)[1]
        return
    elif type_cible == "siren":
        texte = "".join(texte.split())
        if not re.fullmatch(r"[0-9]{9}", texte):
            return
    elif not re.fullmatch(r"inc-[0-9a-f]{16}", texte):
        return
    if texte:
        yield f"registry:{type_cible}:{texte}"
