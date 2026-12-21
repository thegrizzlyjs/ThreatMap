"""Administration locale et import du registre authentifié de ThreatMap."""

from __future__ import annotations

import argparse
import getpass
import os
import sys
import warnings
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import get_args
from uuid import UUID, uuid4

from jsonschema.exceptions import ValidationError as ErreurSchema

from pipeline.configuration import Parametres
from pipeline.conformite.cibles import TypeCible, cibles
from pipeline.lanceur import ouvrir_depot
from pipeline.securite import SecuriteDonnees
from pipeline.stockage.registre import Motif, Registre, Regle, importer, lire, signer


def ajouter(
    registre: Registre,
    securite: SecuriteDonnees,
    genre: TypeCible,
    cible: str,
    motif: Motif,
    expiration: datetime | None,
) -> Registre:
    """Ajoute un retrait validé ou réactive la règle existante sans stocker la cible."""
    canonique = next(cibles(genre, cible), None)
    if not canonique:
        raise ValueError("Identifiant invalide")
    empreinte = securite.pseudonymiser_identifiant(canonique)
    ancien = next((r for r in registre.rules if r.fingerprint == empreinte), None)
    nouvelle = Regle(
        id=ancien.id if ancien else uuid4(),
        type=genre,
        fingerprint=empreinte,
        reason=motif,
        created_at=datetime.now(UTC),
        expires_at=expiration,
        status="active",
    )
    return signer(tuple(r for r in registre.rules if r != ancien) + (nouvelle,), securite)


def revoquer(registre: Registre, securite: SecuriteDonnees, identifiant: UUID) -> Registre:
    """Conserve une trace explicite de la révocation dans le registre."""
    if not any(r.id == identifiant and r.status == "active" for r in registre.rules):
        raise ValueError("Règle active inconnue")
    return signer(
        tuple(
            r.model_copy(update={"status": "revoked"}) if r.id == identifiant else r
            for r in registre.rules
        ),
        securite,
    )


def ecrire(chemin: Path, registre: Registre, securite: SecuriteDonnees) -> None:
    """Relit et vérifie le nouveau fichier avant son remplacement atomique."""
    with NamedTemporaryFile(dir=chemin.parent, delete=False) as fichier:
        temporaire = Path(fichier.name)
        fichier.write((registre.model_dump_json(indent=2) + "\n").encode())
    try:
        lire(temporaire, securite)
        temporaire.replace(chemin)
    finally:
        temporaire.unlink(missing_ok=True)


def principal() -> int:
    """Gère un registre local privé ou l'importe avant la collecte."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", type=Path, required=True)
    commandes = parser.add_subparsers(dest="action", required=True)
    for nom in ("init", "validate", "import"):
        commandes.add_parser(nom)
    ajout = commandes.add_parser("exclude")
    ajout.add_argument("--type", choices=get_args(TypeCible), required=True)
    ajout.add_argument("--reason", choices=get_args(Motif), required=True)
    ajout.add_argument("--expires", type=datetime.fromisoformat)
    retrait = commandes.add_parser("revoke")
    retrait.add_argument("id", type=UUID)
    args = parser.parse_args()
    try:
        cle = os.environ.get("THREATMAP_HMAC_KEY", "")
        if len(cle) < 32:
            raise ValueError("Clé indisponible")
        securite = SecuriteDonnees(cle.encode())
        if args.action == "import":
            parametres = Parametres.depuis_env()
            if "CYBERCARTE_DB_PATH" not in os.environ or Path(parametres.chemin_bd).exists():
                raise ValueError("Base temporaire neuve requise")
            depot = ouvrir_depot(parametres)
            with closing(depot.conn):
                importer(args.file, depot)
        elif args.action == "init":
            if args.file.exists():
                raise ValueError("Registre déjà présent")
            ecrire(args.file, signer((), securite), securite)
        else:
            registre = lire(args.file, securite)
            if args.action == "exclude":
                with warnings.catch_warnings():
                    warnings.simplefilter("error", getpass.GetPassWarning)
                    cible = getpass.getpass("Identifiant à exclure (saisie masquée) : ")
                registre = ajouter(registre, securite, args.type, cible, args.reason, args.expires)
                ecrire(args.file, registre, securite)
                print("UUID :", registre.rules[-1].id)
            elif args.action == "revoke":
                ecrire(args.file, revoquer(registre, securite, args.id), securite)
    except (ValueError, OSError, ErreurSchema, getpass.GetPassWarning):
        print("Opération refusée. Vérifier la clé, la cible et le registre privé.", file=sys.stderr)
        return 1
    print("Registre authentifié.")
    return 0


if __name__ == "__main__":
    sys.exit(principal())
