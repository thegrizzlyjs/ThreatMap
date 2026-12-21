"""Lecture et authentification du registre privé des droits de retrait."""

from __future__ import annotations

import hmac
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal, Self
from uuid import UUID

from jsonschema import Draft202012Validator
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from pipeline.conformite.cibles import TypeCible
from pipeline.securite import SecuriteDonnees
from pipeline.stockage.depot import Depot

Empreinte = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Motif = Literal["right_of_reply", "misidentification", "privacy"]
SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "registre.schema.json"


class Regle(BaseModel):
    """Retrait signé dans le registre, sans identifiant en clair ni motif libre."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    id: UUID
    type: TypeCible
    fingerprint: Empreinte
    reason: Motif
    created_at: AwareDatetime
    expires_at: AwareDatetime | None
    status: Literal["active", "revoked"]

    @model_validator(mode="after")
    def verifier_dates(self) -> Self:
        """Refuse une expiration antérieure ou égale à la création."""
        if self.expires_at is not None and self.expires_at <= self.created_at:
            raise ValueError("Échéance invalide")
        return self


class Registre(BaseModel):
    """Instantané complet du registre, y compris les révocations."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    version: Literal[1]
    rules: tuple[Regle, ...]
    signature: Empreinte

    @model_validator(mode="after")
    def verifier_unicite(self) -> Self:
        """Rejette les collisions d'identifiants ou d'empreintes."""
        if len({r.id for r in self.rules}) != len(self.rules) or len(
            {r.fingerprint for r in self.rules}
        ) != len(self.rules):
            raise ValueError("Règle en double")
        return self


def signer(regles: tuple[Regle, ...], securite: SecuriteDonnees) -> Registre:
    """Authentifie aussi les listes vides pour détecter les clés incorrectes."""
    contenu = json.dumps(
        [r.model_dump(mode="json") for r in regles], separators=(",", ":"), sort_keys=True
    )
    signature = securite.pseudonymiser_identifiant("threatmap:registry:v1:" + contenu)
    return Registre(version=1, rules=regles, signature=signature)


def lire(chemin: Path, securite: SecuriteDonnees) -> Registre:
    """Valide le schéma, la forme canonique et le HMAC avant toute écriture."""
    brut = chemin.read_bytes()
    if len(brut) > 4_000_000:
        raise ValueError("Registre trop volumineux")
    Draft202012Validator(json.loads(SCHEMA.read_text())).validate(json.loads(brut))
    registre = Registre.model_validate_json(brut, strict=True)
    if not hmac.compare_digest(registre.signature, signer(registre.rules, securite).signature):
        raise ValueError("Signature du registre incorrecte")
    return registre


def importer(chemin: Path, depot: Depot) -> None:
    """Charge une seule fois les règles authentifiées dans une base de build neuve."""
    if depot.securite is None:
        raise ValueError("THREATMAP_HMAC_KEY requise")
    registre = lire(chemin, depot.securite)
    with depot.transaction():
        if depot.conn.execute("SELECT 1 FROM exclusions_droit_reponse LIMIT 1").fetchone():
            raise ValueError("Import réservé à une base de compilation vierge")
        depot.conn.executemany(
            "INSERT INTO exclusions_droit_reponse "
            "(id_exclusion, empreinte_cible, motif, date_demande, date_expiration, statut) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            [
                (
                    str(r.id),
                    r.fingerprint,
                    r.reason,
                    _utc(r.created_at),
                    _utc(r.expires_at) if r.expires_at else None,
                    "ACTIF" if r.status == "active" else "REVOQUE",
                )
                for r in registre.rules
            ],
        )


def _utc(date: datetime) -> str:
    return date.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
