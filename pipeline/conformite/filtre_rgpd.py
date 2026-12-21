"""Minimisation des données, purge immédiate des PII et audit de conformité OSINT."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping, Sequence
from datetime import date
from pathlib import Path
from typing import Any

from pipeline.securite import (
    MOTIF_CARTE_BANCAIRE,
    MOTIFS_DONNEES_SENSIBLES,
    assainir_texte_brut,
)

CLES_PII_INTERDITES: frozenset[str] = frozenset(
    {
        "email",
        "mail",
        "e_mail",
        "phone",
        "telephone",
        "tel",
        "mobile",
        "ip",
        "ip_address",
        "source_ip",
        "client_ip",
        "ssn",
        "nir",
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "access_token",
        "api_key",
        "first_name",
        "last_name",
        "prenom",
        "nom_dirigeant",
        "dirigeant",
        "dirigeants",
        "adresse_personnelle",
        "home_address",
        "iban",
        "bic",
        "credit_card",
        "cookie",
        "user_id",
        "username",
    }
)

_MOTIF_TELEPHONE_FR: re.Pattern[str] = re.compile(
    r"(?<!\d)(?:\+33|0033|0)[1-9](?:[\s.-]?\d{2}){4}(?!\d)"
)
_MOTIF_IBAN: re.Pattern[str] = re.compile(
    r"\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){3,7}(?:[\s-]?[A-Z0-9]{1,4})?\b"
)
_MOTIF_JETON_AUTH: re.Pattern[str] = re.compile(
    r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b|"
    r"(?:api[_-]?key|access[_-]?token|secret|token)\s*[:=]\s*[^\s]+",
    re.IGNORECASE,
)
_MOTIF_CANDIDAT_IPV6: re.Pattern[str] = re.compile(
    r"(?<![A-Za-z0-9:])(?:\[)?([A-Fa-f0-9:]{2,39})(?:\])?(?![A-Za-z0-9:])"
)
_STATUTS_SOURCES_VALIDES: frozenset[str] = frozenset({"validated", "to verify", "rejected"})


def _est_ipv6_valide(candidat: str) -> bool:
    """Indique si un jeton contenant deux-points correspond à une adresse IPv6 réelle.

    Args:
        candidat: Chaîne susceptible de représenter une adresse IPv6.

    Returns:
        True si la chaîne représente une adresse IPv6 valide.
    """
    if ":" not in candidat or candidat.count(":") < 2:
        return False
    # Écarte les horodatages de type HH:MM:SS.
    if re.fullmatch(r"\d{1,2}:\d{2}:\d{2}", candidat):
        return False
    try:
        adresse = ipaddress.ip_address(candidat.strip("[]"))
    except ValueError:
        return False
    return isinstance(adresse, ipaddress.IPv6Address)


def _caviarder_ipv6_si_valide(correspondance: re.Match[str]) -> str:
    """Remplace une adresse IPv6 détectée dans du texte libre par une balise de caviardage.

    Args:
        correspondance: Fragment repéré par l'expression régulière.

    Returns:
        Texte masqué ou fragment original en l'absence d'adresse valide.
    """
    jeton = correspondance.group(1)
    if _est_ipv6_valide(jeton):
        return "[REDACTED_SENSITIVE_DATA]"
    return correspondance.group(0)


def purger_pii_texte(texte: str | None) -> str:
    """Assainit et purge immédiatement toute donnée à caractère personnel d'un texte.

    Args:
        texte: Chaîne brute potentiellement porteuse de PII ou d'injections.

    Returns:
        Texte assaini dont emails, téléphones, NIR, IBAN, IP, cartes et jetons sont purgés.
    """
    if not texte:
        return ""
    assaini = assainir_texte_brut(texte)
    assaini = _MOTIF_TELEPHONE_FR.sub("[REDACTED_SENSITIVE_DATA]", assaini)
    assaini = _MOTIF_IBAN.sub("[REDACTED_SENSITIVE_DATA]", assaini)
    assaini = _MOTIF_JETON_AUTH.sub("[REDACTED_SENSITIVE_DATA]", assaini)
    assaini = _MOTIF_CANDIDAT_IPV6.sub(_caviarder_ipv6_si_valide, assaini)
    return assaini.strip()


def _chaine_contient_pii(texte: str) -> bool:
    """Détecte la présence d'au moins un motif de donnée sensible dans une chaîne.

    Args:
        texte: Texte à examiner avant publication.

    Returns:
        True si un motif de donnée personnelle est détecté.
    """
    if any(motif.search(texte) for motif in MOTIFS_DONNEES_SENSIBLES):
        return True
    for correspondance in MOTIF_CARTE_BANCAIRE.finditer(texte):
        chiffres = re.sub(r"\D", "", correspondance.group(0))
        if _luhn_valide(chiffres):
            return True
    if (
        _MOTIF_TELEPHONE_FR.search(texte)
        or _MOTIF_IBAN.search(texte)
        or _MOTIF_JETON_AUTH.search(texte)
    ):
        return True
    return any(
        _est_ipv6_valide(correspondance.group(1))
        for correspondance in _MOTIF_CANDIDAT_IPV6.finditer(texte)
    )


def _luhn_valide(chiffres: str) -> bool:
    """Vérifie la clé de contrôle de Luhn sur une suite de chiffres.

    Args:
        chiffres: Suite de chiffres à vérifier.

    Returns:
        True si la somme de contrôle est valide.
    """
    total = 0
    for position, caractere in enumerate(reversed(chiffres)):
        valeur = int(caractere)
        if position % 2 == 1:
            valeur *= 2
            if valeur > 9:
                valeur -= 9
        total += valeur
    return total % 10 == 0


def contient_pii(valeur: object) -> bool:
    """Vérifie récursivement si une structure contient des clés ou motifs PII interdits.

    Args:
        valeur: Chaîne, mapping ou séquence à inspecter.

    Returns:
        ``True`` si une clé PII interdite ou un motif personnel est détecté.
    """
    if isinstance(valeur, str):
        return _chaine_contient_pii(valeur)
    if isinstance(valeur, Mapping):
        for cle, sous_valeur in valeur.items():
            if str(cle).strip().casefold() in CLES_PII_INTERDITES:
                return True
            if contient_pii(sous_valeur):
                return True
        return False
    if isinstance(valeur, Sequence) and not isinstance(valeur, bytes | bytearray):
        return any(contient_pii(element) for element in valeur)
    return False


def _minimiser_valeur(valeur: Any) -> Any:
    """Applique récursivement la suppression des clés PII et la purge des chaînes.

    Args:
        valeur: Valeur d'entrée avant traitement.

    Returns:
        Valeur filtrée selon les règles de minimisation.
    """
    if isinstance(valeur, str):
        return purger_pii_texte(valeur)
    if isinstance(valeur, Mapping):
        nettoye: dict[str, Any] = {}
        for cle, sous_valeur in valeur.items():
            cle_str = str(cle)
            if cle_str.strip().casefold() in CLES_PII_INTERDITES:
                continue
            nettoye[cle_str] = _minimiser_valeur(sous_valeur)
        return nettoye
    if isinstance(valeur, list):
        return [_minimiser_valeur(element) for element in valeur]
    if isinstance(valeur, tuple):
        return [_minimiser_valeur(element) for element in valeur]
    return valeur


def minimiser_charge_utile(
    payload: Mapping[str, Any],
    *,
    champs_autorises: frozenset[str] | None = None,
) -> dict[str, Any]:
    """Minimise une charge utile collectée et purge immédiatement toute PII résiduelle.

    Args:
        payload: Dictionnaire brut issu d'un collecteur.
        champs_autorises: Liste blanche optionnelle de clés conservées au premier niveau.

    Returns:
        Nouveau dictionnaire minimisé et exempt de clés et motifs PII interdits.
    """
    resultat: dict[str, Any] = {}
    for cle, valeur in payload.items():
        cle_str = str(cle)
        if cle_str.strip().casefold() in CLES_PII_INTERDITES:
            continue
        if champs_autorises is not None and cle_str not in champs_autorises:
            continue
        resultat[cle_str] = _minimiser_valeur(valeur)
    return resultat


def auditer_conformite_sources(
    chemin_sources: Path,
    noms_collecteurs: Sequence[str] | None = None,
) -> list[str]:
    """Audite la grille de gouvernance de ``SOURCES.md`` et la couverture des collecteurs.

    Args:
        chemin_sources: Chemin vers le fichier Markdown ``SOURCES.md``.
        noms_collecteurs: Noms des collecteurs déclarés à vérifier dans le registre.

    Returns:
        Liste des écarts de conformité détectés (liste vide si tout est conforme).

    Raises:
        FileNotFoundError: Si ``chemin_sources`` n'existe pas sur disque.
    """
    if not chemin_sources.exists():
        raise FileNotFoundError(f"Fichier de registre introuvable : {chemin_sources}")

    anomalies: list[str] = []
    sources_presentes: set[str] = set()
    en_tete: list[str] | None = None

    for ligne in chemin_sources.read_text(encoding="utf-8").splitlines():
        nettoyee = ligne.strip()
        if not nettoyee.startswith("|"):
            if en_tete is not None and sources_presentes:
                break
            continue
        cellules = [cellule.strip() for cellule in nettoyee.strip("|").split("|")]
        if en_tete is None:
            en_tete = [cellule.lower() for cellule in cellules]
            continue
        if set("".join(cellules)) <= set("-: "):
            continue
        if len(cellules) != len(en_tete):
            anomalies.append(f"Ligne de tableau malformée : {nettoyee}")
            continue
        nom = cellules[0]
        licence = cellules[3] if len(cellules) > 3 else ""
        statut = cellules[-2].lower() if len(cellules) >= 2 else ""
        date_verif = cellules[-1] if len(cellules) >= 1 else ""
        if not nom:
            anomalies.append("Source sans nom dans le tableau principal.")
            continue
        sources_presentes.add(nom.casefold())
        if not licence:
            anomalies.append(f"Licence ou CGU manquante pour la source « {nom} ».")
        if statut not in _STATUTS_SOURCES_VALIDES:
            anomalies.append(f"Statut invalide « {statut} » pour la source « {nom} ».")
        try:
            date.fromisoformat(date_verif)
        except ValueError:
            anomalies.append(
                f"Date de vérification invalide « {date_verif} » pour la source « {nom} »."
            )

    if not sources_presentes:
        anomalies.append("Aucune source répertoriée dans le tableau principal de SOURCES.md.")

    if noms_collecteurs is not None:
        for nom_collecteur in noms_collecteurs:
            if nom_collecteur.strip().casefold() not in sources_presentes:
                anomalies.append(f"Collecteur « {nom_collecteur} » absent du registre SOURCES.md.")

    return anomalies


__all__ = [
    "CLES_PII_INTERDITES",
    "auditer_conformite_sources",
    "contient_pii",
    "minimiser_charge_utile",
    "purger_pii_texte",
]
