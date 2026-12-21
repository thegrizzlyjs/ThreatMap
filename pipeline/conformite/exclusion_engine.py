"""Moteur d'exclusion (safelist/allowlist), filtrage de plages privées et droit de retrait."""

from __future__ import annotations

import ipaddress
import json
import logging
from collections.abc import Mapping
from ipaddress import IPv4Network, IPv6Network
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from pipeline.conformite.cibles import TypeCible, cibles
from pipeline.securite import SecuriteDonnees
from pipeline.stockage.exclusions import GestionExclusions

if TYPE_CHECKING:
    from pipeline.stockage.depot import Depot

logger: logging.Logger = logging.getLogger(__name__)

CHEMIN_ALLOWLIST_DEFAUT: Path = (
    Path(__file__).resolve().parent.parent.parent / "data" / "exclusions" / "allowlist.json"
)
_CHAMPS_IDENTIFIANTS: tuple[str, ...] = (
    "id",
    "victim",
    "organization",
    "domain",
    "website",
    "url",
    "permalink",
    "siren",
    "indicator",
    "ip",
)


class ExclusionEngine:
    """Contrôle les listes d'exclusion, les plages IP réservées et le droit de retrait."""

    def __init__(
        self,
        allowlist_path: str | Path = CHEMIN_ALLOWLIST_DEFAUT,
        *,
        depot: Depot | None = None,
        securite: SecuriteDonnees | None = None,
    ) -> None:
        """Initialise le moteur à partir du fichier allowlist et du dépôt éventuel.

        Args:
            allowlist_path: Chemin vers le fichier JSON d'exclusions et de safelist.
            depot: Dépôt SQLite optionnel contenant les exclusions pseudonymisées.
            securite: Gestionnaire HMAC optionnel associé au dépôt pour le droit de retrait.
        """
        self._allowlist_path = Path(allowlist_path)
        self._depot = depot
        self._securite = securite or (depot.securite if depot is not None else None)
        self.domains: set[str] = set()
        self.cidrs: tuple[IPv4Network | IPv6Network, ...] = ()
        self.organizations: set[str] = set()
        self.allowlist: set[str] = self._load_allowlist(self._allowlist_path)

    def _load_allowlist(self, allowlist_path: str | Path) -> set[str]:
        """Charge les indicateurs, domaines, plages CIDR et organisations exclus."""
        chemin = Path(allowlist_path)
        if not chemin.exists():
            logger.warning("Fichier allowlist introuvable : %s", chemin)
            return set()
        try:
            donnees: Any = json.loads(chemin.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning("Fichier allowlist illisible (%s) : %s", chemin, exc)
            return set()

        indicateurs: set[str] = set()
        domaines: set[str] = set()
        organisations: set[str] = set()
        cidrs: list[IPv4Network | IPv6Network] = []

        if isinstance(donnees, list):
            for item in donnees:
                if isinstance(item, str) and item.strip():
                    indicateurs.add(_normaliser_indicateur_exclusion(item))
        elif isinstance(donnees, dict):
            for cle_liste, cible in (("indicators", indicateurs), ("organizations", organisations)):
                valeurs = donnees.get(cle_liste, ())
                if isinstance(valeurs, list):
                    for item in valeurs:
                        if isinstance(item, str) and item.strip():
                            cible.add(_normaliser_indicateur_exclusion(item))
            valeurs_domaines = donnees.get("domains", ())
            if isinstance(valeurs_domaines, list):
                for item in valeurs_domaines:
                    if isinstance(item, str) and item.strip():
                        domaine = _extraire_domaine(item)
                        if domaine:
                            domaines.add(domaine)
            valeurs_cidrs = donnees.get("cidrs", ())
            if isinstance(valeurs_cidrs, list):
                for item in valeurs_cidrs:
                    if isinstance(item, str) and item.strip():
                        try:
                            cidrs.append(ipaddress.ip_network(item.strip(), strict=False))
                        except ValueError:
                            logger.warning("Plage CIDR ignorée dans allowlist : %s", item)

        self.domains = domaines
        self.organizations = organisations
        self.cidrs = tuple(cidrs)
        return indicateurs | domaines | organisations

    def is_excluded(self, indicator: str | None) -> bool:
        """Contrôle si l'IoC vise une plage IP réservée ou un droit de retrait.

        Args:
            indicator: Chaîne brute candidate (IP, domaine, URL, SIREN ou identifiant).

        Returns:
            ``True`` si l'indicateur est exclu ou réservé, ``False`` sinon (sans lever d'erreur).
        """
        if indicator is None:
            return False
        brut = indicator.strip()
        if not brut:
            return False

        if self._is_private_subnet(brut):
            return True

        normalise = _normaliser_indicateur_exclusion(brut)
        if normalise in self.allowlist or normalise in self.organizations:
            return True

        domaine = _extraire_domaine(brut)
        if domaine and any(
            domaine == exclu or domaine.endswith(f".{exclu}") for exclu in self.domains
        ):
            return True

        if self._depot is not None and self._securite is not None:
            empreintes = GestionExclusions(self._depot, self._securite).empreintes_actives()
            candidats = {brut, normalise}
            if domaine:
                candidats.add(domaine)
            for candidat in candidats:
                if self._securite.pseudonymiser_identifiant(candidat) in empreintes:
                    return True
        return False

    def est_element_exclu(self, external_id: str, payload: Mapping[str, Any]) -> bool:
        """Vérifie si l'identifiant externe ou un champ d'une charge utile est exclu.

        Args:
            external_id: Identifiant externe de l'élément collecté.
            payload: Charge utile JSON décodée associée à l'élément.

        Returns:
            ``True`` si l'élément doit être bloqué silencieusement avant persistance.
        """
        if self.is_excluded(external_id):
            return True
        for cle in _CHAMPS_IDENTIFIANTS:
            valeur = payload.get(cle)
            if isinstance(valeur, str) and self.is_excluded(valeur):
                return True
        if self._depot is not None and self._securite is not None:
            empreintes = self._depot.empreintes_exclusions_actives()
            if not empreintes:
                return False
            champs: tuple[tuple[TypeCible, object], ...] = (
                ("incident", external_id),
                ("organization", payload.get("victim")),
                ("organization", payload.get("organization")),
                ("domain", payload.get("domain")),
                ("domain", payload.get("website")),
                ("siren", payload.get("siren")),
            )
            for genre, champ in champs:
                if isinstance(champ, str):
                    for cible in cibles(genre, champ):
                        if self._securite.pseudonymiser_identifiant(cible) in empreintes:
                            return True
        return False

    def enregistrer_droit_retrait(
        self,
        identifiant: str,
        *,
        motif: str,
        identifiant_operateur: str,
    ) -> str | None:
        """Applique immédiatement une demande de suppression en mémoire et en base.

        Args:
            identifiant: Entité, domaine ou indicateur faisant l'objet d'un droit de retrait.
            motif: Justification administrative ou juridique du retrait.
            identifiant_operateur: Identifiant pseudonyme de l'opérateur traitant la demande.

        Returns:
            Identifiant UUID de l'exclusion persistée si un dépôt HMAC est configuré,
            sinon ``None``.
        """
        normalise = _normaliser_indicateur_exclusion(identifiant)
        if normalise:
            self.allowlist.add(normalise)
            self.organizations.add(normalise)
        domaine = _extraire_domaine(identifiant)
        if domaine:
            self.domains.add(domaine)
        if self._depot is not None and self._securite is not None:
            return GestionExclusions(self._depot, self._securite).exclure(
                identifiant,
                motif=motif,
                identifiant_operateur=identifiant_operateur,
            )
        return None

    def _is_private_subnet(self, indicator: str) -> bool:
        """Indique si une chaîne représente une adresse IP ou plage CIDR non publique."""
        candidat = indicator.strip().split("%", 1)[0].strip("[]")
        if not candidat:
            return False
        if "/" in candidat:
            try:
                reseau = ipaddress.ip_network(candidat, strict=False)
            except ValueError:
                return False
            return not reseau.is_global or any(
                reseau.version == cidr.version and reseau.overlaps(cidr) for cidr in self.cidrs
            )
        try:
            adresse = ipaddress.ip_address(candidat)
        except ValueError:
            return False
        if isinstance(adresse, ipaddress.IPv6Address) and adresse.ipv4_mapped is not None:
            adresse = adresse.ipv4_mapped
        if not adresse.is_global:
            return True
        return any(adresse in cidr for cidr in self.cidrs if adresse.version == cidr.version)


def _normaliser_indicateur_exclusion(valeur: str) -> str:
    """Normalise une chaîne pour une comparaison déterministe avec l'allowlist."""
    return " ".join(valeur.strip().casefold().split())


def _extraire_domaine(valeur: str) -> str | None:
    """Extrait un nom de domaine normalisé depuis un hôte ou une URL."""
    texte = valeur.strip().casefold()
    if not texte or " " in texte:
        return None
    if "://" in texte:
        hote = urlsplit(texte).hostname or ""
    else:
        hote = texte.split("/", 1)[0].split(":", 1)[0]
    hote = hote.rstrip(".").removeprefix("www.")
    if not hote:
        return None
    try:
        ipaddress.ip_address(hote.strip("[]"))
        return None
    except ValueError:
        return hote


__all__ = ["CHEMIN_ALLOWLIST_DEFAUT", "ExclusionEngine"]
