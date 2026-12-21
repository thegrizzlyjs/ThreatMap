"""Validation et filtrage en mémoire des incidents du tableau de bord."""

import re
import unicodedata
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Literal

from pipeline.modeles_export import (
    STATUS_LABELS,
    ElementIncident,
    ProprietesIncident,
    Statistiques,
)

Periode = Literal["24h", "7d", "30d", "all"]

PERIODES: tuple[Periode, ...] = ("24h", "7d", "30d", "all")
SECTEURS: dict[str, str] = {
    "sante": "Santé",
    "education": "Éducation",
    "industrie": "Industrie",
    "collectivites": "Collectivités",
}
SEVERITES: dict[str, str] = {
    "normal": "Tension départementale normale",
    "warning": "Tension départementale en hausse",
    "critical": "Tension départementale critique",
}
STATUTS = ("claimed", "corroborated", "confirmed", "denied")
CODE_DEPARTEMENT = re.compile(r"(?:\d{2,3}|2[AB])")
JOURS_PAR_PERIODE: dict[Periode, int] = {"24h": 1, "7d": 7, "30d": 30}


@dataclass(frozen=True, slots=True)
class OptionFiltre:
    """Option sûre et immuable destinée à un contrôle HTML."""

    value: str
    label: str


@dataclass(frozen=True, slots=True)
class OptionsFiltres:
    """Valeurs autorisées, dérivées des exports validés en mémoire."""

    departments: tuple[OptionFiltre, ...]
    sectors: tuple[OptionFiltre, ...]
    groups: tuple[OptionFiltre, ...]
    statuses: tuple[OptionFiltre, ...]
    severities: tuple[OptionFiltre, ...]


@dataclass(frozen=True, slots=True)
class FiltresValides:
    """Critères immuables après validation par rapport aux options disponibles."""

    period: Periode = "all"
    departments: tuple[str, ...] = ()
    sectors: tuple[str, ...] = ()
    groups: tuple[str, ...] = ()
    statuses: tuple[str, ...] = ()
    severities: tuple[str, ...] = ()


def _sans_diacritiques(valeur: str) -> str:
    """Normalise un libellé pour une comparaison sans casse ni accents.

    Args:
        valeur: Valeur d'entrée avant traitement.

    Returns:
        Texte sans signes diacritiques.
    """
    decomposed = unicodedata.normalize("NFKD", valeur.casefold())
    return "".join(caractere for caractere in decomposed if not unicodedata.combining(caractere))


def _secteur_depuis_texte(valeur: str | None) -> str | None:
    """Classe un libellé explicite dans une catégorie de filtre connue.

    Args:
        valeur: Valeur d'entrée avant traitement.

    Returns:
        Secteur reconnu dans le libellé.
    """
    if not valeur:
        return None
    texte = _sans_diacritiques(valeur.strip())
    if any(mot in texte for mot in ("sante", "health", "hospital", "medical")):
        return "sante"
    if any(mot in texte for mot in ("education", "enseignement", "school", "university")):
        return "education"
    if any(
        mot in texte
        for mot in (
            "collectivite",
            "administration publique",
            "public administration",
            "local government",
            "municipal",
            "mairie",
            "commune",
            "government",
            "gouvernement",
        )
    ):
        return "collectivites"
    if any(
        mot in texte
        for mot in (
            "industrie",
            "industrial",
            "manufactur",
            "production",
            "construction",
            "energy",
            "energie",
            "utilities",
        )
    ):
        return "industrie"
    return None


def normaliser_secteur(sector: str | None, naf_section: str | None) -> str | None:
    """Normalise `sector`, avec la section NAF comme repli documenté.

    Les libellés explicites sont d'abord rapprochés de Santé, Éducation,
    Industrie ou Collectivités, sans distinction d'accents et de casse. Si
    aucun libellé n'est reconnu, les sections NAF B/C/D/E correspondent à
    Industrie, O à Collectivités, P à Éducation et Q à Santé.

    Args:
        sector: Secteur textuel déclaré pour l'incident ou l'organisation.
        naf_section: Code de section NAF éventuel utilisé en repli.

    Returns:
        Identifiant canonique de secteur ou ``None`` si non classable.
    """
    secteur = _secteur_depuis_texte(sector)
    if secteur is not None:
        return secteur
    section = (naf_section or "").strip().upper()
    return {
        "B": "industrie",
        "C": "industrie",
        "D": "industrie",
        "E": "industrie",
        "O": "collectivites",
        "P": "education",
        "Q": "sante",
    }.get(section)


def _cle_departement(code: str) -> tuple[int, str]:
    """Ordonne les codes territoriaux numériquement, puis les codes corses.

    Args:
        code: Code départemental à vérifier.

    Returns:
        Clé de tri des départements.
    """
    if code == "2A":
        return 2, code
    if code == "2B":
        return 2, code
    return int(code), code


def construire_options_filtres(
    incidents: Sequence[ElementIncident], stats: Statistiques | None
) -> OptionsFiltres:
    """Dérive les listes blanches des incidents et synthèses validés.

    Args:
        incidents: Incidents déjà validés depuis la collection GeoJSON.
        stats: Synthèse Bloc 3 validée, si elle est disponible.

    Returns:
        Options immuables pour les contrôles de filtrage HTML.
    """
    departments: set[str] = set()
    sectors: set[str] = set()
    groups: dict[str, str] = {}
    statuses: set[str] = set()
    for incident in incidents:
        proprietes = incident.properties
        department = (proprietes.department or "").strip().upper()
        if CODE_DEPARTEMENT.fullmatch(department):
            departments.add(department)
        secteur = normaliser_secteur(proprietes.sector, proprietes.naf_section)
        if secteur is not None:
            sectors.add(secteur)
        groupe = (proprietes.claimed_by or "").strip()
        if groupe and _sans_diacritiques(groupe) not in {"unknown", "inconnu"}:
            groups.setdefault(groupe.casefold(), groupe)
        if proprietes.status in STATUS_LABELS:
            statuses.add(proprietes.status)

    summaries = stats.departments_summary if stats is not None else {}
    severities = {
        summary.status
        for department in departments
        if (summary := summaries.get(department)) is not None
    }
    return OptionsFiltres(
        departments=tuple(
            OptionFiltre(value=code, label=code)
            for code in sorted(departments, key=_cle_departement)
        ),
        sectors=tuple(
            OptionFiltre(value=code, label=SECTEURS[code]) for code in SECTEURS if code in sectors
        ),
        groups=tuple(
            OptionFiltre(value=value, label=value)
            for value in sorted(groups.values(), key=str.casefold)
        ),
        statuses=tuple(
            OptionFiltre(value=code, label=STATUS_LABELS[code])
            for code in STATUTS
            if code in statuses
        ),
        severities=tuple(
            OptionFiltre(value=code, label=SEVERITES[code])
            for code in SEVERITES
            if code in severities
        ),
    )


def _valeurs_valides(
    valeurs: Iterable[str] | None, options: tuple[OptionFiltre, ...], *, ignorer_casse: bool = False
) -> tuple[str, ...]:
    """Conserve les valeurs autorisées dans l'ordre des options, sans doublons.

    Args:
        valeurs: Valeurs demandées par le filtre.
        options: Choix autorisés pour ce filtre.
        ignorer_casse: Active la comparaison sans distinction de casse.

    Returns:
        Valeurs compatibles avec les options proposées.
    """
    by_value = {
        option.value.casefold() if ignorer_casse else option.value: option.value
        for option in options
    }
    choisies = {
        by_value[valeur.strip().casefold() if ignorer_casse else valeur.strip()]
        for valeur in valeurs or ()
        if isinstance(valeur, str)
        and (valeur.strip().casefold() if ignorer_casse else valeur.strip()) in by_value
    }
    return tuple(option.value for option in options if option.value in choisies)


def valider_filtres(
    options: OptionsFiltres,
    *,
    period: str = "all",
    departments: Iterable[str] | None = None,
    sectors: Iterable[str] | None = None,
    groups: Iterable[str] | None = None,
    statuses: Iterable[str] | None = None,
    severities: Iterable[str] | None = None,
) -> FiltresValides:
    """Valide les paramètres GET par rapport aux listes blanches disponibles.

    Les valeurs inconnues sont exclues et une période inconnue devient `all`.
    Les choix multiples sont dédupliqués et réordonnés selon les options.

    Args:
        options: Options autorisées dérivées des exports validés.
        period: Fenêtre temporelle demandée (``24h``, ``7d``, ``30d``, ``all``).
        departments: Codes départementaux sélectionnés.
        sectors: Secteurs normalisés sélectionnés.
        groups: Groupes revendicateurs sélectionnés.
        statuses: Statuts de vérification sélectionnés.
        severities: Niveaux de tension départementale sélectionnés.

    Returns:
        Objet ``FiltresValides`` contenant uniquement des valeurs approuvées.
    """
    periode: Periode = period if period in PERIODES else "all"
    return FiltresValides(
        period=periode,
        departments=_valeurs_valides(departments, options.departments),
        sectors=_valeurs_valides(sectors, options.sectors),
        groups=_valeurs_valides(groups, options.groups, ignorer_casse=True),
        statuses=_valeurs_valides(statuses, options.statuses),
        severities=_valeurs_valides(severities, options.severities),
    )


def _jour_incident(proprietes: ProprietesIncident) -> date:
    """Retourne la date civile validée de première revendication.

    Args:
        proprietes: Propriétés GeoJSON de l'incident.

    Returns:
        Jour utilisé par le filtre temporel.
    """
    return proprietes.first_claim_date


def filtrer_incidents(
    incidents: Sequence[ElementIncident],
    filtres: FiltresValides,
    stats: Statistiques | None,
    date_reference: date,
) -> tuple[ElementIncident, ...]:
    """Applique les critères validés avec AND entre catégories et OR interne.

    La fenêtre `24h` se traduit par la date civile de référence, car l'export
    validé ne fournit pas d'heure de revendication.

    Args:
        incidents: Collection d'incidents déjà validés.
        filtres: Critères immuables, préalablement validés.
        stats: Synthèse départementale Bloc 3 validée, le cas échéant.
        date_reference: Date stable fournie par l'appelant, utile aux tests.

    Returns:
        Tuple des incidents satisfaisant toutes les catégories sélectionnées.
    """
    debut_periode = (
        date_reference - timedelta(days=JOURS_PAR_PERIODE[filtres.period] - 1)
        if filtres.period != "all"
        else None
    )
    summaries = stats.departments_summary if stats is not None else {}
    departements = set(filtres.departments)
    secteurs = set(filtres.sectors)
    groupes = {groupe.casefold() for groupe in filtres.groups}
    statuts = set(filtres.statuses)
    tensions = set(filtres.severities)
    selection: list[ElementIncident] = []

    for incident in incidents:
        proprietes = incident.properties
        jour = _jour_incident(proprietes)
        if debut_periode is not None and not debut_periode <= jour <= date_reference:
            continue
        department = (proprietes.department or "").strip().upper()
        if departements and department not in departements:
            continue
        secteur = normaliser_secteur(proprietes.sector, proprietes.naf_section)
        if secteurs and secteur not in secteurs:
            continue
        if groupes and (proprietes.claimed_by or "").strip().casefold() not in groupes:
            continue
        if statuts and proprietes.status not in statuts:
            continue
        if tensions:
            summary = summaries.get(department)
            if summary is None or summary.status not in tensions:
                continue
        selection.append(incident)
    return tuple(selection)
