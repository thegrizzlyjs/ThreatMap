"""Agrégats immuables utilisés par le tableau de bord statique."""

import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Any

from pydantic import ValidationError

from pipeline.modeles_export import Flux, ProprietesIncident, Statistiques

JOURS_ACTIVITE = 7
LIMITE_CHRONOLOGIE = 30
LIBELLES_STATUT = {
    "claimed": "Revendiqué (non confirmé)",
    "corroborated": "Corroboré",
    "confirmed": "Confirmé",
    "denied": "Démenti",
}


@dataclass(frozen=True, slots=True)
class SecteurTableau:
    """Compte agrégé d'un secteur NAF pour le podium du tableau de bord."""

    label: str
    count: int


@dataclass(frozen=True, slots=True)
class EvenementChronologie:
    """Événement public prêt à être rendu dans la chronologie."""

    kind: str
    kind_label: str
    event_date: date
    title: str
    summary: str
    source: str
    href: str | None = None
    status: str | None = None
    status_label: str | None = None
    claimed_by: str | None = None
    cves: tuple[str, ...] = ()
    correlation_note: str | None = None


@dataclass(frozen=True, slots=True)
class TableauBord:
    """Indicateurs calculés depuis les exports publics et leur chronologie."""

    active_incidents: int
    critical_incidents: int
    classified_incidents: int
    critical_share: float | None
    top_sectors: tuple[SecteurTableau, ...]
    alerts_today: int | None
    events: tuple[EvenementChronologie, ...]
    as_of: date


def identifiant_page(identifiant: str) -> str:
    """Retourne un identifiant non réversible pour une page d'incident statique.

    Args:
        identifiant: Identifiant interne complet de l'incident.

    Returns:
        Préfixe hexadécimal de 20 caractères issu du hachage SHA-256.
    """
    return hashlib.sha256(identifiant.encode("utf-8")).hexdigest()[:20]


def _evenements_incidents(
    incidents: Sequence[ProprietesIncident],
) -> list[EvenementChronologie]:
    """Prépare les revendications récentes avec leur attribution obligatoire.

    Args:
        incidents: Incidents pris en compte dans le calcul.

    Returns:
        Événements de la chronologie issus des incidents.
    """
    evenements: list[EvenementChronologie] = []
    for incident in incidents:
        source = incident.sources[0].name if incident.sources else "Source publique"
        evenements.append(
            EvenementChronologie(
                kind="incident",
                kind_label="Signalement",
                event_date=incident.first_claim_date,
                title=incident.organization,
                summary=f"Type de menace déclaré : {incident.threat_type}.",
                source=source,
                href=f"incidents/{identifiant_page(incident.id)}.html",
                status=incident.status,
                status_label=LIBELLES_STATUT[incident.status],
                claimed_by=incident.claimed_by or "unknown",
            )
        )
    return evenements


def _incidents_flux(
    features: Sequence[dict[str, Any]],
    feed: Flux | None,
    incidents_filtres: Sequence[ProprietesIncident] | None = None,
) -> list[ProprietesIncident]:
    """Retourne la sélection explicite, sinon le flux ou le GeoJSON local.

    Args:
        features: Entités GeoJSON du jeu de données.
        feed: Flux des événements publiés.
        incidents_filtres: Incidents retenus après filtrage.

    Returns:
        Propriétés des incidents retenus pour le flux.
    """
    if incidents_filtres is not None:
        return list(incidents_filtres)
    if feed is not None:
        return list(feed.incidents)
    incidents: list[ProprietesIncident] = []
    for feature in features:
        if len(incidents) >= LIMITE_CHRONOLOGIE:
            break
        proprietes = feature.get("properties")
        if not isinstance(proprietes, dict):
            continue
        try:
            incidents.append(ProprietesIncident.model_validate(proprietes))
        except ValidationError:
            continue
    return incidents


def _evenements_flux(feed: Flux | None, stats: Statistiques | None) -> list[EvenementChronologie]:
    """Construit les cartes d'avis, de CVE KEV et d'alertes statistiques.

    Args:
        feed: Flux des événements publiés.
        stats: Statistiques du dernier export.

    Returns:
        Événements de la chronologie reconstruits à partir des exports.
    """
    cves_kev = {item.cve_id.upper() for item in feed.vulnerabilities} if feed is not None else set()
    cves_avis = (
        {cve.upper() for avis in feed.advisories for cve in avis.cves}
        if feed is not None
        else set()
    )
    evenements: list[EvenementChronologie] = []
    if feed is not None:
        for avis in feed.advisories:
            cves = tuple(sorted({cve.upper() for cve in avis.cves}))
            recoupements = tuple(cve for cve in cves if cve in cves_kev)
            evenements.append(
                EvenementChronologie(
                    kind="advisory",
                    kind_label="Avis officiel",
                    event_date=avis.published_at,
                    title=avis.title,
                    summary=avis.extraire_resume,
                    source=avis.source_name,
                    href=str(avis.url),
                    cves=cves,
                    correlation_note=(
                        "CVE également présente dans le catalogue CISA KEV : "
                        + ", ".join(recoupements)
                        + ". Ce recoupement ne prouve pas une exploitation dans un incident."
                        if recoupements
                        else None
                    ),
                )
            )
        for vulnerabilite in feed.vulnerabilities:
            cve = vulnerabilite.cve_id.upper()
            meme_cve_avis = cve in cves_avis
            evenements.append(
                EvenementChronologie(
                    kind="kev",
                    kind_label="CISA KEV · exploitation connue",
                    event_date=vulnerabilite.date_added,
                    title=f"{cve} — {vulnerabilite.name}",
                    summary=(
                        f"{vulnerabilite.vendor_project} · {vulnerabilite.product}. "
                        f"{vulnerabilite.short_description}"
                    ),
                    source=vulnerabilite.source_name,
                    href=str(vulnerabilite.source_url),
                    cves=(cve,),
                    correlation_note=(
                        "Cette CVE figure aussi dans un ou plusieurs avis officiels du flux ; "
                        "cela ne relie pas la vulnérabilité à une victime particulière."
                        if meme_cve_avis
                        else None
                    ),
                )
            )

    if stats is not None:
        for alerte in stats.critical_alerts:
            correspondance = re.match(r"ALT-(\d{8})-", alerte.id)
            if correspondance is None:
                continue
            try:
                jour = datetime.strptime(correspondance.group(1), "%Y%m%d").date()
            except ValueError:
                continue
            cves = tuple(sorted({cve.upper() for cve in alerte.correlated_cve}))
            recoupements = tuple(cve for cve in cves if cve in cves_kev or cve in cves_avis)
            evenements.append(
                EvenementChronologie(
                    kind="critical-alert",
                    kind_label="Alerte statistique · critique",
                    event_date=jour,
                    title=f"Département {alerte.department} · {alerte.sector}",
                    summary=alerte.summary,
                    source="Synthèse statistique ThreatMap",
                    cves=cves,
                    correlation_note=(
                        "CVE en recoupement avec les référentiels du flux : "
                        + ", ".join(recoupements)
                        + ". Il s'agit d'un signal statistique, pas d'une confirmation."
                        if recoupements
                        else None
                    ),
                )
            )
    return evenements


def construire_tableau_bord(
    features: Sequence[dict[str, Any]],
    stats: Statistiques | None,
    feed: Flux | None,
    generated_at: datetime,
    limit: int = LIMITE_CHRONOLOGIE,
    *,
    incidents_filtres: Sequence[ProprietesIncident] | None = None,
) -> TableauBord:
    """Calcule des indicateurs de période et la chronologie sans accès réseau.

    Les incidents actifs correspondent ici aux signalements non démentis des sept
    derniers jours. La part critique est calculée parmi ceux dont le département
    possède une synthèse Bloc 3; elle décrit un contexte territorial, pas une
    gravité attribuée à chaque incident. Les sources d'alertes ne fournissant
    qu'une date, ``alerts_today`` compte les publications datées du jour civil.

    Args:
        features: Liste de features GeoJSON issues de l'export des incidents.
        stats: Statistiques agrégées éventuelles de la plateforme.
        feed: Flux des vulnérabilités et avis de sécurité récents.
        generated_at: Horodatage de référence utilisé pour les calculs de période.
        limit: Nombre maximal d'événements conservés dans la chronologie.
        incidents_filtres: Sous-ensemble optionnel d'incidents déjà filtrés.

    Returns:
        Objet ``TableauBord`` contenant les indicateurs et événements consolidés.
    """
    as_of = generated_at.date()
    debut_periode = as_of - timedelta(days=JOURS_ACTIVITE - 1)
    summaries = stats.departments_summary if stats is not None else {}
    active_incidents = 0
    critical_incidents = 0
    classified_incidents = 0
    for feature in features:
        proprietes = feature.get("properties")
        if not isinstance(proprietes, dict):
            continue
        valeur_date = proprietes.get("first_claim_date")
        if isinstance(valeur_date, datetime):
            jour = valeur_date.date()
        elif isinstance(valeur_date, date):
            jour = valeur_date
        elif isinstance(valeur_date, str):
            try:
                jour = date.fromisoformat(valeur_date[:10])
            except ValueError:
                continue
        else:
            continue
        if not debut_periode <= jour <= as_of or proprietes.get("status") == "denied":
            continue
        active_incidents += 1
        department = proprietes.get("department")
        resume = summaries.get(department) if isinstance(department, str) else None
        if resume is not None:
            classified_incidents += 1
            if resume.status == "critical":
                critical_incidents += 1

    critical_share = (
        round(critical_incidents / classified_incidents * 100, 1) if classified_incidents else None
    )
    top_sectors: tuple[SecteurTableau, ...] = ()
    if incidents_filtres is not None:
        comptages_secteurs: dict[str, tuple[str, int]] = {}
        for incident in incidents_filtres:
            label = (incident.sector or incident.naf_section or "").strip()
            if label.casefold() in {"", "inconnu", "unknown"}:
                continue
            cle = label.casefold()
            label_existant, count = comptages_secteurs.get(cle, (label, 0))
            comptages_secteurs[cle] = (label_existant, count + 1)
        top_sectors = tuple(
            SecteurTableau(label=label, count=count)
            for label, count in sorted(
                comptages_secteurs.values(),
                key=lambda item: (-item[1], item[0].casefold()),
            )[:3]
        )
    elif stats is not None:
        top_sectors = tuple(
            SecteurTableau(label=label, count=count)
            for label, count in sorted(
                (
                    (label, count)
                    for label, count in stats.by_sector.items()
                    if label.strip().casefold() not in {"", "inconnu", "unknown"} and count > 0
                ),
                key=lambda item: (-item[1], item[0].casefold()),
            )[:3]
        )

    alerts_today: int | None = None
    if feed is not None:
        alerts_today = sum(avis.published_at == as_of for avis in feed.advisories)
        alerts_today += sum(
            vulnerabilite.date_added == as_of for vulnerabilite in feed.vulnerabilities
        )

    incidents_flux = _incidents_flux(features, feed, incidents_filtres)
    evenements = _evenements_incidents(incidents_flux)
    evenements.extend(_evenements_flux(feed, stats))
    evenements.sort(
        key=lambda event: (event.event_date, event.kind, event.title.casefold()),
        reverse=True,
    )
    return TableauBord(
        active_incidents=active_incidents,
        critical_incidents=critical_incidents,
        classified_incidents=classified_incidents,
        critical_share=critical_share,
        top_sectors=top_sectors,
        alerts_today=alerts_today,
        events=tuple(evenements[: max(0, limit)]),
        as_of=as_of,
    )
