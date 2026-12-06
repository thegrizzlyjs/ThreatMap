"""Pipeline éléments bruts → incidents, avec déduplication.

Toute revendication crée ou complète un incident au statut ``claimed`` : jamais un fait établi.
"""

# Fonctions de hachage SHA-256
import hashlib

# Décodage JSON
import json

# Journalisation des étapes
import logging

# Classe de données pour le rapport de construction
from dataclasses import dataclass

# Type date standard
from datetime import date

# Modèle et parseur de revendications
from pipeline.collecteurs.ransomware_live import (
    Revendication,
    analyser_revendication,
    normaliser_domaine,
)

# Normalisation de noms
from pipeline.enrichissement.normalisation import normaliser_nom

# Résolution d'organisations
from pipeline.enrichissement.resoluteur import STATUT_RESOLU, ResouteurOrganisations

# Couche d'accès aux données
from pipeline.stockage import Depot

# Enregistrement d'incident
from pipeline.stockage.enregistrements import EnregistrementIncident

# Logger du module incidents
logger: logging.Logger = logging.getLogger(__name__)

# Nom de la source des revendications
CLAIM_SOURCE: str = "ransomware.live"
# Deux revendications visant la même victime à moins de N jours forment un seul incident
DEDUP_WINDOW_DAYS: int = 30


@dataclass
class RapportConstruction:
    """Compte-rendu du traitement des éléments bruts vers les incidents."""

    # Nombre total d'éléments traités
    processed: int = 0
    # Nombre d'incidents créés
    created: int = 0
    # Nombre de revendications fusionnées dans un incident existant
    merged: int = 0
    # Nombre d'éléments invalides rejetés
    rejected: int = 0
    # Nombre d'incidents géolocalisés
    located: int = 0


def construire_incidents(
    repo: Depot, resoluteur: ResouteurOrganisations | None = None
) -> RapportConstruction:
    """Consolide les éléments bruts de revendications en incidents dédoublonnés.

    Args:
        repo: Dépôt SQLite contenant les revendications brutes à traiter.
        resoluteur: Résolveur optionnel d'organisations françaises et géocodage.

    Returns:
        Rapport synthétisant les éléments traités, créés, fusionnés et rejetés.
    """
    # Instancie le rapport de compilation
    report: RapportConstruction = RapportConstruction()
    # Parcourt chaque élément brut non encore traité
    for item in repo.lister_elements_bruts_non_traites(CLAIM_SOURCE):
        # Incrémente le compteur des éléments examinés
        report.processed += 1
        # Parse la charge utile en modèle Revendication
        claim: Revendication | None = analyser_revendication(json.loads(item.payload))
        # Ignore l'élément s'il est invalide ou incomplet
        if claim is None:
            # Avertit dans les logs
            logger.warning("Élément %s ignoré : champs obligatoires absents", item.external_id)
            # Incrémente les rejets
            report.rejected += 1
            # Marque l'élément brut comme traité dans une transaction atomique
            with repo.transaction():
                repo.marquer_element_brut_traite(item.id)
            continue
        with repo.transaction():
            # Recherche un éventuel incident existant en doublon
            existing: EnregistrementIncident | None = trouver_doublon(repo, claim)
            # Si aucun doublon, crée un nouvel incident
            if existing is None:
                identifiant_incident: str = creer_incident_revendique(
                    repo, claim, resoluteur, report
                )
                report.created += 1
            else:
                # Conserve l'ID de l'incident existant
                identifiant_incident = existing.id
                # Met à jour la date la plus ancienne si nécessaire
                if claim.claim_date.isoformat() < existing.first_claim_date:
                    repo.mettre_a_jour_incident(
                        identifiant_incident, first_claim_date=claim.claim_date.isoformat()
                    )
                # Incrémente le compteur de fusions
                report.merged += 1
            # Rattache les sources documentant la revendication
            associer_sources(repo, identifiant_incident, claim, item.id)
            # Marque l'élément brut comme traité
            repo.marquer_element_brut_traite(item.id)
    # Retourne le rapport complet
    return report


def trouver_doublon(repo: Depot, claim: Revendication) -> EnregistrementIncident | None:
    """Recherche un incident existant correspondant à la victime dans la fenêtre temporelle.

    Args:
        repo: Dépôt SQLite dans lequel rechercher les incidents existants.
        claim: Revendication normalisée à comparer aux incidents enregistrés.

    Returns:
        L'incident existant correspondant dans la fenêtre de déduplication, ou ``None``.
    """
    # Normalise le nom de la victime
    normalized: str = normaliser_nom(claim.victim)
    candidats: list[tuple[int, str, EnregistrementIncident]] = []
    # Parcourt les incidents candidats par nom ou domaine
    for incident in repo.rechercher_incidents(normalized_name=normalized, domain=claim.domain):
        # Ne compare qu'au sein du même type de menace
        if incident.threat_type != "ransomware":
            continue
        # Calcule l'écart en jours entre les deux dates
        gap: int = abs((date.fromisoformat(incident.first_claim_date) - claim.claim_date).days)
        # Si l'écart est dans la fenêtre autorisée, retient le candidat
        if gap <= DEDUP_WINDOW_DAYS:
            candidats.append((gap, incident.id, incident))
    if not candidats:
        return None
    candidats.sort(key=lambda item: (item[0], item[1]))
    return candidats[0][2]


def creer_incident_revendique(
    repo: Depot,
    claim: Revendication,
    resoluteur: ResouteurOrganisations | None,
    report: RapportConstruction,
) -> str:
    """Crée un nouvel incident avec rattachement d'organisation optionnel.

    Args:
        repo: Dépôt SQLite cible pour l'incident et son éventuelle organisation.
        claim: Revendication validée à enregistrer.
        resoluteur: Résolveur optionnel d'entreprises et de communes.
        report: Rapport cumulatif mis à jour lorsque l'incident est géolocalisé.

    Returns:
        Identifiant unique attribué au nouvel incident créé.
    """
    # Identifiant de l'organisation initialisé à None
    organization_id: int | None = None
    # Tente la résolution Sirene si un résolveur est fourni
    if resoluteur is not None:
        try:
            resolution = resoluteur.resoudre(claim.victim, claim.domain)
        except Exception as exc:  # noqa: BLE001 - l'enrichissement ne bloque jamais la création
            # Enregistre un avertissement sans bloquer le pipeline
            logger.warning("Rattachement impossible pour %s : %s", claim.victim, exc)
            resolution = None
        # Si la résolution aboutit, enregistre l'organisation
        if (
            resolution is not None
            and resolution.status == STATUT_RESOLU
            and resolution.candidate is not None
        ):
            candidate, location = resolution.candidate, resolution.location
            organization_id = repo.enregistrer_organisation(
                name=candidate.name,
                normalized_name=normaliser_nom(candidate.name),
                domain=claim.domain,
                siren=candidate.siren,
                sector=resolution.secteur_macro,
                naf_code=resolution.code_naf,
                commune_code=candidate.commune_code,
                commune_name=location.commune_name if location else candidate.commune_name,
                department_code=(
                    resolution.department_code
                    or (location.department_code if location else None)
                    or candidate.department_code
                ),
                latitude=location.latitude if location else None,
                longitude=location.longitude if location else None,
                match_method=resolution.method,
                match_confidence=resolution.confidence,
                siret_siege=resolution.siret_siege,
                code_naf=resolution.code_naf,
                secteur_macro=resolution.secteur_macro,
                resolution_confidence=resolution.resolution_confidence,
                tranche_effectif_salarie=resolution.tranche_effectif_salarie,
                categorie_entreprise=resolution.categorie_entreprise,
                naf_version=resolution.naf_version,
                critical_sector_match=resolution.critical_sector_match,
                location_precision=location.precision if location else None,
            )
            # Incrémente le compteur de géolocalisations
            report.located += int(location is not None and location.precision in {"L1", "L2"})
    # Génère l'identifiant unique de l'incident
    identifiant_incident: str = creer_identifiant_incident(claim)
    # Crée l'enregistrement d'incident
    repo.creer_incident(
        identifiant_incident=identifiant_incident,
        organization_id=organization_id,
        victim_name=claim.victim,
        normalized_name=normaliser_nom(claim.victim),
        domain=claim.domain,
        threat_type="ransomware",
        group_name=claim.group,
        first_claim_date=claim.claim_date.isoformat(),
        verification_status="claimed",
        claimed_sector=claim.sector,
    )
    # Enregistre l'événement initial de vérification
    repo.ajouter_evenement_verification(
        identifiant_incident=identifiant_incident,
        status="claimed",
        reason=f"Revendiqué par {claim.group} (relevé par {CLAIM_SOURCE}) ; non confirmé",
        source_url=str(claim.source_url),
    )
    # Retourne l'identifiant de l'incident créé
    return identifiant_incident


def associer_sources(
    repo: Depot, identifiant_incident: str, claim: Revendication, raw_item_id: int
) -> None:
    """Rattache les sources de données (agrégateur, presse) à l'incident.

    Args:
        repo: Dépôt SQLite cible.
        identifiant_incident: Identifiant de l'incident auquel lier les sources.
        claim: Revendication portant l'URL source et une éventuelle mention presse.
        raw_item_id: Identifiant de la ligne brute d'origine dans ``raw_items``.
    """
    # Ajoute la source de l'agrégateur de revendications
    repo.ajouter_source_incident(
        identifiant_incident=identifiant_incident,
        source_name=CLAIM_SOURCE,
        source_type="claim_aggregator",
        url=str(claim.source_url),
        published_at=claim.claim_date.isoformat(),
        raw_item_id=raw_item_id,
    )
    # Ajoute la source de presse si mentionnée
    if claim.press_url is not None:
        repo.ajouter_source_incident(
            identifiant_incident=identifiant_incident,
            source_name="presse",
            source_type="press",
            url=str(claim.press_url),
            published_at=claim.claim_date.isoformat(),
        )


def creer_identifiant_incident(claim: Revendication) -> str:
    """Construit un identifiant SHA-256 déterministe pour une revendication.

    Args:
        claim: Revendication dont les attributs discriminants composent l'empreinte.

    Returns:
        Identifiant préfixé par ``inc-`` suivi de 16 caractères hexadécimaux.
    """
    # Concatène les attributs discriminants
    domaine = normaliser_domaine(claim.domain)
    nom_canonique = normaliser_nom(claim.victim) or claim.victim.strip().casefold()
    key: str = "|".join(
        [
            "ransomware",
            domaine or nom_canonique,
            claim.group.strip().lower(),
            claim.claim_date.isoformat(),
        ]
    )
    # Hache la clé et retourne le préfixe identifiant
    return "inc-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
