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
from pipeline.collectors.ransomware_live import Claim, parse_claim

# Normalisation de noms
from pipeline.enrichment.normalize import normalize_name

# Résolution d'organisations
from pipeline.enrichment.resolver import OrganizationResolver

# Couche d'accès aux données
from pipeline.storage import Repository

# Enregistrement d'incident
from pipeline.storage.records import IncidentRecord

# Logger du module incidents
logger: logging.Logger = logging.getLogger(__name__)

# Nom de la source des revendications
CLAIM_SOURCE: str = "ransomware.live"
# Deux revendications visant la même victime à moins de N jours forment un seul incident
DEDUP_WINDOW_DAYS: int = 30


@dataclass
class BuildReport:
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


def build_incidents(repo: Repository, resolver: OrganizationResolver | None = None) -> BuildReport:
    """Consolide les éléments bruts de revendications en incidents dédoublonnés."""
    # Instancie le rapport de compilation
    report: BuildReport = BuildReport()
    # Parcourt chaque élément brut non encore traité
    for item in repo.list_unprocessed_raw_items(CLAIM_SOURCE):
        # Incrémente le compteur des éléments examinés
        report.processed += 1
        # Parse la charge utile en modèle Claim
        claim: Claim | None = parse_claim(json.loads(item.payload))
        # Ignore l'élément s'il est invalide ou incomplet
        if claim is None:
            # Avertit dans les logs
            logger.warning("Élément %s ignoré : champs obligatoires absents", item.external_id)
            # Incrémente les rejets
            report.rejected += 1
            # Marque l'élément brut comme traité
            repo.mark_raw_item_processed(item.id)
            continue
        # Recherche un éventuel incident existant en doublon
        existing: IncidentRecord | None = find_duplicate(repo, claim)
        # Si aucun doublon, crée un nouvel incident
        if existing is None:
            incident_id: str = create_claimed_incident(repo, claim, resolver, report)
            report.created += 1
        else:
            # Conserve l'ID de l'incident existant
            incident_id = existing.id
            # Met à jour la date la plus ancienne si nécessaire
            if claim.claim_date.isoformat() < existing.first_claim_date:
                repo.update_incident(incident_id, first_claim_date=claim.claim_date.isoformat())
            # Incrémente le compteur de fusions
            report.merged += 1
        # Rattache les sources documentant la revendication
        attach_sources(repo, incident_id, claim, item.id)
        # Marque l'élément brut comme traité
        repo.mark_raw_item_processed(item.id)
        # Valide la transaction
        repo.commit()
    # Retourne le rapport complet
    return report


def find_duplicate(repo: Repository, claim: Claim) -> IncidentRecord | None:
    """Recherche un incident existant correspondant à la victime dans la fenêtre temporelle."""
    # Normalise le nom de la victime
    normalized: str = normalize_name(claim.victim)
    # Parcourt les incidents candidats par nom ou domaine
    for incident in repo.find_incidents(normalized_name=normalized, domain=claim.domain):
        # Ne compare qu'au sein du même type de menace
        if incident.threat_type != "ransomware":
            continue
        # Calcule l'écart en jours entre les deux dates
        gap: int = abs((date.fromisoformat(incident.first_claim_date) - claim.claim_date).days)
        # Si l'écart est dans la fenêtre autorisée, retourne l'incident existant
        if gap <= DEDUP_WINDOW_DAYS:
            return incident
    # Aucun doublon trouvé
    return None


def create_claimed_incident(
    repo: Repository, claim: Claim, resolver: OrganizationResolver | None, report: BuildReport
) -> str:
    """Crée un nouvel incident avec rattachement d'organisation optionnel."""
    # Identifiant de l'organisation initialisé à None
    organization_id: int | None = None
    # Tente la résolution Sirene si un résolveur est fourni
    if resolver is not None:
        try:
            resolution = resolver.resolve(claim.victim, claim.domain)
        except Exception as exc:  # noqa: BLE001 - l'enrichissement ne bloque jamais la création
            # Enregistre un avertissement sans bloquer le pipeline
            logger.warning("Rattachement impossible pour %s : %s", claim.victim, exc)
            resolution = None
        # Si la résolution aboutit, enregistre l'organisation
        if resolution is not None:
            candidate, location = resolution.candidate, resolution.location
            organization_id = repo.upsert_organization(
                name=candidate.name,
                normalized_name=normalize_name(candidate.name),
                domain=claim.domain,
                siren=candidate.siren,
                sector=candidate.naf_section,
                naf_code=candidate.naf_code,
                commune_code=candidate.commune_code,
                commune_name=location.commune_name if location else candidate.commune_name,
                department_code=candidate.department_code,
                latitude=location.latitude if location else None,
                longitude=location.longitude if location else None,
                match_method=resolution.method,
                match_confidence=resolution.confidence,
            )
            # Incrémente le compteur de géolocalisations
            report.located += int(location is not None)
    # Génère l'identifiant unique de l'incident
    incident_id: str = make_incident_id(claim)
    # Crée l'enregistrement d'incident
    repo.create_incident(
        incident_id=incident_id,
        organization_id=organization_id,
        victim_name=claim.victim,
        normalized_name=normalize_name(claim.victim),
        domain=claim.domain,
        threat_type="ransomware",
        group_name=claim.group,
        first_claim_date=claim.claim_date.isoformat(),
        verification_status="claimed",
        claimed_sector=claim.sector,
    )
    # Enregistre l'événement initial de vérification
    repo.add_verification_event(
        incident_id=incident_id,
        status="claimed",
        reason=f"Revendiqué par {claim.group} (relevé par {CLAIM_SOURCE}) ; non confirmé",
        source_url=str(claim.source_url),
    )
    # Retourne l'identifiant de l'incident créé
    return incident_id


def attach_sources(repo: Repository, incident_id: str, claim: Claim, raw_item_id: int) -> None:
    """Rattache les sources de données (agrégateur, presse) à l'incident."""
    # Ajoute la source de l'agrégateur de revendications
    repo.add_incident_source(
        incident_id=incident_id,
        source_name=CLAIM_SOURCE,
        source_type="claim_aggregator",
        url=str(claim.source_url),
        published_at=claim.claim_date.isoformat(),
        raw_item_id=raw_item_id,
    )
    # Ajoute la source de presse si mentionnée
    if claim.press_url is not None:
        repo.add_incident_source(
            incident_id=incident_id,
            source_name="presse",
            source_type="press",
            url=str(claim.press_url),
            published_at=claim.claim_date.isoformat(),
        )


def make_incident_id(claim: Claim) -> str:
    """Construit un identifiant SHA-256 déterministe pour une revendication."""
    # Concatène les attributs discriminants
    key: str = "|".join(
        ["ransomware", claim.domain or normalize_name(claim.victim), claim.group.lower(),
         claim.claim_date.isoformat()]
    )
    # Hache la clé et retourne le préfixe identifiant
    return "inc-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
