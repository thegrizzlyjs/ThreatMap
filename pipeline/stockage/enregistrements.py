"""Enregistrements manipulés par la couche d'accès (sans SQL)."""

# Décorateur dataclass pour déclarer des classes d'enregistrement immuables
from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class EnregistrementOrganisation:
    """Enregistrement représentant une organisation ou entreprise en base."""

    # Identifiant unique de l'organisation
    id: int
    # Raison sociale ou nom d'usage
    name: str
    # Nom normalisé pour la recherche et le dédoublonnage
    normalized_name: str
    # Domaine internet principal
    domain: str | None
    # Numéro SIREN de l'établissement
    siren: str | None
    # Libellé du secteur d'activité
    sector: str | None
    # Code NAF/APE associé
    naf_code: str | None
    # Code INSEE de la commune
    commune_code: str | None
    # Nom officiel de la commune
    commune_name: str | None
    # Code du département
    department_code: str | None
    # Latitude géographique
    latitude: float | None
    # Longitude géographique
    longitude: float | None
    # Méthode d'appariement utilisée
    match_method: str | None
    # Indice de confiance de l'appariement
    match_confidence: float | None
    # SIRET de l'établissement siège
    siret_siege: str | None = None
    # Code NAF/APE sous son nom réglementaire explicite
    code_naf: str | None = None
    # Macro-secteur déterminé par la nomenclature NAF
    secteur_macro: str | None = None
    # Score de confiance de la résolution légale
    resolution_confidence: float | None = None
    # Tranche d'effectif salarié INSEE
    tranche_effectif_salarie: str | None = None
    # Catégorie d'entreprise INSEE
    categorie_entreprise: str | None = None
    # Version de la nomenclature NAF utilisée pour la classification
    naf_version: str | None = None
    # Appartenance à un macro-secteur prioritaire
    critical_sector_match: bool = False
    # Niveau de précision géographique obtenu (L1 à L4)
    location_precision: Literal["L1", "L2", "L3", "L4"] | None = None


EnregistrementOrganisation = EnregistrementOrganisation


@dataclass(frozen=True)
class EnregistrementElementBrut:
    """Enregistrement représentant un élément brut issu des collecteurs."""

    # Identifiant unique de l'élément brut
    id: int
    # Nom de la source d'origine
    source: str
    # Identifiant externe attribué par la source
    external_id: str
    # Contenu textuel JSON brut collecté
    payload: str
    # Empreinte SHA-256 du payload
    payload_sha256: str
    # Date et heure ISO de la collecte
    collected_at: str
    # Date et heure ISO du traitement ou None
    processed_at: str | None


EnregistrementElementBrut = EnregistrementElementBrut


@dataclass(frozen=True)
class EnregistrementIncident:
    """Enregistrement représentant un incident consolidé."""

    # Identifiant unique déterministe de l'incident
    id: str
    # Clé étrangère vers l'organisation rattachée ou None
    organization_id: int | None
    # Nom d'origine de la victime
    victim_name: str
    # Nom normalisé de la victime
    normalized_name: str
    # Domaine internet
    domain: str | None
    # Catégorie de menace cyber
    threat_type: str
    # Nom du groupe d'attaquants
    group_name: str | None
    # Date de première revendication (YYYY-MM-DD)
    first_claim_date: str
    # Statut de vérification
    verification_status: str
    # Score calculé de corroboration
    corroboration_score: int | None
    # Secteur déclaré lors de l'attaque
    claimed_sector: str | None
    # Horodatage ISO de création
    created_at: str
    # Horodatage ISO de dernière mise à jour
    updated_at: str


EnregistrementIncident = EnregistrementIncident


@dataclass(frozen=True)
class EnregistrementSourceIncident:
    """Enregistrement d'une source rattachée à un incident."""

    # Identifiant unique de la liaison
    id: int
    # Identifiant de l'incident rattaché
    identifiant_incident: str
    # Référence optionnelle vers l'élément brut d'origine
    raw_item_id: int | None
    # Nom de la source émettrice
    source_name: str
    # Catégorie de source
    source_type: str
    # URL de la preuve ou publication
    url: str
    # Date de publication ou de collecte (YYYY-MM-DD)
    published_at: str


EnregistrementSourceIncident = EnregistrementSourceIncident


@dataclass(frozen=True)
class EnregistrementEvenementVerification:
    """Enregistrement d'un événement d'évaluation du statut d'un incident."""

    # Identifiant unique de l'événement
    id: int
    # Identifiant de l'incident évalué
    identifiant_incident: str
    # Nouveau statut attribué
    status: str
    # Horodatage ISO de l'événement
    occurred_at: str
    # Justification textuelle de la décision
    reason: str
    # URL de la source ayant motivé le changement
    source_url: str | None


EnregistrementEvenementVerification = EnregistrementEvenementVerification


@dataclass(frozen=True)
class EnregistrementExecutionCollecteur:
    """Enregistrement du journal d'exécution d'un collecteur."""

    # Identifiant unique de l'exécution
    id: int
    # Nom du collecteur exécuté
    source: str
    # Horodatage ISO de début
    started_at: str
    # Horodatage ISO de fin ou None si en cours
    finished_at: str | None
    # Statut final de l'exécution
    status: str
    # Nombre d'éléments observés
    items_seen: int
    # Nombre de nouveaux éléments enregistrés
    items_new: int
    # Nombre de requêtes HTTP effectuées
    responses: int
    # Message d'erreur éventuel
    error: str | None


EnregistrementExecutionCollecteur = EnregistrementExecutionCollecteur
