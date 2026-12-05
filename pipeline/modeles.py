"""Modèles de données du domaine (incidents, vulnérabilités, avis de sécurité)."""

# Type de date standard Python
from datetime import date

# Énumération sous forme de chaîne de caractères
from enum import StrEnum

# Type Literal pour restreindre les valeurs possibles à un ensemble fixe
from typing import Literal

# Classes et validateurs Pydantic pour la modélisation et validation des données
from pydantic import BaseModel, ConfigDict, Field, HttpUrl

# Statut de vérification d'un incident cyber
StatutVerification = Literal["claimed", "corroborated", "confirmed", "denied"]
StatutVerification = StatutVerification


class ModeleImmutable(BaseModel):
    """Base des modèles de domaine stricts et non réassignables."""

    model_config = ConfigDict(frozen=True, extra="forbid")


class TypeMenace(StrEnum):
    """Types de menaces ou d'attaques cybernétiques."""

    # Attaque par rançongiciel avec chiffrement et/ou extorsion
    RANSOMWARE = "ransomware"
    # Fuite ou publication non autorisée de données sensibles
    DATA_LEAK = "data_leak"
    # Attaque par déni de service distribué
    DDOS = "ddos"
    # Campagne d'hameçonnage ou d'ingénierie sociale
    PHISHING = "phishing"
    # Logiciel voleur d'identifiants et de secrets
    INFOSTEALER = "infostealer"
    # Exploitation de vulnérabilité logicielle ou matérielle
    VULNERABILITY = "vulnerability"
    # Défiguration de site web ou altération visuelle
    DEFACEMENT = "defacement"
    # Intrusion ou anomalie au niveau du réseau
    NETWORK = "network"
    # Infection par logiciel malveillant générique
    MALWARE = "malware"
    # Incident ou alerte d'origine officielle
    OFFICIAL = "official"


TypeMenace = TypeMenace


class TypeSource(StrEnum):
    """Catégories de sources d'information sur les menaces."""

    # Site de fuite opéré par un groupe cybercriminel
    LEAK_SITE = "leak_site"
    # Canal ou groupe Telegram public
    TELEGRAM = "telegram"
    # Forum de discussion ou communauté en ligne
    FORUM = "forum"
    # Article ou dépêche de presse généraliste ou spécialisée
    PRESS = "press"
    # Autorité cyber officielle (ex: ANSSI, CERT-FR, CISA)
    OFFICIAL_AUTHORITY = "official_authority"
    # Communication officielle de l'organisation victime
    ORGANIZATION = "organization"
    # Flux technique ou d'indicateurs de compromission
    TECHNICAL_FEED = "technical_feed"
    # Agrégateur tiers de revendications d'attaques
    CLAIM_AGGREGATOR = "claim_aggregator"


TypeSource = TypeSource


class LocalisationGeo(ModeleImmutable):
    """Informations de géolocalisation d'une organisation victime."""

    # Nom de la commune ou ville
    city: str | None = None
    # Code postal à 5 chiffres
    postal_code: str | None = None
    # Code départemental français (ex: 75, 2A, 974)
    department_code: str | None = None
    # Code région administrative française
    region_code: str | None = None
    # Latitude géographique en degrés décimaux
    latitude: float | None = None
    # Longitude géographique en degrés décimaux
    longitude: float | None = None


LocalisationGeo = LocalisationGeo


class RevendicationAttaquant(ModeleImmutable):
    """Revendication émise par un groupe attaquant."""

    # Nom du groupe ou acteur malveillant
    group_name: str
    # Date à laquelle la revendication a été publiée
    claim_date: date
    # Volume de données annoncé par l'attaquant
    claimed_data_volume: str | None = None
    # Résumé court de la revendication
    summary: str | None = None


RevendicationAttaquant = RevendicationAttaquant


class DeclarationVictime(ModeleImmutable):
    """Déclaration ou communication publique de la victime."""

    # Date de publication du communiqué
    published_at: date
    # Type de canal ou d'émetteur de la déclaration
    source_type: str = "organization"
    # Résumé du communiqué officiel
    statement_summary: str | None = None
    # Indique si un impact opérationnel a été reconnu
    impact_acknowledged: bool | None = None
    # Indique si une fuite de données a été confirmée par la victime
    data_leak_confirmed: bool | None = None


DeclarationVictime = DeclarationVictime


class SignalTechnique(ModeleImmutable):
    """Signal technique corroborant un incident."""

    # Type de signal technique observé
    signal_type: str
    # Date de détection du signal
    detected_at: date
    # Identifiant CVE associé si applicable
    cve_id: str | None = None
    # Flux source ayant rapporté le signal
    source_feed: str | None = None


SignalTechnique = SignalTechnique


class SourceIncident(ModeleImmutable):
    """Référence vers une source documentant un incident."""

    # URL publique vers la source
    url: HttpUrl
    # Type ou catégorie de la source
    type: str | TypeSource
    # Date de publication ou de collecte de l'information
    date: date


SourceIncident = SourceIncident


class Incident(ModeleImmutable):
    """Représentation consolidée d'un incident de sécurité."""

    # Identifiant unique de l'incident
    id: str
    # Nom de l'organisation ou de l'entité ciblée
    organization: str
    # Domaine internet principal de la victime
    domain: str | None = None
    # Numéro SIREN de l'entreprise ou administration
    siren: str | None = None
    # Secteur d'activité économique
    sector: str | None = None
    # Catégorie de menace principale
    threat_type: str | TypeMenace
    # Nom du groupe présumé responsable
    group: str = "Inconnu"
    # Date de la première revendication connue
    first_claim_date: date
    # Statut de vérification de l'incident
    verification_status: StatutVerification = "claimed"
    # Liste des sources corroborant l'incident
    sources: tuple[SourceIncident, ...] = ()
    # Score de corroboration calculé entre 0 et 100
    corroboration_score: int | None = Field(default=None, ge=0, le=100)
    # Données géographiques associées à la victime
    location: LocalisationGeo | None = None
    # Liste des revendications d'attaquants enregistrées
    attacker_claims: tuple[RevendicationAttaquant, ...] = ()
    # Liste des prises de parole de la victime
    victim_statements: tuple[DeclarationVictime, ...] = ()
    # Signaux techniques associés à l'incident
    technical_signals: tuple[SignalTechnique, ...] = ()

    @property
    def attribution_affichee(self) -> str:
        """Formate le libellé d'attribution en français."""
        return f"claimed by {self.group} [status: {self.verification_status}]"


class Vulnerabilite(ModeleImmutable):
    """Vulnérabilité activement exploitée. Jamais rattachée à un lieu."""

    # Identifiant CVE normalisé
    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    # Nom de l'éditeur ou du projet logiciel
    vendor_project: str
    # Nom du produit affecté
    product: str
    # Intitulé ou désignation courte de la vulnérabilité
    name: str
    # Description synthétique de la faille
    short_description: str
    # Mesure ou action corrective requise
    required_action: str
    # Date d'ajout au catalogue de suivi
    date_added: date
    # Date limite recommandée pour appliquer le correctif
    due_date: date | None = None
    # Indique si l'exploitation est avérée dans des rançongiciels
    known_ransomware_use: bool
    # Identifiants CWE associés aux faiblesses sous-jacentes
    cwes: tuple[str, ...] = ()
    # Nom de la source ayant catalogué la vulnérabilité
    source_name: str
    # URL de référence sur la source
    source_url: HttpUrl


Vulnerabilite = Vulnerabilite


class AvisSecurite(ModeleImmutable):
    """Publication d'une autorité : jamais le texte intégral, seulement un court extrait."""

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    # Nom de l'autorité ou source émettrice
    source_name: str
    # Type d'avis ou de publication
    kind: str
    # Titre de l'avis de sécurité
    title: str = Field(max_length=300)
    # Lien officiel vers l'avis complet
    url: HttpUrl
    # Date de publication initiale
    published_at: date
    # Extrait court du résumé de l'avis
    extraire_resume: str = Field(max_length=300, alias="excerpt")
    # Liste des identifiants CVE mentionnés
    cves: tuple[str, ...] = ()


AvisSecurite = AvisSecurite
