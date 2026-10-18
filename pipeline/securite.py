"""Règles de sécurité et d'assainissement des données textuelles non fiables."""

# Fonctions de hachage SHA-256
import hashlib

# Module pour les expressions régulières
import re

# Motifs potentiels de données personnelles ou sensibles à filtrer systématiquement
MOTIFS_DONNEES_SENSIBLES: list[re.Pattern[str]] = [
    # Numéros de carte bancaire (Luhn approx / 16 chiffres avec séparateurs)
    re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    # Numéros de sécurité sociale français (NIR - 13 ou 15 chiffres)
    re.compile(r"\b[12]\s?\d{2}\s?(?:0[1-9]|1[0-2])\s?\d{2}\s?\d{3}\s?\d{3}(?:\s?\d{2})?\b"),
    # Mots de passe / hashes
    re.compile(r"(?:password|passwd|pwd)\s*[:=]\s*[^\s]+", re.IGNORECASE),
    re.compile(r"\b[a-fA-F0-9]{32}\b"),  # MD5
    re.compile(r"\b[a-fA-F0-9]{64}\b"),  # SHA256
]
MOTIFS_DONNEES_SENSIBLES = MOTIFS_DONNEES_SENSIBLES

# Motifs de tentative d'injection de prompt dans le texte non fiable issu du darkweb / Telegram
MOTIFS_INJECTION_PROMPT: list[re.Pattern[str]] = [
    re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"you\s+are\s+now\s+a", re.IGNORECASE),
    re.compile(r"system\s*:\s*", re.IGNORECASE),
    re.compile(r"<\s*script[^>]*>", re.IGNORECASE),
    re.compile(r"\[SYSTEM_PROMPT\]", re.IGNORECASE),
]
MOTIFS_INJECTION_PROMPT = MOTIFS_INJECTION_PROMPT


def assainir_texte_brut(texte: str | None) -> str:
    """Assainit un texte issu d'une source externe ou non fiable.

    - Élimine toute tentative d'injection de prompt
    - Élimine toute donnée sensible ou volée
    - Limite la longueur pour éviter le stockage de dumps
    """
    # Retourne une chaîne vide si aucun texte n'est fourni
    if not texte:
        return ""

    # Initialise le texte assaini avec le texte original
    assaini: str = texte

    # Supprimer les injections de prompt potentielles
    for motif in MOTIFS_INJECTION_PROMPT:
        # Remplace chaque correspondance par une balise de caviardage
        assaini = motif.sub("[REDACTED_INJECTION_ATTEMPT]", assaini)

    # Masquer les données sensibles et personnelles
    for motif in MOTIFS_DONNEES_SENSIBLES:
        # Remplace chaque donnée sensible par une balise de caviardage
        assaini = motif.sub("[REDACTED_SENSITIVE_DATA]", assaini)

    # Limiter la longueur maximale d'un texte ou résumé
    longueur_max: int = 1000
    # Vérifie si le texte dépasse la limite autorisée
    if len(assaini) > longueur_max:
        # Tronque le texte et ajoute un indicateur de troncature
        assaini = assaini[:longueur_max] + "... [TRUNCATED]"

    # Retourne le texte assaini sans espaces superflus
    return assaini.strip()


def sha256_texte(texte: str) -> str:
    """Calcule l'empreinte hexadécimale SHA-256 d'une chaîne UTF-8."""
    return hashlib.sha256(texte.encode("utf-8")).hexdigest()


def sha256_octets(octets: bytes) -> str:
    """Calcule l'empreinte hexadécimale SHA-256 d'octets bruts."""
    return hashlib.sha256(octets).hexdigest()
