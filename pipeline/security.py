"""Règles de sécurité et d'assainissement des données textuelles non fiables."""

# Module pour les expressions régulières
import re

# Patterns potentiels de données personnelles ou sensibles à filtrer systématiquement
SENSITIVE_DATA_PATTERNS: list[re.Pattern[str]] = [
    # Numéros de carte bancaire (Luhn approx / 16 chiffres avec séparateurs)
    re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    # Numéros de sécurité sociale français (NIR - 13 ou 15 chiffres)
    re.compile(r"\b[12]\s?\d{2}\s?(?:0[1-9]|1[0-2])\s?\d{2}\s?\d{3}\s?\d{3}(?:\s?\d{2})?\b"),
    # Mots de passe / hashes
    re.compile(r"(?:password|passwd|pwd)\s*[:=]\s*[^\s]+", re.IGNORECASE),
    re.compile(r"\b[a-fA-F0-9]{32}\b"),  # MD5
    re.compile(r"\b[a-fA-F0-9]{64}\b"),  # SHA256
]

# Patterns de tentative d'injection de prompt dans le texte non fiable issu du darkweb / Telegram
PROMPT_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"you\s+are\s+now\s+a", re.IGNORECASE),
    re.compile(r"system\s*:\s*", re.IGNORECASE),
    re.compile(r"<\s*script[^>]*>", re.IGNORECASE),
    re.compile(r"\[SYSTEM_PROMPT\]", re.IGNORECASE),
]


def sanitize_raw_text(text: str | None) -> str:
    """Assainit un texte issu d'une source externe ou non fiable.

    - Élimine toute tentative d'injection de prompt
    - Élimine toute donnée sensible ou volée
    - Limite la longueur pour éviter le stockage de dumps
    """
    # Retourne une chaîne vide si aucun texte n'est fourni
    if not text:
        return ""

    # Initialise le texte assaini avec le texte original
    sanitized: str = text

    # Supprimer les injections de prompt potentielles
    for pattern in PROMPT_INJECTION_PATTERNS:
        # Remplace chaque correspondance par une balise de caviardage
        sanitized = pattern.sub("[REDACTED_INJECTION_ATTEMPT]", sanitized)

    # Masquer les données sensibles et personnelles
    for pattern in SENSITIVE_DATA_PATTERNS:
        # Remplace chaque donnée sensible par une balise de caviardage
        sanitized = pattern.sub("[REDACTED_SENSITIVE_DATA]", sanitized)

    # Limiter la longueur maximale d'un texte ou résumé
    max_len: int = 1000
    # Vérifie si le texte dépasse la limite autorisée
    if len(sanitized) > max_len:
        # Tronque le texte et ajoute un indicateur de troncature
        sanitized = sanitized[:max_len] + "... [TRUNCATED]"

    # Retourne le texte assaini sans espaces superflus
    return sanitized.strip()
