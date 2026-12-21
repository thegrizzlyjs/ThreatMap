"""Règles de sécurité et d'assainissement des données textuelles non fiables."""

# Fonctions de hachage SHA-256
import hashlib
import hmac

# Module pour les expressions régulières
import re

# Candidats numéros de carte bancaire (15 ou 16 chiffres, séparateurs simples).
# Un SIRET (14 chiffres, également validé par Luhn) n'est volontairement pas visé.
MOTIF_CARTE_BANCAIRE: re.Pattern[str] = re.compile(r"(?<![\d-])(?:\d[ -]?){14,15}\d(?![\d-])")

# Motifs potentiels de données personnelles ou sensibles à filtrer systématiquement
MOTIFS_DONNEES_SENSIBLES: list[re.Pattern[str]] = [
    # Numéros de sécurité sociale français (NIR - 13 ou 15 chiffres)
    re.compile(r"\b[12]\s?\d{2}\s?(?:0[1-9]|1[0-2])\s?\d{2}\s?\d{3}\s?\d{3}(?:\s?\d{2})?\b"),
    # Mots de passe / hashes
    re.compile(r"(?:password|passwd|pwd)\s*[:=]\s*[^\s]+", re.IGNORECASE),
    # Données personnelles et adresses réseau
    re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE),
    # Adresses IPv4 dont chaque octet est compris entre 0 et 255, hors numéros de version
    re.compile(
        r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\w.])"
    ),
    re.compile(r"\b[a-fA-F0-9]{32}\b"),  # MD5
    re.compile(r"\b[a-fA-F0-9]{64}\b"),  # SHA256
]

# Motifs de tentative d'injection de prompt dans le texte non fiable issu du darkweb / Telegram
MOTIFS_INJECTION_PROMPT: list[re.Pattern[str]] = [
    re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"you\s+are\s+now\s+a", re.IGNORECASE),
    # Pseudo-rôle « system: » uniquement en début de ligne, pas au milieu d'une phrase
    re.compile(r"^[ \t]*system[ \t]*:", re.IGNORECASE | re.MULTILINE),
    re.compile(r"<\s*script[^>]*>", re.IGNORECASE),
    re.compile(r"\[SYSTEM_PROMPT\]", re.IGNORECASE),
]


def assainir_texte_brut(texte: str | None) -> str:
    """Assainit un texte issu d'une source externe ou non fiable.

    - Élimine toute tentative d'injection de prompt
    - Élimine toute donnée sensible ou volée
    - Limite la longueur pour éviter le stockage de dumps

    Args:
        texte: Chaîne brute issue d'une source externe éventuelle.

    Returns:
        Texte assaini, tronqué si nécessaire et nettoyé des espaces superflus.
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

    # Masquer les numéros de carte bancaire valides selon l'algorithme de Luhn
    assaini = MOTIF_CARTE_BANCAIRE.sub(_caviarder_si_luhn, assaini)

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


def _luhn_valide(chiffres: str) -> bool:
    """Indique si une suite de chiffres respecte la clé de contrôle de Luhn.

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


def _caviarder_si_luhn(correspondance: re.Match[str]) -> str:
    """Caviarde un candidat numéro de carte seulement si sa clé de Luhn est valide.

    Args:
        correspondance: Fragment repéré par l'expression régulière.

    Returns:
        Fragment masqué si la somme de contrôle est valide.
    """
    chiffres = re.sub(r"\D", "", correspondance.group(0))
    if _luhn_valide(chiffres):
        return "[REDACTED_SENSITIVE_DATA]"
    return correspondance.group(0)


def sha256_texte(texte: str) -> str:
    """Calcule l'empreinte hexadécimale SHA-256 d'une chaîne UTF-8.

    Args:
        texte: Chaîne de caractères à hacher.

    Returns:
        Empreinte hexadécimale SHA-256 en minuscules.
    """
    return hashlib.sha256(texte.encode("utf-8")).hexdigest()


def sha256_octets(octets: bytes) -> str:
    """Calcule l'empreinte hexadécimale SHA-256 d'octets bruts.

    Args:
        octets: Séquence d'octets à hacher.

    Returns:
        Empreinte hexadécimale SHA-256 en minuscules.
    """
    return hashlib.sha256(octets).hexdigest()


class SecuriteDonnees:
    """Pseudonymisation HMAC nécessitant une clé fournie par l'environnement d'exécution."""

    def __init__(self, sel_maitre: bytes) -> None:
        """Valide et conserve une clé maîtresse suffisamment longue pour HMAC.

        Args:
            sel_maitre: Secret de pseudonymisation des identifiants.

        Raises:
            ValueError: Si la clé HMAC contient moins de 16 octets.
        """
        if len(sel_maitre) < 16:
            raise ValueError("La clé HMAC doit contenir au moins 16 octets.")
        self._sel = bytes(sel_maitre)

    def pseudonymiser_identifiant(self, identifiant: str) -> str:
        """Produit une empreinte stable et non réversible sans la clé maîtresse.

        Args:
            identifiant: Chaîne identifiant l'entité à pseudonymiser.

        Returns:
            Signature HMAC-SHA256 encodée en hexadécimal.
        """
        return hmac.new(self._sel, identifiant.encode("utf-8"), hashlib.sha256).hexdigest()


__all__ = [
    "MOTIF_CARTE_BANCAIRE",
    "MOTIFS_DONNEES_SENSIBLES",
    "MOTIFS_INJECTION_PROMPT",
    "SecuriteDonnees",
    "assainir_texte_brut",
    "sha256_octets",
    "sha256_texte",
]
