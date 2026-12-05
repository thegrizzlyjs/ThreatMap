"""Normalisation des noms d'organisation pour la comparaison."""

import re
import unicodedata

import tldextract

# Homoglyphe mapping (Cyrillic to Latin)
HOMOGLYPHS = {
    'а': 'a',  # Cyrillic small a
    'е': 'e',  # Cyrillic small e
    'о': 'o',  # Cyrillic small o
    'р': 'p',  # Cyrillic small p
    'с': 'c',  # Cyrillic small c
    'у': 'y',  # Cyrillic small y
    'х': 'x',  # Cyrillic small x
    'і': 'i',  # Cyrillic small i
    'А': 'A',  # Cyrillic capital A
    'Е': 'E',  # Cyrillic capital E
    'О': 'O',  # Cyrillic capital O
    'Р': 'P',  # Cyrillic capital P
    'С': 'C',  # Cyrillic capital C
    'У': 'Y',  # Cyrillic capital Y
    'Х': 'X',  # Cyrillic capital X
    'І': 'I',  # Cyrillic capital I
}

# Legal forms regex - following the spec's list and adding common ones
LEGAL_FORMS_RE = re.compile(
    r"\b(sas|sarl|sa|eurl|sci|gmbh|inc|llc|ltd|se|sasu|sca|scs|snc|scop|gie|sem|spl|selarl|selas|plc|corp|co|cie)\b",
    re.IGNORECASE
)

def resolve_homoglyphs(text: str) -> str:
    """Substitue les homoglyphes cyrilliques par leurs équivalents latins."""
    for cyrillic, latin in HOMOGLYPHS.items():
        text = text.replace(cyrillic, latin)
    return text

def remove_diacritics(text: str) -> str:
    """Supprime les signes diacritiques (accents) d'une chaîne de caractères."""
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(char for char in decomposed if not unicodedata.combining(char))

def normalize_entity(name: str | None) -> str:
    """
    Normalisation canonique des entités.
    1. Résolution des homoglyphes.
    2. Nettoyage d'empreintes URL (via tldextract).
    3. Translittération et désaccentuation.
    4. Filtrage des formes juridiques (via regex).
    5. Suppression des résidus textuels.
    """
    if not name:
        return ""

    # 1. Résolution des homoglyphes
    text = resolve_homoglyphs(name)

    # 2. Nettoyage d'empreintes URL (via tldextract)
    # On essaie de voir si c'est un domaine ou une URL
    is_domain = "://" in text or re.fullmatch(
        r"(?:[a-z0-9-]+\.)+[a-z]{2,63}(?:/.*)?", text.strip(), re.IGNORECASE
    )
    if is_domain:
        extracted = tldextract.extract(text)
        if extracted.domain:
            text = extracted.domain

    # 3. Translittération et désaccentuation
    text = remove_diacritics(text).lower()
    text = re.sub(r"(?<=[a-z])\.(?=[a-z])", "", text)

    # 4. Filtrage des formes juridiques (via regex)
    # Remplace les séparateurs pour que les frontières de mots restent explicites.
    text = re.sub(r"[^a-z0-9]+", " ", text)
    text = LEGAL_FORMS_RE.sub("", text)

    # 5. Suppression des résidus textuels (espaces redondants)
    return " ".join(text.split()).strip()

def normaliser_nom(name: str) -> str:
    """Alias pour normalize_entity pour compatibilité."""
    return normalize_entity(name)

def compact(name: str) -> str:
    """Nom normalisé sans espaces, pour comparer à un libellé de domaine."""
    return normalize_entity(name).replace(" ", "")

def libelle_domaine(domain: str | None) -> str | None:
    """« www.exemple-industrie.fr » → « exempleindustrie » (dernier libellé avant le TLD)."""
    if not domain:
        return None
    extracted = tldextract.extract(domain)
    label = extracted.domain
    if not label:
        return None
    # Nettoie pour ne conserver que les caractères alphanumériques sans accents
    return re.sub(r"[^a-z0-9]", "", remove_diacritics(label).lower()) or None
