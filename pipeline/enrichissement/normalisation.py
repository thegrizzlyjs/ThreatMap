"""Normalisation des noms d'organisation pour la comparaison."""

import re
import unicodedata

import tldextract

# Homoglyphe mapping (Cyrillic to Latin)
HOMOGLYPHS = {
    "а": "a",  # Cyrillic small a
    "е": "e",  # Cyrillic small e
    "о": "o",  # Cyrillic small o
    "р": "p",  # Cyrillic small p
    "с": "c",  # Cyrillic small c
    "у": "y",  # Cyrillic small y
    "х": "x",  # Cyrillic small x
    "і": "i",  # Cyrillic small i
    "А": "A",  # Cyrillic capital A
    "Е": "E",  # Cyrillic capital E
    "О": "O",  # Cyrillic capital O
    "Р": "P",  # Cyrillic capital P
    "С": "C",  # Cyrillic capital C
    "У": "Y",  # Cyrillic capital Y
    "Х": "X",  # Cyrillic capital X
    "І": "I",  # Cyrillic capital I
}

# Legal forms regex - following the spec's list and adding common ones
LEGAL_FORMS_RE = re.compile(
    r"\b(sas|sarl|sa|eurl|sci|gmbh|inc|llc|ltd|se|sasu|sca|scs|snc|scop|gie|sem|spl|selarl|selas|plc|corp|co|cie)\b",
    re.IGNORECASE,
)

# Extracteur TLD strictement hors ligne basé sur l'instantané PSL embarqué (aucun appel réseau)
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def extraire_tld(text: str) -> tldextract.ExtractResult:
    """Extrait les composantes TLD hors ligne depuis l'instantané PSL embarqué.

    Args:
        text: Nom de domaine ou URL à analyser.

    Returns:
        Résultat structuré ``ExtractResult`` sans accès réseau ni cache disque.
    """
    return _TLD_EXTRACTOR(text)


def resolve_homoglyphs(text: str) -> str:
    """Substitue les homoglyphes cyrilliques par leurs équivalents latins.

    Args:
        text: Chaîne brute pouvant contenir des caractères cyrilliques trompeurs.

    Returns:
        Chaîne dont les homoglyphes connus ont été remplacés en alphabet latin.
    """
    for cyrillic, latin in HOMOGLYPHS.items():
        text = text.replace(cyrillic, latin)
    return text


def remove_diacritics(text: str) -> str:
    """Supprime les signes diacritiques (accents) d'une chaîne de caractères.

    Args:
        text: Chaîne Unicode à désaccentuer.

    Returns:
        Chaîne composée sans marques diacritiques combinantes.
    """
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(char for char in decomposed if not unicodedata.combining(char))


def normalize_entity(name: str | None) -> str:
    """Normalise une dénomination d'entité pour la comparaison canonique.

    Étapes appliquées dans l'ordre :
    1. Résolution des homoglyphes.
    2. Nettoyage d'empreintes URL (via tldextract).
    3. Translittération et désaccentuation.
    4. Filtrage des formes juridiques (via regex).
    5. Suppression des résidus textuels.

    Args:
        name: Nom brut ou domaine d'une organisation à normaliser.

    Returns:
        Chaîne normalisée en minuscules sans formes juridiques ni accents.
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
        extracted = extraire_tld(text)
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
    """Normalise un nom d'organisation via ``normalize_entity``.

    Args:
        name: Dénomination à normaliser.

    Returns:
        Nom normalisé en forme canonique.
    """
    return normalize_entity(name)


def compact(name: str) -> str:
    """Normalise un nom sans espaces pour comparaison avec un domaine.

    Args:
        name: Dénomination à compacter.

    Returns:
        Chaîne alphanumérique normalisée sans espaces.
    """
    return normalize_entity(name).replace(" ", "")


def libelle_domaine(domain: str | None) -> str | None:
    """Extrait le libellé alphanumérique principal d'un nom de domaine.

    Args:
        domain: Nom de domaine ou URL (par exemple ``www.exemple-industrie.fr``).

    Returns:
        Libellé normalisé sans TLD ni séparateurs, ou ``None`` si absent.
    """
    if not domain:
        return None
    extracted = extraire_tld(domain)
    label = extracted.domain
    if not label:
        return None
    # Nettoie pour ne conserver que les caractères alphanumériques sans accents
    return re.sub(r"[^a-z0-9]", "", remove_diacritics(label).lower()) or None
