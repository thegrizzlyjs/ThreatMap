"""Normalisation des noms d'organisation pour la comparaison."""

import re
import unicodedata

LEGAL_FORMS = {
    "sa", "sas", "sasu", "sarl", "eurl", "sca", "scs", "snc", "sci", "scop", "gie", "sem",
    "spl", "selarl", "selas", "inc", "ltd", "llc", "gmbh", "plc", "corp", "co", "cie", "et",
    "groupe", "group", "france",
}
TLD_SUFFIX = re.compile(r"\.(fr|com|net|org|eu|io|info|biz|co|gouv\.fr|asso\.fr)$")


def strip_accents(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(char for char in decomposed if not unicodedata.combining(char))


def normalize_name(name: str) -> str:
    """« Exemple S.A.S. » → « exemple » ; « mairie-exemple.fr » → « mairie exemple »."""
    text = strip_accents(name).lower().strip()
    text = TLD_SUFFIX.sub("", text.removeprefix("www."))
    text = re.sub(r"\b([a-z])\.(?=[a-z]\.)", r"\1", text)
    text = re.sub(r"[^a-z0-9]+", " ", text)
    words = [word for word in text.split() if word not in LEGAL_FORMS]
    return " ".join(words) or text.strip()


def compact(name: str) -> str:
    """Nom normalisé sans espaces, pour comparer à un libellé de domaine."""
    return normalize_name(name).replace(" ", "")


def domain_label(domain: str | None) -> str | None:
    """« www.exemple-industrie.fr » → « exempleindustrie » (dernier libellé avant le TLD)."""
    if not domain:
        return None
    parts = domain.lower().removeprefix("www.").split(".")
    if len(parts) < 2:
        return None
    label = parts[-3] if len(parts) >= 3 and parts[-2] in {"gouv", "asso", "co"} else parts[-2]
    return re.sub(r"[^a-z0-9]", "", strip_accents(label)) or None
