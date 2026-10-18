"""Normalisation des noms d'organisation pour la comparaison."""

# Module pour les expressions régulières
import re

# Module de gestion des caractères Unicode et décomposition des accents
import unicodedata

# Ensemble des formes juridiques et termes génériques à ignorer lors de la normalisation
LEGAL_FORMS: set[str] = {
    "sa",
    "sas",
    "sasu",
    "sarl",
    "eurl",
    "sca",
    "scs",
    "snc",
    "sci",
    "scop",
    "gie",
    "sem",
    "spl",
    "selarl",
    "selas",
    "inc",
    "ltd",
    "llc",
    "gmbh",
    "plc",
    "corp",
    "co",
    "cie",
    "et",
    "groupe",
    "group",
    "france",
}
# Expression régulière identifiant les extensions de domaines internet courantes
TLD_SUFFIX: re.Pattern[str] = re.compile(r"\.(fr|com|net|org|eu|io|info|biz|co|gouv\.fr|asso\.fr)$")


def supprimer_accents(text: str) -> str:
    """Supprime les signes diacritiques (accents) d'une chaîne de caractères."""
    # Décompose les caractères accentués en forme normale décomposée
    decomposed: str = unicodedata.normalize("NFKD", text)
    # Filtre pour exclure les caractères de combinaison (accents)
    return "".join(char for char in decomposed if not unicodedata.combining(char))


def normaliser_nom(name: str) -> str:
    """« Exemple S.A.S. » → « exemple » ; « mairie-exemple.fr » → « mairie exemple »."""
    # Supprime les accents, convertit en minuscules et nettoie les espaces
    text: str = supprimer_accents(name).lower().strip()
    # Retire le préfixe www et les extensions de nom de domaine
    text = TLD_SUFFIX.sub("", text.removeprefix("www."))
    # Supprime les points intermédiaires dans les acronymes (ex: s.a.s. -> sas)
    text = re.sub(r"\b([a-z])\.(?=[a-z]\.)", r"\1", text)
    # Remplace tous les caractères non alphanumériques par des espaces
    text = re.sub(r"[^a-z0-9]+", " ", text)
    # Filtre les mots appartenant aux formes juridiques
    words: list[str] = [word for word in text.split() if word not in LEGAL_FORMS]
    # Rejoint les mots restants ou retourne le texte de repli
    return " ".join(words) or text.strip()


def compact(name: str) -> str:
    """Nom normalisé sans espaces, pour comparer à un libellé de domaine."""
    # Supprime tous les espaces du nom normalisé
    return normaliser_nom(name).replace(" ", "")


def libelle_domaine(domain: str | None) -> str | None:
    """« www.exemple-industrie.fr » → « exempleindustrie » (dernier libellé avant le TLD)."""
    # Retourne None si le domaine n'est pas renseigné
    if not domain:
        return None
    # Nettoie le domaine et découpe selon les points
    parts: list[str] = domain.lower().removeprefix("www.").split(".")
    # Vérifie qu'il y a au moins un sous-domaine et une extension
    if len(parts) < 2:
        return None
    # Gère les extensions composées (.gouv.fr, .asso.fr, .co.uk)
    label: str = parts[-3] if len(parts) >= 3 and parts[-2] in {"gouv", "asso", "co"} else parts[-2]
    # Nettoie pour ne conserver que les caractères alphanumériques sans accents
    return re.sub(r"[^a-z0-9]", "", supprimer_accents(label)) or None
