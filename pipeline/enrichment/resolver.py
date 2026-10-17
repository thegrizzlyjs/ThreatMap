"""Rattachement prudent d'une victime revendiquée à une organisation française.

Règles (voir docs/enrichment.md) : en cas de doute, on ne rattache pas et on ne localise pas.
"""

# Structure de données pour les résultats de résolution
from dataclasses import dataclass

# Candidat d'entreprise et annuaire Sirene
from pipeline.enrichment.companies import CompanyCandidate, CompanyDirectory

# Géocodeur et localisation de commune
from pipeline.enrichment.geocoding import CommuneGeocoder, CommuneLocation

# Utilitaires de normalisation de noms et domaines
from pipeline.enrichment.normalize import compact, domain_label, normalize_name

# Confiance par méthode de correspondance. Seuils à valider par le mainteneur.
CONFIDENCE: dict[str, float] = {
    "nom_exact": 0.9,
    "domaine_nom": 0.8,
    "sigle_exact": 0.7,
}
# Seuil de confiance minimal par défaut pour accepter un rattachement
DEFAULT_THRESHOLD: float = 0.8


@dataclass(frozen=True)
class Resolution:
    """Résultat complet d'un rattachement d'organisation validé."""

    # Candidat d'entreprise retenu
    candidate: CompanyCandidate
    # Méthode d'appariement ayant permis la correspondance
    method: str
    # Score de confiance de la résolution (entre 0 et 1)
    confidence: float
    # Centroïde géographique de la commune du siège
    location: CommuneLocation | None


def match_candidate(
    victim_name: str, domain: str | None, candidate: CompanyCandidate
) -> tuple[str, float] | None:
    """Évalue si un candidat correspond à la victime et retourne (méthode, score)."""
    # Normalise le nom de la victime
    victim: str = normalize_name(victim_name)
    # Extrait le libellé principal du domaine
    label: str | None = domain_label(domain)
    # Ensemble des variantes normalisées du nom du candidat
    names: set[str] = {normalize_name(candidate.name)}
    # Vérifie la correspondance exacte du nom
    if victim and victim in names:
        return "nom_exact", CONFIDENCE["nom_exact"]
    # Vérifie si le label du domaine correspond au nom compact de l'entreprise
    if label and len(label) >= 4 and label in {compact(candidate.name)}:
        return "domaine_nom", CONFIDENCE["domaine_nom"]
    # Normalise le sigle s'il est présent
    sigle: str | None = normalize_name(candidate.sigle) if candidate.sigle else None
    # Vérifie la correspondance exacte du sigle (au moins 3 lettres)
    if sigle and len(victim) >= 3 and victim == sigle:
        return "sigle_exact", CONFIDENCE["sigle_exact"]
    # Aucune règle de correspondance satisfaite
    return None


def choose(
    victim_name: str,
    domain: str | None,
    candidates: list[CompanyCandidate],
    threshold: float = DEFAULT_THRESHOLD,
) -> tuple[CompanyCandidate, str, float] | None:
    """Meilleur candidat au-dessus du seuil, ou ``None`` si aucun ou s'il y a ambiguïté."""
    # Liste des candidats ayant obtenu un score suffisant
    scored: list[tuple[CompanyCandidate, str, float]] = []
    # Évalue chaque candidat disponible
    for candidate in candidates:
        match = match_candidate(victim_name, domain, candidate)
        # Ne retient que les correspondances supérieures ou égales au seuil
        if match and match[1] >= threshold:
            scored.append((candidate, *match))
    # Retourne None si aucun candidat n'est qualifié
    if not scored:
        return None
    # Identifie le meilleur score atteint
    best: float = max(score for _, _, score in scored)
    # Filtre les candidats atteignant le meilleur score
    top: dict[str, tuple[CompanyCandidate, str, float]] = {
        c.siren: (c, m, s) for c, m, s in scored if s == best
    }
    # En cas d'ambiguïté (plusieurs SIREN ex aequo), rejette la résolution
    if len(top) != 1:
        return None
    # Retourne le candidat unique sélectionné
    return next(iter(top.values()))


class OrganizationResolver:
    """Résolveur effectuant les requêtes Sirene, l'appariement et la géolocalisation."""

    def __init__(
        self,
        directory: CompanyDirectory,
        geocoder: CommuneGeocoder,
        threshold: float = DEFAULT_THRESHOLD,
    ) -> None:
        """Initialise le résolveur avec les services d'annuaire et de géocodage."""
        # Annuaire de recherche d'entreprises
        self.directory: CompanyDirectory = directory
        # Service de géocodage de communes
        self.geocoder: CommuneGeocoder = geocoder
        # Seuil minimal de confiance accepté
        self.threshold: float = threshold

    def resolve(self, victim_name: str, domain: str | None) -> Resolution | None:
        """Tente de réconcilier une victime avec une entité Sirene et sa commune."""
        # Dictionnaire pour collecter et dédoublonner les candidats par SIREN
        candidates: dict[str, CompanyCandidate] = {}
        # Génère et exécute les différentes requêtes de recherche
        for query in _queries(victim_name, domain):
            for candidate in self.directory.search(query):
                candidates.setdefault(candidate.siren, candidate)
        # Sélectionne le meilleur candidat selon les règles
        chosen = choose(victim_name, domain, list(candidates.values()), self.threshold)
        # Rejette si aucun candidat n'est concluant
        if chosen is None:
            return None
        # Extrait les détails du candidat retenu
        candidate, method, confidence = chosen
        # Localisation géographique initiale
        location: CommuneLocation | None = None
        # Géolocalise la commune si les informations du siège sont présentes
        if candidate.commune_code and candidate.commune_name:
            location = self.geocoder.locate(candidate.commune_code, candidate.commune_name)
        # Retourne la résolution complète
        return Resolution(candidate, method, confidence, location)


def _queries(victim_name: str, domain: str | None) -> list[str]:
    """Génère les termes de recherche pour interroger l'annuaire."""
    # Requête principale basée sur le nom normalisé
    queries: list[str] = [normalize_name(victim_name)]
    # Extrait le libellé du domaine internet
    label: str | None = domain_label(domain)
    # Ajoute une variante issue du domaine si pertinent
    if domain and label and label not in queries[0].replace(" ", ""):
        queries.append(domain.split(".")[-2].replace("-", " "))
    # Retourne les requêtes uniques de 3 caractères minimum
    return [q for q in dict.fromkeys(queries) if len(q) >= 3]
