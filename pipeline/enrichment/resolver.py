"""Rattachement prudent d'une victime revendiquée à une organisation française.

Règles (voir docs/enrichment.md) : en cas de doute, on ne rattache pas et on ne localise pas.
"""

from dataclasses import dataclass

from pipeline.enrichment.companies import CompanyCandidate, CompanyDirectory
from pipeline.enrichment.geocoding import CommuneGeocoder, CommuneLocation
from pipeline.enrichment.normalize import compact, domain_label, normalize_name

#: Confiance par méthode de correspondance. Seuils à valider par le mainteneur.
CONFIDENCE = {
    "nom_exact": 0.9,
    "domaine_nom": 0.8,
    "sigle_exact": 0.7,
}
DEFAULT_THRESHOLD = 0.8


@dataclass(frozen=True)
class Resolution:
    candidate: CompanyCandidate
    method: str
    confidence: float
    location: CommuneLocation | None


def match_candidate(
    victim_name: str, domain: str | None, candidate: CompanyCandidate
) -> tuple[str, float] | None:
    victim = normalize_name(victim_name)
    label = domain_label(domain)
    names = {normalize_name(candidate.name)}
    if victim and victim in names:
        return "nom_exact", CONFIDENCE["nom_exact"]
    if label and len(label) >= 4 and label in {compact(candidate.name)}:
        return "domaine_nom", CONFIDENCE["domaine_nom"]
    sigle = normalize_name(candidate.sigle) if candidate.sigle else None
    if sigle and len(victim) >= 3 and victim == sigle:
        return "sigle_exact", CONFIDENCE["sigle_exact"]
    return None


def choose(
    victim_name: str,
    domain: str | None,
    candidates: list[CompanyCandidate],
    threshold: float = DEFAULT_THRESHOLD,
) -> tuple[CompanyCandidate, str, float] | None:
    """Meilleur candidat au-dessus du seuil, ou ``None`` si aucun ou s'il y a ambiguïté."""
    scored = []
    for candidate in candidates:
        match = match_candidate(victim_name, domain, candidate)
        if match and match[1] >= threshold:
            scored.append((candidate, *match))
    if not scored:
        return None
    best = max(score for _, _, score in scored)
    top = {c.siren: (c, m, s) for c, m, s in scored if s == best}
    if len(top) != 1:
        return None
    return next(iter(top.values()))


class OrganizationResolver:
    def __init__(
        self,
        directory: CompanyDirectory,
        geocoder: CommuneGeocoder,
        threshold: float = DEFAULT_THRESHOLD,
    ) -> None:
        self.directory = directory
        self.geocoder = geocoder
        self.threshold = threshold

    def resolve(self, victim_name: str, domain: str | None) -> Resolution | None:
        candidates: dict[str, CompanyCandidate] = {}
        for query in _queries(victim_name, domain):
            for candidate in self.directory.search(query):
                candidates.setdefault(candidate.siren, candidate)
        chosen = choose(victim_name, domain, list(candidates.values()), self.threshold)
        if chosen is None:
            return None
        candidate, method, confidence = chosen
        location = None
        if candidate.commune_code and candidate.commune_name:
            location = self.geocoder.locate(candidate.commune_code, candidate.commune_name)
        return Resolution(candidate, method, confidence, location)


def _queries(victim_name: str, domain: str | None) -> list[str]:
    queries = [normalize_name(victim_name)]
    label = domain_label(domain)
    if domain and label and label not in queries[0].replace(" ", ""):
        queries.append(domain.split(".")[-2].replace("-", " "))
    return [q for q in dict.fromkeys(queries) if len(q) >= 3]
