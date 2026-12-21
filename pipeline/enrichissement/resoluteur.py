"""Résolution prudente des organisations françaises et classification sectorielle."""

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from pipeline.enrichissement.entreprises import (
    NAF_ACTIVE_VERSION,
    SECTEURS_CRITIQUES,
    CandidatEntreprise,
    RepertoireEntreprises,
    classer_secteur_macro,
)
from pipeline.enrichissement.geocodage import (
    GeocodeurCommunes,
    LocalisationCommune,
    normaliser_code_departement,
)
from pipeline.enrichissement.normalisation import extraire_tld, libelle_domaine, normaliser_nom

DEFAULT_THRESHOLD: float = 0.8
DEFAULT_FUZZY_THRESHOLD: float = 0.85
STATUT_RESOLU: str = "RESOLU"
STATUT_PROVISOIRE: str = "PROVISOIRE"
STATUT_NON_RESOLU: str = "NON_RESOLU"
STATUT_NON_DIFFUSIBLE: str = "NON_DIFFUSIBLE"


@dataclass(frozen=True)
class Resolution:
    """Résultat immuable de la résolution, y compris les statuts de rejet."""

    candidate: CandidatEntreprise | None
    method: str
    confidence: float
    location: LocalisationCommune | None
    department_code: str | None = None
    status: str = STATUT_RESOLU
    siren: str | None = None
    siret_siege: str | None = None
    code_naf: str | None = None
    secteur_macro: str | None = None
    critical_sector_match: bool = False
    tranche_effectif_salarie: str | None = None
    categorie_entreprise: str | None = None
    naf_version: str = NAF_ACTIVE_VERSION

    @property
    def resolution_confidence(self) -> float:
        """Retourne le score de confiance conservé dans les enregistrements d'organisation.

        Returns:
            Score de confiance compris entre ``0.0`` et ``1.0``.
        """
        return self.confidence


def trouver_candidat(
    victim_name: str,
    domain: str | None,
    candidate: CandidatEntreprise,
    *,
    region: str | None = None,
    fuzzy_threshold: float = DEFAULT_FUZZY_THRESHOLD,
) -> tuple[str, float] | None:
    """Retourne la méthode et le score si un nom ou domaine correspond au candidat.

    Args:
        victim_name: Nom déclaré de la victime à rapprocher.
        domain: Domaine web éventuel associé à la revendication.
        candidate: Entreprise candidate issue du répertoire légal.
        region: Code région optionnel confirmant une correspondance homonyme.
        fuzzy_threshold: Seuil minimal de similarité floue entre dénominations.

    Returns:
        Couple ``(methode, confiance)`` ou ``None`` si aucun signal ne correspond.
    """
    victim = normaliser_nom(victim_name)
    candidate_name = normaliser_nom(candidate.name)
    declared_domain = _domaine_enregistre(candidate.site_internet)
    requested_domain = _domaine_enregistre(domain)

    if requested_domain and declared_domain == requested_domain:
        return "domaine_exact", 1.0

    same_name = bool(victim and candidate_name and victim == candidate_name)
    region_match = bool(
        region and candidate.region and normaliser_nom(region) == normaliser_nom(candidate.region)
    )
    geographic_confirmation = _tld_fr(domain) or region_match
    if same_name and geographic_confirmation:
        return "nom_exact", 0.8

    if same_name:
        return "nom_exact_provisoire", 0.5

    sigle = normaliser_nom(candidate.sigle) if candidate.sigle else ""
    if sigle and len(victim) >= 3 and victim == sigle:
        return "sigle_exact_provisoire", 0.5

    similarity = score_similarite(victim, candidate_name)
    if similarity > fuzzy_threshold:
        return "nom_flou_provisoire", 0.5
    return None


def score_similarite(left: str, right: str) -> float:
    """Calcule un score prudent combinant Jaro-Winkler et Levenshtein pondérée.

    Args:
        left: Première dénomination à comparer.
        right: Seconde dénomination à comparer.

    Returns:
        Score de similarité borné entre ``0.0`` et ``1.0``.
    """
    normalized_left = normaliser_nom(left)
    normalized_right = normaliser_nom(right)
    if not normalized_left or not normalized_right:
        return 0.0
    if normalized_left == normalized_right:
        return 1.0
    jaro = _jaro_winkler(normalized_left, normalized_right)
    levenshtein = _levenshtein_ponderee(normalized_left, normalized_right)
    return min(jaro, levenshtein)


def choisir(
    victim_name: str,
    domain: str | None,
    candidates: list[CandidatEntreprise],
    threshold: float = DEFAULT_THRESHOLD,
    *,
    region: str | None = None,
    fuzzy_threshold: float = DEFAULT_FUZZY_THRESHOLD,
) -> tuple[CandidatEntreprise, str, float] | None:
    """Choisit un candidat unique qui atteint le seuil de confiance automatique.

    Args:
        victim_name: Nom déclaré de la victime.
        domain: Domaine web éventuel de la victime.
        candidates: Liste de candidats retournés par le répertoire d'entreprises.
        threshold: Seuil minimal de confiance requis pour valider le rattachement.
        region: Région optionnelle confirmant le rattachement par nom exact.
        fuzzy_threshold: Seuil minimal pour la correspondance floue provisoire.

    Returns:
        Triplet ``(candidat, methode, confiance)`` si unique, sinon ``None``.
    """
    scored: list[tuple[CandidatEntreprise, str, float]] = []
    for candidate in candidates:
        match = trouver_candidat(
            victim_name,
            domain,
            candidate,
            region=region,
            fuzzy_threshold=fuzzy_threshold,
        )
        if match and match[1] >= threshold and match[1] >= DEFAULT_THRESHOLD:
            scored.append((candidate, *match))
    if not scored:
        return None
    best = max(score for _, _, score in scored)
    top = {
        candidate.siren: (candidate, method, score)
        for candidate, method, score in scored
        if score == best
    }
    if len(top) != 1:
        return None
    return next(iter(top.values()))


class ResouteurOrganisations:
    """Recherche, valide et enrichit une identité légale avant son rattachement.

    Les SIREN des opérateurs régulés peuvent être fournis explicitement pour compléter
    le signal de criticité sectorielle.
    """

    def __init__(
        self,
        directory: RepertoireEntreprises,
        geocoder: GeocodeurCommunes,
        threshold: float = DEFAULT_THRESHOLD,
        *,
        fuzzy_threshold: float = DEFAULT_FUZZY_THRESHOLD,
        siren_operateurs_regules: frozenset[str] = frozenset(),
        commune_uniquement: bool = False,
    ) -> None:
        """Configure les seuils et les dépendances de résolution des organisations.

        Args:
            directory: Répertoire des entreprises interrogé.
            geocoder: Service de localisation des sièges.
            threshold: Seuil de confiance du rapprochement.
            fuzzy_threshold: Seuil de similarité pour un rapprochement approximatif.
            siren_operateurs_regules: SIREN des opérateurs soumis à régulation.
            commune_uniquement: Limite la précision géographique à la commune.

        Raises:
            ValueError: Si un seuil de rapprochement est hors limites.
        """
        if not 0.0 <= threshold <= 1.0:
            raise ValueError("Le seuil de résolution doit être compris entre 0 et 1.")
        if not 0.0 < fuzzy_threshold < 1.0:
            raise ValueError("Le seuil flou doit être strictement compris entre 0 et 1.")
        self.commune_uniquement = commune_uniquement
        self.directory = directory
        self.geocoder = geocoder
        self.threshold = threshold
        self.fuzzy_threshold = fuzzy_threshold
        self.siren_operateurs_regules = siren_operateurs_regules

    def resoudre(
        self,
        victim_name: str,
        domain: str | None,
        *,
        siren: str | None = None,
        siret: str | None = None,
        region: str | None = None,
    ) -> Resolution:
        """Résout l'organisation ou retourne explicitement un statut non validé.

        Args:
            victim_name: Nom déclaré de l'entité ciblée.
            domain: Domaine internet éventuel de l'entité.
            siren: Numéro SIREN explicite éventuel.
            siret: Numéro SIRET explicite éventuel.
            region: Code région optionnel permettant de lever les homonymies.

        Returns:
            Objet ``Resolution`` portant le statut final, le candidat et la localisation.
        """
        candidates: dict[str, CandidatEntreprise] = {}
        non_diffusible = False
        direct: list[CandidatEntreprise] = []
        if siren:
            direct.extend(self.directory.rechercher_par_siren(siren))
            non_diffusible |= self.directory.dernier_statut_non_diffusible
        if siret:
            direct.extend(self.directory.rechercher_par_siret(siret))
            non_diffusible |= self.directory.dernier_statut_non_diffusible
        for candidate in direct:
            candidates.setdefault(candidate.siren, candidate)
        if direct:
            direct_chosen = self._choisir_identifiant(direct, siren=siren, siret=siret)
            if direct_chosen is not None:
                candidate, method = direct_chosen
                return self._creer_resolution(candidate, method, 1.0)

        for query in _requetes(victim_name, domain):
            for candidate in self.directory.rechercher(query):
                candidates.setdefault(candidate.siren, candidate)
            non_diffusible |= self.directory.dernier_statut_non_diffusible

        available = list(candidates.values())
        chosen = choisir(
            victim_name,
            domain,
            available,
            self.threshold,
            region=region,
            fuzzy_threshold=self.fuzzy_threshold,
        )
        if chosen is not None:
            candidate, method, confidence = chosen
            if not _identite_complete(candidate):
                return _resolution_rejet(STATUT_NON_RESOLU, "identite_incomplete")
            return self._creer_resolution(candidate, method, confidence)

        provisional = _choisir_provisoire(
            victim_name, domain, available, region, self.fuzzy_threshold
        )
        if provisional is not None:
            candidate, method = provisional
            return self._creer_resolution(candidate, method, 0.5, STATUT_PROVISOIRE)
        if non_diffusible:
            return _resolution_rejet(STATUT_NON_DIFFUSIBLE, "donnees_non_diffusibles")
        return _resolution_rejet(STATUT_NON_RESOLU, "aucune_correspondance")

    def _choisir_identifiant(
        self,
        candidates: list[CandidatEntreprise],
        *,
        siren: str | None,
        siret: str | None,
    ) -> tuple[CandidatEntreprise, str] | None:
        """Retourne l'unique candidat correspondant exactement au SIREN ou au SIRET.

        Args:
            candidates: Entreprises candidates au rapprochement.
            siren: Identifiant de l'unité légale.
            siret: Identifiant de l'établissement.

        Returns:
            Candidat unique ou None en cas d'absence ou d'ambiguïté.
        """
        expected_siren = siren.strip() if siren else siret[:9].strip() if siret else None
        matching = [candidate for candidate in candidates if candidate.siren == expected_siren]
        if siret:
            matching = [
                candidate for candidate in matching if candidate.siret_siege == siret.strip()
            ]
        unique = {candidate.siren: candidate for candidate in matching}
        if len(unique) != 1:
            return None
        return next(iter(unique.values())), "siren_exact" if siren else "siret_exact"

    def _creer_resolution(
        self,
        candidate: CandidatEntreprise,
        method: str,
        confidence: float,
        status: str = STATUT_RESOLU,
    ) -> Resolution:
        """Construit une résolution avec métadonnées légales et localisation vérifiées.

        Args:
            candidate: Entreprise candidate au rapprochement.
            method: Méthode de rapprochement utilisée.
            confidence: Score de confiance de la résolution.
            status: Statut de la résolution.

        Returns:
            Résolution enrichie de l'identité légale et de la localisation.
        """
        code_naf = candidate.naf_code or candidate.naf_code_2025
        naf_version = NAF_ACTIVE_VERSION if candidate.naf_code else "naf_2025"
        macro = classer_secteur_macro(code_naf, naf_version) or "Autre"
        if not _identite_complete(candidate):
            return _resolution_rejet(STATUT_NON_RESOLU, "identite_incomplete")
        department_code = normaliser_code_departement(
            candidate.department_code, candidate.commune_code, candidate.postal_code
        )
        if department_code is None:
            return _resolution_rejet(STATUT_NON_RESOLU, "departement_indeterminable")
        location = self.geocoder.localiser(
            candidate.commune_code,
            candidate.commune_name,
            department_code=department_code,
            postal_code=candidate.postal_code,
            address=None
            if self.commune_uniquement
            else self.directory.adresse_pour_geocodage(candidate.siret_siege),
            siret=None if self.commune_uniquement else candidate.siret_siege,
        )
        department_code = location.department_code or department_code
        return Resolution(
            candidate=candidate,
            method=method,
            confidence=confidence,
            location=location,
            department_code=department_code,
            status=status,
            siren=candidate.siren,
            siret_siege=candidate.siret_siege,
            code_naf=code_naf,
            secteur_macro=macro,
            critical_sector_match=(
                macro in SECTEURS_CRITIQUES or candidate.siren in self.siren_operateurs_regules
            ),
            tranche_effectif_salarie=candidate.tranche_effectif_salarie,
            categorie_entreprise=candidate.categorie_entreprise,
            naf_version=naf_version,
        )


def _choisir_provisoire(
    victim_name: str,
    domain: str | None,
    candidates: list[CandidatEntreprise],
    region: str | None,
    fuzzy_threshold: float,
) -> tuple[CandidatEntreprise, str] | None:
    """Sélectionne un seul meilleur candidat provisoire, sans résolution automatique.

    Args:
        victim_name: Nom de l'organisation mentionnée dans la revendication.
        domain: Domaine associé à l'organisation.
        candidates: Entreprises candidates au rapprochement.
        region: Région déclarée par la source.
        fuzzy_threshold: Seuil de similarité pour un rapprochement approximatif.

    Returns:
        Meilleure correspondance provisoire en l'absence d'ambiguïté.
    """
    provisional: list[tuple[CandidatEntreprise, str, float]] = []
    for candidate in candidates:
        match = trouver_candidat(
            victim_name,
            domain,
            candidate,
            region=region,
            fuzzy_threshold=fuzzy_threshold,
        )
        if match is not None and match[1] == 0.5:
            provisional.append((candidate, match[0], score_similarite(victim_name, candidate.name)))
    if not provisional:
        return None
    best = max(score for _, _, score in provisional)
    top = {
        candidate.siren: (candidate, method)
        for candidate, method, score in provisional
        if score == best
    }
    return next(iter(top.values())) if len(top) == 1 else None


def _resolution_rejet(status: str, method: str) -> Resolution:
    """Construit un résultat explicite sans organisation ni localisation.

    Args:
        status: Statut de la résolution.
        method: Méthode de rapprochement utilisée.

    Returns:
        Résolution dépourvue d'identité légale et de localisation.
    """
    return Resolution(
        candidate=None,
        method=method,
        confidence=0.0,
        location=None,
        status=status,
        siren=None,
        siret_siege=None,
        code_naf=None,
        secteur_macro=None,
    )


def _identite_complete(candidate: CandidatEntreprise) -> bool:
    """Vérifie la présence et le format du SIREN, du SIRET et du code NAF.

    Args:
        candidate: Entreprise candidate au rapprochement.

    Returns:
        True si les identifiants légaux et le code NAF sont valides.
    """
    return bool(
        re.fullmatch(r"\d{9}", candidate.siren)
        and candidate.siret_siege
        and re.fullmatch(r"\d{14}", candidate.siret_siege)
        and (candidate.naf_code or candidate.naf_code_2025)
    )


def _jaro_winkler(left: str, right: str) -> float:
    """Calcule la similarité Jaro-Winkler entre deux noms normalisés.

    Args:
        left: Premier libellé à comparer.
        right: Second libellé à comparer.

    Returns:
        Score de similarité compris entre zéro et un.
    """
    if left == right:
        return 1.0
    if not left or not right:
        return 0.0
    window = max(len(left), len(right)) // 2 - 1
    window = max(0, window)
    left_matches = [False] * len(left)
    right_matches = [False] * len(right)
    matches = 0
    for left_index, char in enumerate(left):
        start = max(0, left_index - window)
        end = min(left_index + window + 1, len(right))
        for right_index in range(start, end):
            if not right_matches[right_index] and char == right[right_index]:
                left_matches[left_index] = True
                right_matches[right_index] = True
                matches += 1
                break
    if matches == 0:
        return 0.0
    left_ordered = [left[index] for index, matched in enumerate(left_matches) if matched]
    right_ordered = [right[index] for index, matched in enumerate(right_matches) if matched]
    transpositions = sum(a != b for a, b in zip(left_ordered, right_ordered, strict=True)) / 2
    jaro = (matches / len(left) + matches / len(right) + (matches - transpositions) / matches) / 3
    prefix = 0
    for first, second in zip(left, right, strict=False):
        if first != second or prefix == 4:
            break
        prefix += 1
    return jaro + prefix * 0.1 * (1 - jaro)


def _levenshtein_ponderee(left: str, right: str) -> float:
    """Calcule une similarité normalisée fondée sur une distance pondérée.

    Args:
        left: Premier libellé à comparer.
        right: Second libellé à comparer.

    Returns:
        Similarité normalisée des deux libellés.
    """
    insertion_weight = 0.8
    deletion_weight = 1.0
    substitution_weight = 1.0
    previous = [index * insertion_weight for index in range(len(right) + 1)]
    for left_index, left_char in enumerate(left, start=1):
        current = [left_index * deletion_weight]
        for right_index, right_char in enumerate(right, start=1):
            current.append(
                min(
                    current[right_index - 1] + insertion_weight,
                    previous[right_index] + deletion_weight,
                    previous[right_index - 1]
                    + (0.0 if left_char == right_char else substitution_weight),
                )
            )
        previous = current
    denominator = max(
        len(left) * deletion_weight,
        len(right) * insertion_weight,
        1.0,
    )
    return max(0.0, 1.0 - previous[-1] / denominator)


def _domaine_enregistre(domain: str | None) -> str | None:
    """Extrait le domaine enregistrable d'une URL ou d'un nom d'hôte.

    Args:
        domain: Domaine associé à l'organisation.

    Returns:
        Domaine enregistrable ou None si absent.
    """
    if not domain:
        return None
    parsed = urlsplit(domain if "://" in domain else f"//{domain}")
    host = parsed.hostname or domain.split("/")[0].split(":")[0]
    extracted = extraire_tld(host)
    if not extracted.domain or not extracted.suffix:
        return None
    return f"{extracted.domain}.{extracted.suffix}".casefold()


def _tld_fr(domain: str | None) -> bool:
    """Indique si le domaine déclaré utilise une terminaison française.

    Args:
        domain: Domaine associé à l'organisation.

    Returns:
        True si la terminaison du domaine est française.
    """
    if not domain:
        return False
    parsed = urlsplit(domain if "://" in domain else f"//{domain}")
    host = parsed.hostname or domain.split("/")[0].split(":")[0]
    suffix = extraire_tld(host).suffix
    return bool(suffix and suffix.casefold().split(".")[-1] == "fr")


def _requetes(victim_name: str, domain: str | None) -> list[str]:
    """Prépare des termes de recherche uniques à partir du nom et du domaine.

    Args:
        victim_name: Nom de l'organisation mentionnée dans la revendication.
        domain: Domaine associé à l'organisation.

    Returns:
        Termes de recherche sans doublons.
    """
    queries = [normaliser_nom(victim_name)]
    label = libelle_domaine(domain)
    if domain and label and label not in queries[0].replace(" ", ""):
        parsed = urlsplit(domain if "://" in domain else f"//{domain}")
        host = parsed.hostname or domain
        second_level = host.split(".")[-2] if len(host.split(".")) > 1 else ""
        if second_level:
            queries.append(second_level.replace("-", " "))
    return [query for query in dict.fromkeys(queries) if len(query) >= 3]
