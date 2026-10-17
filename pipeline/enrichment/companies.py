"""Client de l'API Recherche d'entreprises (https://recherche-entreprises.api.gouv.fr).

Documentation : https://recherche-entreprises.api.gouv.fr/docs/ — limite de 7 requêtes/s par IP.
On ne conserve **que** des informations sur des personnes morales : jamais les dirigeants,
jamais l'adresse précise, jamais les entrepreneurs individuels ni les unités non diffusibles.
"""

# Sérialisation et désérialisation JSON
import json

# Outils pour manipuler les classes de données
from dataclasses import asdict, dataclass

# Type Any pour les retours JSON de l'API
from typing import Any

# Client HTTP de collecte
from pipeline.collectors.http import Fetcher

# Couche d'accès aux données persistées
from pipeline.storage import Repository

# URL du point d'accès de l'API publique de recherche d'entreprises
API_URL: str = "https://recherche-entreprises.api.gouv.fr/search"
# Espace de noms pour la mise en cache des résultats Sirene
CACHE_NAMESPACE: str = "recherche-entreprises"
# Durée de validité du cache en jours
CACHE_DAYS: int = 30
# Délai minimal de politesse entre deux requêtes (5 req/s max)
MIN_DELAY: float = 0.2


@dataclass(frozen=True)
class CompanyCandidate:
    """Candidat d'entreprise retourné par l'API Sirene."""

    # Numéro SIREN de l'établissement
    siren: str
    # Nom ou raison sociale
    name: str
    # Sigle ou acronyme officiel
    sigle: str | None
    # Code d'activité principale (NAF/APE)
    naf_code: str | None
    # Section NAF d'activité principale
    naf_section: str | None
    # Code INSEE de la commune du siège
    commune_code: str | None
    # Libellé officiel de la commune du siège
    commune_name: str | None
    # Code départemental du siège
    department_code: str | None


class CompanyDirectory:
    """Annuaire interrogeant l'API Recherche d'entreprises avec cache local."""

    def __init__(self, fetcher: Fetcher, repo: Repository, *, per_page: int = 10) -> None:
        """Initialise l'annuaire d'entreprises."""
        # Client HTTP pour les requêtes
        self.fetcher: Fetcher = fetcher
        # Repository pour la gestion du cache
        self.repo: Repository = repo
        # Nombre de résultats demandés par page
        self.per_page: int = per_page
        # Ajuste le délai HTTP minimal
        self.fetcher.delay = max(self.fetcher.delay, MIN_DELAY)

    def search(self, query: str) -> list[CompanyCandidate]:
        """Recherche des entreprises par raison sociale avec consultation préalable du cache."""
        # Nettoie la requête en minuscules
        key: str = query.strip().lower()
        # Retourne une liste vide si la requête est vide
        if not key:
            return []
        # Tente de récupérer les résultats depuis le cache local
        cached: str | None = self.repo.get_cached(CACHE_NAMESPACE, key, max_age_days=CACHE_DAYS)
        # Si présent dans le cache, décode et retourne les candidats
        if cached is not None:
            return [CompanyCandidate(**entry) for entry in json.loads(cached)]
        # Effectue la requête HTTP vers l'API Sirene
        response = self.fetcher.get(
            API_URL,
            params={"q": key, "per_page": self.per_page, "page": 1, "minimal": "true",
                    "include": "siege"},
        )
        # Parse les résultats de la réponse JSON
        candidates: list[CompanyCandidate] = parse_results(response.json())
        # Enregistre les candidats dans le cache local
        self.repo.put_cached(
            CACHE_NAMESPACE, key, json.dumps([asdict(c) for c in candidates], ensure_ascii=False)
        )
        # Retourne la liste des candidats trouvés
        return candidates


def parse_results(data: dict[str, Any]) -> list[CompanyCandidate]:
    """Parse la réponse JSON et filtre les personnes morales diffusibles."""
    # Liste des candidats extraits
    candidates: list[CompanyCandidate] = []
    # Parcourt chaque résultat de l'API
    for result in data.get("results", []):
        # Ignore les entités non publiables (personnes physiques, inactives)
        if not _is_publishable_legal_entity(result):
            continue
        # Récupère les données du siège social
        siege: dict[str, Any] = result.get("siege") or {}
        # Instancie le candidat avec les données nettoyées
        candidates.append(
            CompanyCandidate(
                siren=str(result["siren"]),
                name=str(result.get("nom_raison_sociale") or result.get("nom_complet") or ""),
                sigle=result.get("sigle") or None,
                naf_code=result.get("activite_principale") or None,
                naf_section=result.get("section_activite_principale") or None,
                commune_code=siege.get("commune") or None,
                commune_name=siege.get("libelle_commune") or None,
                department_code=siege.get("departement") or None,
            )
        )
    # Retourne la liste des candidats validés
    return candidates


def _is_publishable_legal_entity(result: dict[str, Any]) -> bool:
    """Vérifie si une entité est une personne morale active et publiquement diffusable."""
    # Extrait la nature juridique
    nature: str = str(result.get("nature_juridique") or "")
    # Contrôle les règles de sécurité et de confidentialité
    return (
        # Vérifie la présence du numéro SIREN
        bool(result.get("siren"))
        # Exclut les entrepreneurs individuels (1xxx)
        and not nature.startswith("1")
        # Vérifie que l'établissement est actif (A)
        and result.get("etat_administratif") == "A"
        # Vérifie que les données sont diffusibles
        and result.get("statut_diffusion", "O") == "O"
    )
