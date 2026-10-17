"""Client de l'API Recherche d'entreprises (https://recherche-entreprises.api.gouv.fr).

Documentation : https://recherche-entreprises.api.gouv.fr/docs/ — limite de 7 requêtes/s par IP.
On ne conserve **que** des informations sur des personnes morales : jamais les dirigeants,
jamais l'adresse précise, jamais les entrepreneurs individuels ni les unités non diffusibles.
"""

import json
from dataclasses import asdict, dataclass
from typing import Any

from pipeline.collectors.http import Fetcher
from pipeline.storage import Repository

API_URL = "https://recherche-entreprises.api.gouv.fr/search"
CACHE_NAMESPACE = "recherche-entreprises"
CACHE_DAYS = 30
MIN_DELAY = 0.2  # 5 requêtes/s, sous la limite documentée de 7


@dataclass(frozen=True)
class CompanyCandidate:
    siren: str
    name: str
    sigle: str | None
    naf_code: str | None
    naf_section: str | None
    commune_code: str | None
    commune_name: str | None
    department_code: str | None


class CompanyDirectory:
    def __init__(self, fetcher: Fetcher, repo: Repository, *, per_page: int = 10) -> None:
        self.fetcher = fetcher
        self.repo = repo
        self.per_page = per_page
        self.fetcher.delay = max(self.fetcher.delay, MIN_DELAY)

    def search(self, query: str) -> list[CompanyCandidate]:
        key = query.strip().lower()
        if not key:
            return []
        cached = self.repo.get_cached(CACHE_NAMESPACE, key, max_age_days=CACHE_DAYS)
        if cached is not None:
            return [CompanyCandidate(**entry) for entry in json.loads(cached)]
        response = self.fetcher.get(
            API_URL,
            params={"q": key, "per_page": self.per_page, "page": 1, "minimal": "true",
                    "include": "siege"},
        )
        candidates = parse_results(response.json())
        self.repo.put_cached(
            CACHE_NAMESPACE, key, json.dumps([asdict(c) for c in candidates], ensure_ascii=False)
        )
        return candidates


def parse_results(data: dict[str, Any]) -> list[CompanyCandidate]:
    candidates: list[CompanyCandidate] = []
    for result in data.get("results", []):
        if not _is_publishable_legal_entity(result):
            continue
        siege = result.get("siege") or {}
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
    return candidates


def _is_publishable_legal_entity(result: dict[str, Any]) -> bool:
    nature = str(result.get("nature_juridique") or "")
    return (
        bool(result.get("siren"))
        and not nature.startswith("1")  # 1xxx : entrepreneur individuel (personne physique)
        and result.get("etat_administratif") == "A"
        and result.get("statut_diffusion", "O") == "O"
    )
