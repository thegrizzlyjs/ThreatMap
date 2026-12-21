"""Client de l'API Recherche d'entreprises avec cache SQLite local.

Seules les métadonnées publiques de personnes morales diffusibles sont conservées. Les
adresses précises, coordonnées, dirigeants et réponses brutes des API ne sont jamais mises
au cache métier.
"""

import json
import os
import re
import time
from dataclasses import asdict, dataclass
from typing import Any, Protocol

import httpx

from pipeline.collecteurs.http import ClientHttp
from pipeline.sources import est_source_validee
from pipeline.stockage import Depot

API_BASE_URL: str = "https://recherche-entreprises.api.gouv.fr"
API_SEARCH_URL: str = f"{API_BASE_URL}/search"
CACHE_NAMESPACE: str = "recherche-entreprises"
CACHE_DAYS: int = 30
MIN_DELAY: float = 0.2
NAF_ACTIVE_VERSION: str = "naf_rev2"

SECTEURS_PAR_DIVISION: dict[str, str] = {
    **dict.fromkeys(("86", "87"), "Santé"),
    "35": "Énergie",
    "84": "Collectivités & Administration",
    **dict.fromkeys((f"{division:02d}" for division in range(19, 34)), "Industrie Critique"),
    **dict.fromkeys(("61", "62", "63"), "Numérique & Télécoms"),
}
NAF_TABLES: dict[str, dict[str, str]] = {
    "naf_rev2": SECTEURS_PAR_DIVISION,
    "naf_2025": SECTEURS_PAR_DIVISION.copy(),
}
SECTEURS_CRITIQUES: frozenset[str] = frozenset(NAF_TABLES[NAF_ACTIVE_VERSION].values())


@dataclass(frozen=True)
class CandidatEntreprise:
    """Métadonnées publiques minimales d'une personne morale candidate."""

    siren: str
    name: str
    sigle: str | None
    naf_code: str | None
    naf_section: str | None
    commune_code: str | None
    commune_name: str | None
    department_code: str | None
    siret_siege: str | None = None
    site_internet: str | None = None
    region: str | None = None
    tranche_effectif_salarie: str | None = None
    categorie_entreprise: str | None = None
    naf_code_2025: str | None = None
    postal_code: str | None = None


class FallbackSirene(Protocol):
    """Interface du recours optionnel à l'API INSEE Sirene v3."""

    def rechercher_siren(self, siren: str) -> dict[str, Any] | None:
        """Retourne les métadonnées Sirene d'un SIREN sans les conserver brutes.

        Args:
            siren: Numéro SIREN sur neuf chiffres.

        Returns:
            Dictionnaire normalisé des champs publics ou ``None`` si introuvable.
        """


class ClientInseeSirene:
    """Client OAuth2 facultatif de l'API INSEE Sirene v3.

    Les identifiants sont fournis par variables d'environnement.
    """

    TOKEN_URL: str = "https://api.insee.fr/token"
    API_URL: str = "https://api.insee.fr/api-sirene/3.11/siren"

    def __init__(self, client_id: str, client_secret: str) -> None:
        """Configure les identifiants OAuth2 sans déclencher d'appel réseau.

        Args:
            client_id: Identifiant du client INSEE.
            client_secret: Secret du client INSEE.

        Raises:
            ValueError: Si un identifiant OAuth2 est vide.
        """
        if not client_id.strip() or not client_secret.strip():
            raise ValueError("Les identifiants OAuth2 INSEE ne peuvent pas être vides.")
        self._client_id = client_id
        self._client_secret = client_secret
        self._token: str | None = None
        self._token_expires_at: float = 0.0

    @classmethod
    def depuis_environnement(cls) -> "ClientInseeSirene | None":
        """Construit le client uniquement lorsque les deux secrets sont configurés.

        Returns:
            Instance configurée si la source est validée et les secrets définis, sinon ``None``.
        """
        if not est_source_validee("API INSEE Sirene v3"):
            return None
        client_id = os.environ.get("INSEE_CLIENT_ID", "").strip()
        client_secret = os.environ.get("INSEE_CLIENT_SECRET", "").strip()
        if not client_id or not client_secret:
            return None
        return cls(client_id, client_secret)

    def rechercher_siren(self, siren: str) -> dict[str, Any] | None:
        """Interroge l'unité légale et convertit seulement les champs publics nécessaires.

        Args:
            siren: Numéro SIREN sur neuf chiffres à rechercher.

        Returns:
            Dictionnaire normalisé des métadonnées publiques ou ``None`` si invalide.
        """
        if not _identifiant_valide(siren, 9):
            return None
        token = self._obtenir_jeton()
        with httpx.Client(timeout=20.0, follow_redirects=False) as client:
            response = client.get(
                f"{self.API_URL}/{siren}", headers={"Authorization": f"Bearer {token}"}
            )
            response.raise_for_status()
            payload: Any = response.json()
        if not isinstance(payload, dict):
            return None
        return _normaliser_reponse_insee(payload)

    def _obtenir_jeton(self) -> str:
        """Obtient ou renouvelle le jeton OAuth2 de type client credentials.

        Returns:
            Jeton d'accès à l'API INSEE.

        Raises:
            ValueError: Si le service ne fournit aucun jeton exploitable.
        """
        if self._token is not None and time.monotonic() < self._token_expires_at:
            return self._token
        with httpx.Client(timeout=20.0, follow_redirects=False) as client:
            response = client.post(
                self.TOKEN_URL,
                auth=(self._client_id, self._client_secret),
                data={"grant_type": "client_credentials"},
            )
            response.raise_for_status()
            payload: Any = response.json()
        jeton = payload.get("access_token") if isinstance(payload, dict) else None
        if not isinstance(jeton, str):
            raise ValueError("La réponse OAuth2 INSEE ne contient pas de jeton exploitable.")
        self._token = jeton
        duree = payload.get("expires_in", 3600)
        self._token_expires_at = time.monotonic() + max(0, int(duree) - 30)
        return jeton


class RepertoireEntreprises:
    """Interroge l'API Recherche d'entreprises et met en cache les résultats dans SQLite."""

    def __init__(
        self,
        fetcher: ClientHttp,
        repo: Depot,
        *,
        per_page: int = 10,
        fallback_insee: FallbackSirene | None = None,
    ) -> None:
        """Configure les clients HTTP, SQLite et la recherche INSEE de repli.

        Args:
            fetcher: Client HTTP utilisé pour les requêtes.
            repo: Dépôt SQLite du pipeline.
            per_page: Nombre de résultats demandés par page.
            fallback_insee: Client INSEE de secours.
        """
        self.fetcher = fetcher
        self.repo = repo
        self.per_page = per_page
        self.fallback_insee = fallback_insee or ClientInseeSirene.depuis_environnement()
        self.dernier_statut_non_diffusible: bool = False
        self._adresses_geocodage: dict[str, str] = {}
        self.fetcher.delai = max(self.fetcher.delai, MIN_DELAY)

    def adresse_pour_geocodage(self, siret: str | None) -> str | None:
        """Retourne temporairement l'adresse issue de la réponse HTTP non archivée.

        Args:
            siret: Numéro SIRET de l'établissement recherché.

        Returns:
            Adresse en mémoire associée au SIRET, ou ``None`` si absente.
        """
        return self._adresses_geocodage.get(siret) if siret else None

    def rechercher(self, query: str) -> list[CandidatEntreprise]:
        """Recherche par dénomination sans conserver la réponse JSON brute.

        Args:
            query: Dénomination ou nom commercial recherché.

        Returns:
            Liste des candidats personnes morales diffusibles correspondants.
        """
        key = query.strip().casefold()
        if not key:
            self.dernier_statut_non_diffusible = False
            return []
        return self._rechercher(
            f"search:{key}",
            API_SEARCH_URL,
            {"q": key, "per_page": self.per_page, "page": 1},
        )

    def rechercher_par_siren(self, siren: str) -> list[CandidatEntreprise]:
        """Recherche une unité légale par SIREN via la route officielle dédiée.

        Args:
            siren: Numéro SIREN sur neuf chiffres.

        Returns:
            Liste des candidats diffusibles trouvés, avec recours INSEE éventuel.
        """
        identifiant = siren.strip()
        if not _identifiant_valide(identifiant, 9):
            self.dernier_statut_non_diffusible = False
            return []
        candidats = self._rechercher(f"siren:{identifiant}", f"{API_BASE_URL}/siren/{identifiant}")
        if not candidats and self.fallback_insee:
            data = self.fallback_insee.rechercher_siren(identifiant)
            if data is not None:
                candidats, non_diffusible = _analyser_reponse(data)
                self.dernier_statut_non_diffusible |= non_diffusible
        return candidats

    def rechercher_par_siret(self, siret: str) -> list[CandidatEntreprise]:
        """Recherche un établissement par SIRET via la route officielle dédiée.

        Args:
            siret: Numéro SIRET sur quatorze chiffres.

        Returns:
            Liste des candidats diffusibles trouvés, avec recours INSEE éventuel.
        """
        identifiant = siret.strip()
        if not _identifiant_valide(identifiant, 14):
            self.dernier_statut_non_diffusible = False
            return []
        candidats = self._rechercher(f"siret:{identifiant}", f"{API_BASE_URL}/siret/{identifiant}")
        non_diffusible = self.dernier_statut_non_diffusible
        if not candidats and self.fallback_insee:
            data = self.fallback_insee.rechercher_siren(identifiant[:9])
            if data is not None:
                candidats, fallback_non_diffusible = _analyser_reponse(data)
                self.dernier_statut_non_diffusible = non_diffusible or fallback_non_diffusible
        return candidats

    def _rechercher(
        self,
        cache_key: str,
        url: str,
        params: dict[str, str | int] | None = None,
    ) -> list[CandidatEntreprise]:
        """Charge ou récupère des candidats et conserve uniquement les champs autorisés.

        Args:
            cache_key: Clé identifiant la requête dans le cache.
            url: URL de la ressource distante.
            params: Paramètres de la requête HTTP.

        Returns:
            Candidats obtenus pour cette recherche.
        """
        self.dernier_statut_non_diffusible = False
        cached = self.repo.obtenir_cache(CACHE_NAMESPACE, cache_key, max_age_days=CACHE_DAYS)
        if cached is not None:
            try:
                saved: Any = json.loads(cached)
                if isinstance(saved, dict):
                    entries = saved.get("candidates", [])
                    self.dernier_statut_non_diffusible = bool(saved.get("non_diffusible", False))
                else:
                    entries = saved
                return [CandidatEntreprise(**entry) for entry in entries]
            except (TypeError, ValueError, KeyError, json.JSONDecodeError):
                self.dernier_statut_non_diffusible = False
        response = self.fetcher.recuperer(url, params=params, conserver_reponse=False)
        payload: Any = response.json()
        candidates, non_diffusible = _analyser_reponse(payload)
        self._adresses_geocodage.update(_adresses_pour_geocodage(payload, candidates))
        self.dernier_statut_non_diffusible = non_diffusible
        valeur_cache = json.dumps(
            {
                "candidates": [asdict(candidate) for candidate in candidates],
                "non_diffusible": non_diffusible,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        self.repo.enregistrer_cache(CACHE_NAMESPACE, cache_key, valeur_cache)
        return candidates


def analyser_resultats(data: dict[str, Any]) -> list[CandidatEntreprise]:
    """Parse des résultats de recherche et exclut les données personnelles ou masquées.

    Args:
        data: Réponse JSON décodée issue des API d'entreprises publiques.

    Returns:
        Liste des candidats personnes morales actifs et diffusibles.
    """
    return _analyser_reponse(data)[0]


def _analyser_reponse(data: dict[str, Any]) -> tuple[list[CandidatEntreprise], bool]:
    """Convertit les résultats API en candidats diffusibles et signale les retraits.

    Args:
        data: Données reçues du service de recherche.

    Returns:
        Candidats publiables et indicateur de présence de fiches non diffusibles.
    """
    results = _lignes_resultat(data)
    candidates: list[CandidatEntreprise] = []
    non_diffusible = False
    for result in results:
        if _est_non_diffusible(result):
            non_diffusible = True
            continue
        if not _est_entite_juridique_publiable(result):
            continue
        siege = _dict(result.get("siege"))
        naf_code = _texte(siege.get("activite_principale") or result.get("activite_principale"))
        candidates.append(
            CandidatEntreprise(
                siren=str(result.get("siren") or ""),
                name=str(result.get("nom_raison_sociale") or result.get("nom_complet") or ""),
                sigle=_texte(result.get("sigle")),
                naf_code=naf_code,
                naf_section=_texte(result.get("section_activite_principale")),
                commune_code=_texte(siege.get("commune")),
                commune_name=_texte(siege.get("libelle_commune")),
                department_code=_texte(siege.get("departement")),
                siret_siege=_texte(siege.get("siret") or result.get("siret_siege")),
                site_internet=_texte(
                    result.get("site_internet")
                    or result.get("site_web")
                    or siege.get("site_internet")
                ),
                region=_texte(siege.get("region") or result.get("region")),
                tranche_effectif_salarie=_texte(
                    siege.get("tranche_effectif_salarie") or result.get("tranche_effectif_salarie")
                ),
                categorie_entreprise=_normaliser_categorie(
                    _texte(result.get("categorie_entreprise") or siege.get("categorie_entreprise"))
                ),
                naf_code_2025=_texte(
                    siege.get("activite_principale_naf25")
                    or result.get("activite_principale_naf25")
                ),
                postal_code=_texte(siege.get("code_postal") or siege.get("postcode")),
            )
        )
    return candidates, non_diffusible


def _adresses_pour_geocodage(data: Any, candidates: list[CandidatEntreprise]) -> dict[str, str]:
    """Extrait les adresses publiables en mémoire sans les inclure aux candidats en cache.

    Args:
        data: Données reçues du service de recherche.
        candidates: Entreprises candidates au rapprochement.

    Returns:
        Adresses des sièges indexées par SIRET.
    """
    if not isinstance(data, dict):
        return {}
    sirets_autorises = {candidate.siret_siege for candidate in candidates if candidate.siret_siege}
    adresses: dict[str, str] = {}
    for result in _lignes_resultat(data):
        if _est_non_diffusible(result) or not _est_entite_juridique_publiable(result):
            continue
        siege = _dict(result.get("siege"))
        siret = _texte(siege.get("siret") or result.get("siret_siege"))
        if siret not in sirets_autorises:
            continue
        adresse = _adresse_siege(siege)
        if adresse:
            adresses[siret] = adresse
    return adresses


def _adresse_siege(siege: dict[str, Any]) -> str | None:
    """Construit une adresse temporaire du siège en écartant les valeurs masquées.

    Args:
        siege: Champs décrivant le siège de l'entreprise.

    Returns:
        Adresse assemblée ou None si elle est indisponible.
    """
    valeur = siege.get("adresse")
    if isinstance(valeur, str) and valeur.strip() and "[PROTÉGÉ]" not in valeur.upper():
        return valeur.strip()
    morceaux = (
        siege.get("numero_voie"),
        siege.get("indice_repetition"),
        siege.get("type_voie"),
        siege.get("libelle_voie"),
        siege.get("code_postal"),
        siege.get("libelle_commune"),
    )
    texte = " ".join(str(morceau).strip() for morceau in morceaux if _texte(morceau))
    return texte or None


def classer_secteur_macro(code_naf: str | None, version: str = NAF_ACTIVE_VERSION) -> str | None:
    """Projette un code de division NAF vers un macro-secteur prioritaire.

    Args:
        code_naf: Code NAF/APE au format courant (par exemple ``86.10Z``).
        version: Version de nomenclature, ``naf_rev2`` ou ``naf_2025``.

    Returns:
        Le macro-secteur associé, ou ``None`` pour un code absent ou non prioritaire.
    """
    if code_naf is None or version not in NAF_TABLES:
        return None
    match = re.match(r"^(\d{2})\.?\d{2}[A-Z]?$", code_naf.strip().upper())
    if match is None:
        return None
    return NAF_TABLES[version].get(match.group(1))


def _lignes_resultat(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Extrait les enregistrements des formats usuels Recherche d'entreprises et INSEE.

    Args:
        data: Données reçues du service de recherche.

    Returns:
        Fiches d'entreprise extraites de la réponse.
    """
    results = data.get("results")
    if isinstance(results, list):
        return [row for row in results if isinstance(row, dict)]
    for key in ("uniteLegale", "unite_legale", "etablissement"):
        row = data.get(key)
        if isinstance(row, dict):
            if key == "uniteLegale":
                return [_normaliser_unite_legale_insee(data, row)]
            return [row]
    return [data] if data.get("siren") else []


def _normaliser_reponse_insee(payload: dict[str, Any]) -> dict[str, Any]:
    """Convertit une réponse INSEE en structure interne minimale.

    Args:
        payload: Charge utile reçue de la source.

    Returns:
        Réponse INSEE au format du répertoire.
    """
    unite = _dict(payload.get("uniteLegale"))
    if not unite:
        return payload
    return _normaliser_unite_legale_insee(payload, unite)


def _normaliser_unite_legale_insee(
    payload: dict[str, Any], unite: dict[str, Any]
) -> dict[str, Any]:
    """Convertit les champs essentiels de l'API INSEE au format interne minimal.

    Args:
        payload: Charge utile reçue de la source.
        unite: Champs de l'unité légale INSEE.

    Returns:
        Fiche normalisée de l'unité légale.
    """
    etablissements = payload.get("etablissementSiege") or unite.get("etablissementSiege")
    siege = _dict(etablissements)
    adresse = _dict(siege.get("adresseEtablissement"))
    periodes = siege.get("periodesEtablissement")
    periode_active = (
        next(
            (
                periode
                for periode in periodes
                if isinstance(periode, dict) and periode.get("dateFin") is None
            ),
            {},
        )
        if isinstance(periodes, list)
        else {}
    )
    return {
        "siren": unite.get("siren"),
        "nom_raison_sociale": unite.get("denominationUniteLegale")
        or unite.get("denominationUsuelle1UniteLegale")
        or unite.get("nomUniteLegale"),
        "nature_juridique": unite.get("categorieJuridiqueUniteLegale"),
        "etat_administratif": unite.get("etatAdministratifUniteLegale", "A"),
        "statut_diffusion": unite.get("statutDiffusionUniteLegale", "O"),
        "activite_principale": unite.get("activitePrincipaleUniteLegale"),
        "categorie_entreprise": unite.get("categorieEntreprise"),
        "tranche_effectif_salarie": unite.get("trancheEffectifsUniteLegale"),
        "siege": {
            "siret": siege.get("siret"),
            "activite_principale": _dict(periode_active).get("activitePrincipaleEtablissement"),
            "commune": adresse.get("codeCommuneEtablissement"),
            "departement": adresse.get("codeDepartementEtablissement"),
            "region": adresse.get("codeRegionEtablissement"),
            "statut_diffusion_etablissement": siege.get("statutDiffusionEtablissement", "O"),
        },
    }


def _est_entite_juridique_publiable(result: dict[str, Any]) -> bool:
    """Vérifie qu'une personne morale active et diffusible peut être conservée.

    Args:
        result: Fiche d'entreprise à contrôler.

    Returns:
        True si la fiche correspond à une entité publiable.
    """
    nature = str(result.get("nature_juridique") or "")
    siege = _dict(result.get("siege"))
    statut_legal = result.get("etat_administratif") or result.get("etat_administratif_unite_legale")
    return (
        bool(re.fullmatch(r"\d{9}", str(result.get("siren") or "")))
        and not nature.startswith("1")
        and statut_legal in (None, "A")
        and result.get("statut_diffusion", "O") == "O"
        and siege.get("statut_diffusion_etablissement", "O") == "O"
        and not _contient_masque(result)
    )


def _est_non_diffusible(result: dict[str, Any]) -> bool:
    """Indique si un enregistrement contient un statut de diffusion restreinte.

    Args:
        result: Fiche d'entreprise à contrôler.

    Returns:
        True si la diffusion de la fiche est restreinte.
    """
    siege = _dict(result.get("siege"))
    return (
        _contient_masque(result)
        or result.get("statut_diffusion") not in (None, "O")
        or siege.get("statut_diffusion_etablissement") not in (None, "O")
    )


def _contient_masque(value: Any) -> bool:
    """Recherche récursivement les marqueurs de données protégées dans une réponse.

    Args:
        value: Valeur brute à examiner.

    Returns:
        True si une valeur masquée est détectée.
    """
    if isinstance(value, str):
        return "[protégé]" in value.casefold() or "[protege]" in value.casefold()
    if isinstance(value, dict):
        return any(_contient_masque(item) for item in value.values())
    if isinstance(value, list):
        return any(_contient_masque(item) for item in value)
    return False


def _identifiant_valide(value: str, length: int) -> bool:
    """Vérifie qu'un identifiant d'entreprise est composé du nombre de chiffres attendu.

    Args:
        value: Valeur brute à examiner.
        length: Nombre de chiffres attendu.

    Returns:
        True si l'identifiant respecte le format attendu.
    """
    return bool(re.fullmatch(rf"\d{{{length}}}", value))


def _dict(value: Any) -> dict[str, Any]:
    """Retourne une valeur dictionnaire ou un dictionnaire vide.

    Args:
        value: Valeur brute à examiner.

    Returns:
        Dictionnaire reçu ou dictionnaire vide.
    """
    return value if isinstance(value, dict) else {}


def _texte(value: Any) -> str | None:
    """Normalise une chaîne ou un entier en texte non vide.

    Args:
        value: Valeur brute à examiner.

    Returns:
        Texte non vide ou None en l'absence de valeur exploitable.
    """
    if value is None or not isinstance(value, str | int):
        return None
    text = str(value).strip()
    return text or None


def _normaliser_categorie(value: str | None) -> str | None:
    """Réduit les catégories d'entreprise aux valeurs PME, ETI ou GE.

    Args:
        value: Valeur brute à examiner.

    Returns:
        Catégorie d'entreprise normalisée.
    """
    if value is None:
        return None
    categorie = value.upper().replace("-", " ").strip()
    if categorie in {"PME", "ETI", "GE"}:
        return categorie
    return "PME" if categorie in {"MICRO", "MICRO ENTREPRISE"} else None
