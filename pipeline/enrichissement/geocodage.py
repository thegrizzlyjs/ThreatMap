"""Géocodage progressif des établissements avec le service officiel Géoplateforme IGN.

La résolution privilégie une adresse BAN précise (L1), puis le centroïde communal (L2),
le rattachement au département (L3) et enfin le centroïde national (L4). Les adresses
restent éphémères : seul le résultat géographique est conservé dans le cache SQLite.
Documentation : https://geoservices.ign.fr/services-geoplateforme-geocodage-autocompletion
"""

import json
import math
from dataclasses import asdict, dataclass
from typing import Any, Literal

import httpx

from pipeline.collecteurs.http import ClientHttp
from pipeline.sources import est_source_validee
from pipeline.stockage import Depot

API_URL: str = "https://data.geopf.fr/geocodage/search"
CACHE_NAMESPACE: str = "geoplateforme-geocodage"
CACHE_DAYS: int = 30
GEOCODING_MIN_INTERVAL: float = 0.025
LocationPrecision = Literal["L1", "L2", "L3", "L4"]
PRECISION_L1: LocationPrecision = "L1"
PRECISION_L2: LocationPrecision = "L2"
PRECISION_L3: LocationPrecision = "L3"
PRECISION_L4: LocationPrecision = "L4"
SEUIL_SCORE_ADRESSE: float = 0.75
CENTROIDE_METROPOLITAIN: tuple[float, float] = (46.603354, 1.888334)


@dataclass(frozen=True)
class LocalisationCommune:
    """Résultat géographique au format WGS-84, avec sa précision administrative."""

    commune_code: str | None
    commune_name: str | None
    latitude: float | None
    longitude: float | None
    department_code: str | None = None
    precision: LocationPrecision = PRECISION_L2


class GeocodeurCommunes:
    """Géocodeur français gradué, respectueux du quota IGN et du cache SQLite."""

    def __init__(self, fetcher: ClientHttp, repo: Depot) -> None:
        """Initialise le géocodeur.

        Args:
            fetcher: Client HTTP partagé par le pipeline.
            repo: Dépôt SQLite qui ne reçoit que des métadonnées géographiques.
        """
        self.fetcher = fetcher
        self.repo = repo
        self._dernier_appel: float | None = None

    def localiser(
        self,
        commune_code: str | None,
        commune_name: str | None,
        *,
        department_code: str | None = None,
        postal_code: str | None = None,
        address: str | None = None,
        siret: str | None = None,
    ) -> LocalisationCommune:
        """Résout la position en dégradant de L1 vers L4.

        Args:
            commune_code: Code INSEE de la commune du siège.
            commune_name: Libellé de la commune du siège.
            department_code: Code départemental fourni par le registre légal.
            postal_code: Code postal public, utilisé uniquement en repli.
            address: Adresse du siège, conservée uniquement en mémoire pendant L1.
            siret: Identifiant public utilisé comme clé du cache L1.

        Returns:
            Localisation structurée, avec des coordonnées seulement si elles sont valides.
        """
        department = normaliser_code_departement(department_code, commune_code, postal_code)
        cache_key_address = f"siret:{siret}" if siret else None
        if cache_key_address:
            cached_address = self._lire_cache(cache_key_address)
            if cached_address is not None:
                return cached_address

        source_active = est_source_validee("API Géoplateforme IGN")
        if address and siret and source_active:
            location = self._geocoder_adresse(
                address, commune_code, commune_name, department, postal_code
            )
            if location is not None:
                self._enregistrer_cache(cache_key_address, location)
                return location

        if commune_code and commune_name:
            cache_key_commune = f"commune:{commune_code}"
            cached_commune = self._lire_cache(cache_key_commune)
            if cached_commune is not None:
                return cached_commune
            if source_active:
                location = self._geocoder_commune(
                    commune_code, commune_name, department, postal_code
                )
                if location is not None:
                    self._enregistrer_cache(cache_key_commune, location)
                    return location

        return _repli_geographique(commune_code, commune_name, department)

    def _geocoder_adresse(
        self,
        address: str,
        commune_code: str | None,
        commune_name: str | None,
        department_code: str | None,
        postal_code: str | None,
    ) -> LocalisationCommune | None:
        """Tente le géocodage d'une adresse précise et valide le résultat au niveau L1.

        Args:
            address: Adresse du siège à géocoder.
            commune_code: Code INSEE de la commune.
            commune_name: Nom de la commune.
            department_code: Code du département.
            postal_code: Code postal du siège.

        Returns:
            Localisation trouvée pour le siège.
        """
        try:
            response = self._requete(address)
            return analyser_localisation(
                response.json(),
                commune_code,
                commune_name=commune_name,
                department_code=department_code,
                postal_code=postal_code,
                precision=PRECISION_L1,
                adresse_exacte=True,
            )
        except (httpx.HTTPError, ValueError):
            return None

    def _geocoder_commune(
        self,
        commune_code: str,
        commune_name: str,
        department_code: str | None,
        postal_code: str | None,
    ) -> LocalisationCommune | None:
        """Recherche le centroïde de la commune et valide le résultat au niveau L2.

        Args:
            commune_code: Code INSEE de la commune.
            commune_name: Nom de la commune.
            department_code: Code du département.
            postal_code: Code postal du siège.

        Returns:
            Localisation à la précision de la commune.
        """
        try:
            response = self._requete(commune_name)
            return analyser_localisation(
                response.json(),
                commune_code,
                commune_name=commune_name,
                department_code=department_code,
                postal_code=postal_code,
                precision=PRECISION_L2,
            )
        except (httpx.HTTPError, ValueError):
            return None

    def _requete(self, query: str) -> Any:
        """Appelle le service sans archiver l'URL ou le corps de la réponse.

        Args:
            query: Termes de recherche transmis au géocodeur.

        Returns:
            Réponse HTTP du géocodeur, sans mise en cache du corps.
        """
        maintenant = self.fetcher.clock()
        if self._dernier_appel is not None:
            attente = GEOCODING_MIN_INTERVAL - (maintenant - self._dernier_appel)
            if attente > 0:
                self.fetcher.sleep(attente)
        self._dernier_appel = self.fetcher.clock()
        return self.fetcher.recuperer(
            API_URL,
            params={"q": query, "index": "address", "limit": 1},
            conserver_reponse=False,
        )

    def _lire_cache(self, cache_key: str) -> LocalisationCommune | None:
        """Charge une localisation en cache après validation de son schéma et ses coordonnées.

        Args:
            cache_key: Clé identifiant la requête dans le cache.

        Returns:
            Localisation associée à la clé, si elle existe.
        """
        cached = self.repo.obtenir_cache(CACHE_NAMESPACE, cache_key, max_age_days=CACHE_DAYS)
        if cached is None:
            return None
        try:
            payload: Any = json.loads(cached)
            if not isinstance(payload, dict):
                return None
            location = LocalisationCommune(**payload)
            if location.precision not in {PRECISION_L1, PRECISION_L2, PRECISION_L3, PRECISION_L4}:
                return None
            if (location.latitude is None) != (location.longitude is None):
                return None
            if location.latitude is not None and location.longitude is not None:
                if not _coordonnees_wgs84(location.longitude, location.latitude):
                    return None
            return location
        except (TypeError, ValueError, json.JSONDecodeError):
            return None

    def _enregistrer_cache(self, cache_key: str | None, location: LocalisationCommune) -> None:
        """Persiste une localisation validée lorsque sa clé de cache est disponible.

        Args:
            cache_key: Clé identifiant la requête dans le cache.
            location: Localisation obtenue pour la requête.
        """
        if cache_key is not None:
            self.repo.enregistrer_cache(
                CACHE_NAMESPACE,
                cache_key,
                json.dumps(asdict(location), ensure_ascii=False, separators=(",", ":")),
            )


def analyser_localisation(
    data: Any,
    commune_code: str | None,
    *,
    commune_name: str | None = None,
    department_code: str | None = None,
    postal_code: str | None = None,
    precision: LocationPrecision = PRECISION_L2,
    adresse_exacte: bool = False,
) -> LocalisationCommune | None:
    """Parse une réponse GeoJSON IGN en rejetant les codes ou coordonnées incohérents.

    Args:
        data: Réponse GeoJSON décodée renvoyée par l'API de géocodage IGN.
        commune_code: Code INSEE de commune attendu lorsque ``adresse_exacte`` est faux.
        commune_name: Libellé de commune utilisé en validation et en repli.
        department_code: Code départemental attendu pour filtrer les résultats ambigus.
        postal_code: Code postal éventuel servant de vérification territoriale.
        precision: Niveau de précision géographique retenu (``L1`` à ``L4``).
        adresse_exacte: Indique si la réponse provient d'une recherche d'adresse précise.

    Returns:
        Objet ``LocalisationCommune`` validé dans les bornes WGS84, ou ``None``.
    """
    if not isinstance(data, dict) or (not adresse_exacte and commune_code is None):
        return None
    features: Any = data.get("features")
    if not isinstance(features, list):
        return None
    expected_department = normaliser_code_departement(department_code, commune_code, postal_code)
    for feature in features:
        if not isinstance(feature, dict):
            continue
        properties: Any = feature.get("properties")
        geometry: Any = feature.get("geometry")
        if not isinstance(properties, dict) or not isinstance(geometry, dict):
            continue
        coordinates: Any = geometry.get("coordinates")
        if not isinstance(coordinates, list) or len(coordinates) != 2:
            continue
        if any(
            not isinstance(value, int | float) or isinstance(value, bool) for value in coordinates
        ):
            continue
        try:
            longitude, latitude = float(coordinates[0]), float(coordinates[1])
        except (TypeError, ValueError):
            continue
        if not _coordonnees_wgs84(longitude, latitude):
            continue

        api_commune_code = _texte(properties.get("citycode"))
        api_department = normaliser_code_departement(
            None, api_commune_code, _texte(properties.get("postcode"))
        )
        if adresse_exacte:
            type_resultat = str(properties.get("type") or "").lower()
            if type_resultat not in {"housenumber", "address"}:
                continue
            score = properties.get("score")
            if not isinstance(score, int | float) or not math.isfinite(float(score)):
                continue
            if float(score) < SEUIL_SCORE_ADRESSE:
                continue
            if expected_department and api_department and expected_department != api_department:
                continue
        elif commune_code and api_commune_code != commune_code:
            continue

        return LocalisationCommune(
            commune_code=commune_code or api_commune_code,
            commune_name=(
                _texte(properties.get("city"))
                or (_texte(properties.get("name")) if not adresse_exacte else None)
                or commune_name
            ),
            latitude=round(latitude, 6),
            longitude=round(longitude, 6),
            department_code=expected_department or api_department,
            precision=precision,
        )
    return None


def normaliser_code_departement(
    department_code: str | None,
    commune_code: str | None = None,
    postal_code: str | None = None,
) -> str | None:
    """Normalise un code département, dont les codes PLM, Corse et DROM.

    Args:
        department_code: Code départemental déclaré par le registre.
        commune_code: Code INSEE de commune, utilisé pour lever l'ambiguïté Corse/PLM.
        postal_code: Code postal, dernier recours si le code INSEE manque.

    Returns:
        Code de département français normalisé, ou ``None`` si non déterminable.
    """
    direct = _code_departement_direct(department_code)
    if direct == "20":
        direct = None
    commune = _departement_depuis_commune(commune_code)
    postal = _departement_depuis_code_postal(postal_code)
    codes = {code for code in (direct, commune, postal) if code is not None}
    if len(codes) > 1:
        return None
    return commune or direct or postal


def _code_departement_direct(value: str | None) -> str | None:
    """Valide et normalise un code départemental déclaré directement.

    Args:
        value: Valeur brute à examiner.

    Returns:
        Code départemental reconnu ou None.
    """
    if value is None:
        return None
    code = value.strip().upper()
    if code in {"2A", "2B"}:
        return code
    if len(code) == 2 and code.isdigit() and 1 <= int(code) <= 95:
        return code
    if len(code) == 3 and code.isdigit() and 971 <= int(code) <= 976:
        return code
    return None


def _departement_depuis_commune(value: str | None) -> str | None:
    """Déduit le département à partir d'un code INSEE de commune.

    Args:
        value: Valeur brute à examiner.

    Returns:
        Département déduit du code commune, si disponible.
    """
    if value is None:
        return None
    code = value.strip().upper()
    if code.startswith(("2A", "2B")):
        return code[:2]
    if len(code) >= 3 and code[:3].isdigit() and 971 <= int(code[:3]) <= 976:
        return code[:3]
    if len(code) >= 2 and code[:2].isdigit():
        department = code[:2]
        if department != "20" and 1 <= int(department) <= 95:
            return department
    return None


def _departement_depuis_code_postal(value: str | None) -> str | None:
    """Déduit le département à partir d'un code postal français valide.

    Args:
        value: Valeur brute à examiner.

    Returns:
        Département déduit du code postal, si disponible.
    """
    if value is None:
        return None
    code = value.strip()
    if len(code) == 5 and code.isdigit():
        if 971 <= int(code[:3]) <= 976:
            return code[:3]
        if code.startswith("20"):
            return "2A" if int(code) <= 20199 else "2B"
        return _code_departement_direct(code[:2])
    return None


def _repli_geographique(
    commune_code: str | None, commune_name: str | None, department_code: str | None
) -> LocalisationCommune:
    """Construit une localisation de repli au niveau départemental ou national.

    Args:
        commune_code: Code INSEE de la commune.
        commune_name: Nom de la commune.
        department_code: Code du département.

    Returns:
        Localisation de repli selon les codes disponibles.
    """
    if department_code is not None:
        return LocalisationCommune(
            commune_code=commune_code,
            commune_name=commune_name,
            latitude=None,
            longitude=None,
            department_code=department_code,
            precision=PRECISION_L3,
        )
    latitude, longitude = CENTROIDE_METROPOLITAIN
    return LocalisationCommune(
        commune_code=None,
        commune_name=None,
        latitude=latitude,
        longitude=longitude,
        department_code=None,
        precision=PRECISION_L4,
    )


def _coordonnees_wgs84(longitude: float, latitude: float) -> bool:
    """Vérifie que les coordonnées sont finies et dans les bornes WGS-84.

    Args:
        longitude: Longitude en degrés décimaux.
        latitude: Latitude en degrés décimaux.

    Returns:
        True si les deux coordonnées sont finies et dans les bornes WGS-84.
    """
    return (
        math.isfinite(longitude)
        and math.isfinite(latitude)
        and -180 <= longitude <= 180
        and -90 <= latitude <= 90
    )


def _texte(value: Any) -> str | None:
    """Convertit une valeur textuelle ou numérique en chaîne non vide.

    Args:
        value: Valeur brute à examiner.

    Returns:
        Texte non vide ou None en l'absence de valeur exploitable.
    """
    if isinstance(value, str | int) and not isinstance(value, bool):
        text = str(value).strip()
        return text or None
    return None
