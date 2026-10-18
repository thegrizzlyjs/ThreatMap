"""Centroïde de commune via le service de géocodage de la Géoplateforme (IGN).

Documentation : https://geoservices.ign.fr/documentation/services/services-geoplateforme/geocodage
(remplace l'API Adresse). Limite : 50 requêtes/s par IP. On ne géocode **que des communes**,
jamais une adresse.
"""

# Sérialisation et désérialisation JSON
import json

# Outils de manipulation de classes de données
from dataclasses import asdict, dataclass

# Type Any pour la manipulation des données de l'API
from typing import Any

# Client HTTP de collecte
from pipeline.collecteurs.http import ClientHttp

# Couche d'accès aux données persistées
from pipeline.stockage import Depot

# URL du service de géocodage IGN Géoplateforme
API_URL: str = "https://data.geopf.fr/geocodage/rechercher"
# Espace de noms pour la mise en cache des coordonnées de communes
CACHE_NAMESPACE: str = "geoplateforme-commune"


@dataclass(frozen=True)
class LocalisationCommune:
    """Coordonnées géographiques du centroïde d'une commune."""

    # Code INSEE officiel de la commune
    commune_code: str
    # Nom officiel de la commune
    commune_name: str
    # Latitude géographique en degrés décimaux
    latitude: float
    # Longitude géographique en degrés décimaux
    longitude: float


class GeocodeurCommunes:
    """Géocodeur de centroïdes de communes françaises avec cache persistant."""

    def __init__(self, fetcher: ClientHttp, repo: Depot) -> None:
        """Initialise le géocodeur de communes."""
        # Client HTTP pour les requêtes distantes
        self.fetcher: ClientHttp = fetcher
        # Depot pour la persistance du cache
        self.repo: Depot = repo

    def localiser(self, commune_code: str, commune_name: str) -> LocalisationCommune | None:
        """Géolocalise une commune par son code INSEE et son libellé."""
        # Recherche la localisation dans le cache local
        cached: str | None = self.repo.obtenir_cache(CACHE_NAMESPACE, commune_code)
        # Si présente dans le cache, retourne l'objet instancié
        if cached is not None:
            data: dict[str, Any] | None = json.loads(cached)
            return LocalisationCommune(**data) if data else None
        # Effectue la requête HTTP vers la Géoplateforme IGN
        response = self.fetcher.recuperer(
            API_URL,
            params={
                "q": commune_name,
                "type": "municipality",
                "citycode": commune_code,
                "limit": 1,
            },
        )
        # Parse la réponse JSON pour extraire les coordonnées
        location: LocalisationCommune | None = analyser_localisation(response.json(), commune_code)
        # Enregistre le résultat dans le cache local
        self.repo.enregistrer_cache(
            CACHE_NAMESPACE, commune_code, json.dumps(asdict(location) if location else None)
        )
        # Retourne la localisation de la commune
        return location


def analyser_localisation(data: dict[str, Any], commune_code: str) -> LocalisationCommune | None:
    """Parse les entités GeoJSON renvoyées par l'API pour extraire la position."""
    # Récupère la liste des features de la réponse GeoJSON
    features: Any = data.get("features")
    # Vérifie que la clé contient une liste
    if not isinstance(features, list):
        return None
    # Parcourt les features retournées
    for feature in features:
        # Extrait les propriétés et coordonnées géométriques
        properties: dict[str, Any] = feature.get("properties", {})
        coordinates: list[Any] = feature.get("geometry", {}).get("coordinates", [])
        # Vérifie la correspondance du code commune et le format des coordonnées
        if properties.get("citycode") != commune_code or len(coordinates) != 2:
            continue
        # Extrait la longitude et la latitude flottantes
        longitude, latitude = float(coordinates[0]), float(coordinates[1])
        # Instancie et retourne la localisation arrondie à 4 décimales
        return LocalisationCommune(
            commune_code=commune_code,
            commune_name=str(properties.get("name") or properties.get("city") or ""),
            latitude=round(latitude, 4),
            longitude=round(longitude, 4),
        )
    # Retourne None si aucune correspondance valide n'est trouvée
    return None
