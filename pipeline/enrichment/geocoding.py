"""Centroïde de commune via le service de géocodage de la Géoplateforme (IGN).

Documentation : https://geoservices.ign.fr/documentation/services/services-geoplateforme/geocodage
(remplace l'API Adresse). Limite : 50 requêtes/s par IP. On ne géocode **que des communes**,
jamais une adresse.
"""

import json
from dataclasses import asdict, dataclass

from pipeline.collectors.http import Fetcher
from pipeline.storage import Repository

API_URL = "https://data.geopf.fr/geocodage/search"
CACHE_NAMESPACE = "geoplateforme-commune"


@dataclass(frozen=True)
class CommuneLocation:
    commune_code: str
    commune_name: str
    latitude: float
    longitude: float


class CommuneGeocoder:
    def __init__(self, fetcher: Fetcher, repo: Repository) -> None:
        self.fetcher = fetcher
        self.repo = repo

    def locate(self, commune_code: str, commune_name: str) -> CommuneLocation | None:
        cached = self.repo.get_cached(CACHE_NAMESPACE, commune_code)
        if cached is not None:
            data = json.loads(cached)
            return CommuneLocation(**data) if data else None
        response = self.fetcher.get(
            API_URL,
            params={"q": commune_name, "type": "municipality", "citycode": commune_code,
                    "limit": 1},
        )
        location = parse_location(response.json(), commune_code)
        self.repo.put_cached(
            CACHE_NAMESPACE, commune_code, json.dumps(asdict(location) if location else None)
        )
        return location


def parse_location(data: dict[str, object], commune_code: str) -> CommuneLocation | None:
    features = data.get("features")
    if not isinstance(features, list):
        return None
    for feature in features:
        properties = feature.get("properties", {})
        coordinates = feature.get("geometry", {}).get("coordinates", [])
        if properties.get("citycode") != commune_code or len(coordinates) != 2:
            continue
        longitude, latitude = float(coordinates[0]), float(coordinates[1])
        return CommuneLocation(
            commune_code=commune_code,
            commune_name=str(properties.get("name") or properties.get("city") or ""),
            latitude=round(latitude, 4),
            longitude=round(longitude, 4),
        )
    return None
