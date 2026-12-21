import json

import httpx
import pytest

from pipeline.collecteurs.http import ClientHttp
from pipeline.enrichissement.geocodage import (
    CENTROIDE_METROPOLITAIN,
    GeocodeurCommunes,
    LocalisationCommune,
    analyser_localisation,
    normaliser_code_departement,
)
from pipeline.stockage import Depot, ouvrir_depot


@pytest.fixture
def repo() -> Depot:
    """Fournit un dépôt isolé pour les tests.

    Returns:
        Dépôt SQLite réservé au scénario.
    """
    return ouvrir_depot(":memory:")


@pytest.mark.parametrize(
    ("commune", "departement", "code_postal", "attendu"),
    [
        ("75056", None, None, "75"),
        ("75101", None, None, "75"),
        ("69123", None, None, "69"),
        ("69381", None, None, "69"),
        ("13055", None, None, "13"),
        ("13201", None, None, "13"),
        ("2A004", "20", None, "2A"),
        ("2B033", "20", None, "2B"),
        ("69123", "75", None, None),
        ("97105", None, None, "971"),
        ("97611", None, None, "976"),
        (None, "20", None, None),
        (None, None, "69001", "69"),
        (None, None, "20167", "2A"),
        (None, None, "20200", "2B"),
    ],
)
def test_normalise_les_codes_departementaux(
    commune: str | None, departement: str | None, code_postal: str | None, attendu: str | None
) -> None:
    """Vérifie le comportement attendu par le test normalise les codes departementaux.

    Args:
        commune: Commune du siège fictif.
        departement: Département du siège fictif.
        code_postal: Code postal du siège fictif.
        attendu: Résultat attendu par le test paramétré.
    """
    assert normaliser_code_departement(departement, commune, code_postal) == attendu


def test_geocode_adresse_en_l1_sans_persister_ladresse(
    repo: Depot, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vérifie le comportement attendu par le test geocode adresse en l1 sans persister ladresse.

    Args:
        repo: Dépôt SQLite du pipeline.
        monkeypatch: Fixture pytest qui restaure les substitutions après le test.
    """
    monkeypatch.setattr("pipeline.enrichissement.geocodage.est_source_validee", lambda _: True)
    adresse = "1 RUE FICTIVE 69001 LYON"
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        """Simule une réponse HTTP contrôlée par le scénario de test.

        Args:
            request: Requête reçue par le transport simulé.

        Returns:
            Réponse HTTP prévue pour la requête du scénario.
        """
        calls.append(request)
        return httpx.Response(
            200,
            json={
                "type": "FeatureCollection",
                "features": [
                    {
                        "type": "Feature",
                        "geometry": {"type": "Point", "coordinates": [4.835, 45.758]},
                        "properties": {
                            "type": "housenumber",
                            "score": 0.98,
                            "citycode": "69123",
                            "postcode": "69001",
                            "name": "1 rue fictive",
                        },
                    }
                ],
            },
        )

    fetcher = ClientHttp(
        agent_utilisateur="test",
        delai=0.0,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
    )
    location = GeocodeurCommunes(fetcher, repo).localiser(
        "69123",
        "LYON",
        department_code="69",
        postal_code="69001",
        address=adresse,
        siret="12345678900016",
    )

    assert location == LocalisationCommune("69123", "LYON", 45.758, 4.835, "69", "L1")
    assert len(calls) == 1
    assert calls[0].url.path == "/geocodage/search"
    assert calls[0].url.params["q"] == adresse
    assert calls[0].url.params["index"] == "address"
    assert fetcher.responses == []
    cache = repo.conn.execute("SELECT cache_key, value FROM lookup_cache").fetchall()
    assert adresse not in json.dumps([tuple(row) for row in cache])


def test_un_resultat_non_adresse_retombe_au_niveau_commune(
    repo: Depot, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vérifie le comportement attendu par le scénario.

    Args:
        repo: Dépôt SQLite du pipeline.
        monkeypatch: Fixture pytest qui restaure les substitutions après le test.
    """
    monkeypatch.setattr("pipeline.enrichissement.geocodage.est_source_validee", lambda _: True)
    requetes: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        """Simule une réponse HTTP contrôlée par le scénario de test.

        Args:
            request: Requête reçue par le transport simulé.

        Returns:
            Réponse HTTP prévue pour la requête du scénario.
        """
        requetes.append(request)
        q = request.url.params["q"]
        code = "69123"
        nature = "street" if q.startswith("1 RUE") else "municipality"
        coords = [4.83, 45.76] if nature == "street" else [4.835659, 45.758]
        return httpx.Response(
            200,
            json={
                "type": "FeatureCollection",
                "features": [
                    {
                        "type": "Feature",
                        "geometry": {"type": "Point", "coordinates": coords},
                        "properties": {"type": nature, "citycode": code, "name": "Lyon"},
                    }
                ],
            },
        )

    fetcher = ClientHttp(
        agent_utilisateur="test",
        delai=0.0,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
    )
    location = GeocodeurCommunes(fetcher, repo).localiser(
        "69123",
        "LYON",
        department_code="69",
        address="1 RUE FICTIVE 69001 LYON",
        siret="12345678900016",
    )

    assert location is not None and location.precision == "L2"
    assert location.latitude == 45.758
    assert len(requetes) == 2


def test_fallback_departemental_et_national(repo: Depot, monkeypatch: pytest.MonkeyPatch) -> None:
    """Vérifie le comportement attendu par le test fallback departemental et national.

    Args:
        repo: Dépôt SQLite du pipeline.
        monkeypatch: Fixture pytest qui restaure les substitutions après le test.
    """
    monkeypatch.setattr("pipeline.enrichissement.geocodage.est_source_validee", lambda _: False)
    fetcher = ClientHttp(
        agent_utilisateur="test",
        transport=httpx.MockTransport(
            lambda _: pytest.fail("aucun appel réseau ne doit être effectué")
        ),
    )
    geocoder = GeocodeurCommunes(fetcher, repo)

    departement = geocoder.localiser(None, None, department_code="75")
    national = geocoder.localiser(None, None)

    assert departement is not None and departement.precision == "L3"
    assert departement.department_code == "75"
    assert departement.latitude is None and departement.longitude is None
    assert national is not None and national.precision == "L4"
    assert (national.latitude, national.longitude) == CENTROIDE_METROPOLITAIN


@pytest.mark.parametrize(
    "coordinates",
    [
        [181.0, 45.0],
        [4.0, 91.0],
        [float("nan"), 45.0],
        [4.0],
        [True, 45.0],
        ["4.0", 45.0],
    ],
)
def test_coordonnees_hors_wgs84_ou_invalides_sont_rejetees(coordinates: list[float]) -> None:
    """Vérifie le comportement attendu par le scénario.

    Args:
        coordinates: Coordonnées de l'entité de test.
    """
    data = {
        "features": [
            {
                "geometry": {"coordinates": coordinates},
                "properties": {"citycode": "69123", "type": "municipality"},
            }
        ]
    }
    assert analyser_localisation(data, "69123") is None
