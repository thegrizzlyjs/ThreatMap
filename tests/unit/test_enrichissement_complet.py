"""Tests unitaires exhaustifs du moteur d'enrichissement (entreprises, géocodage, résolveur)."""

import json
from typing import Any

import httpx
import pytest

from pipeline.collecteurs.http import ClientHttp
from pipeline.enrichissement.entreprises import (
    CandidatEntreprise,
    ClientInseeSirene,
    RepertoireEntreprises,
    analyser_resultats,
)
from pipeline.enrichissement.geocodage import (
    PRECISION_L1,
    PRECISION_L2,
    PRECISION_L3,
    PRECISION_L4,
    GeocodeurCommunes,
    analyser_localisation,
    normaliser_code_departement,
)
from pipeline.enrichissement.resoluteur import (
    STATUT_NON_DIFFUSIBLE,
    STATUT_NON_RESOLU,
    STATUT_PROVISOIRE,
    STATUT_RESOLU,
    ResouteurOrganisations,
    choisir,
    score_similarite,
)
from pipeline.stockage import Depot


def _http_sync(handler: Any) -> ClientHttp:
    """Construit un ClientHttp synchrone sans attente ni accès réseau réel.

    Args:
        handler: Fonction simulant les réponses HTTP.

    Returns:
        Client HTTP synchrone configuré pour le test.
    """
    return ClientHttp(
        agent_utilisateur="ThreatMap-test",
        delai=0.0,
        tentatives_max=0,
        sleep=lambda _: None,
        transport=httpx.MockTransport(handler),
    )


def test_insee_client_oauth_caching_and_normalization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vérifie l'authentification OAuth2 INSEE, la mise en cache du jeton et les cas limites.

    Args:
        monkeypatch: Fixture pytest qui restaure les substitutions après le test.
    """
    with pytest.raises(ValueError, match="vides"):
        ClientInseeSirene(" ", "secret")

    monkeypatch.delenv("INSEE_CLIENT_ID", raising=False)
    monkeypatch.delenv("INSEE_CLIENT_SECRET", raising=False)
    assert ClientInseeSirene.depuis_environnement() is None

    monkeypatch.setenv("INSEE_CLIENT_ID", "id-test")
    monkeypatch.setenv("INSEE_CLIENT_SECRET", "secret-test")
    monkeypatch.setattr("pipeline.enrichissement.entreprises.est_source_validee", lambda _: False)
    assert ClientInseeSirene.depuis_environnement() is None

    monkeypatch.setattr("pipeline.enrichissement.entreprises.est_source_validee", lambda _: True)
    client_env = ClientInseeSirene.depuis_environnement()
    assert isinstance(client_env, ClientInseeSirene)

    appels_token = 0
    appels_api = 0

    def transport_handler(request: httpx.Request) -> httpx.Response:
        """Simule les endpoints OAuth2 et Sirene v3 sans socket.

        Args:
            request: Requête reçue par le transport simulé.

        Returns:
            Réponse simulée du service OAuth2 ou Sirene.
        """
        nonlocal appels_token, appels_api
        if request.url.path == "/token":
            appels_token += 1
            return httpx.Response(200, json={"access_token": "jeton-test", "expires_in": 3600})
        appels_api += 1
        assert request.headers["authorization"] == "Bearer jeton-test"
        if request.url.path.endswith("/999999999"):
            return httpx.Response(200, json=["non-dict"])
        return httpx.Response(
            200,
            json={
                "uniteLegale": {
                    "siren": "123456789",
                    "denominationUniteLegale": "CLINIQUE TEST",
                    "categorieJuridiqueUniteLegale": "5710",
                    "etatAdministratifUniteLegale": "A",
                    "statutDiffusionUniteLegale": "O",
                    "activitePrincipaleUniteLegale": "86.10Z",
                    "categorieEntreprise": "ETI",
                    "trancheEffectifsUniteLegale": "32",
                },
                "etablissementSiege": {
                    "siret": "12345678900011",
                    "statutDiffusionEtablissement": "O",
                    "adresseEtablissement": {
                        "codeCommuneEtablissement": "75101",
                        "codeDepartementEtablissement": "75",
                        "codeRegionEtablissement": "11",
                    },
                    "periodesEtablissement": [
                        {"dateFin": "2020-01-01", "activitePrincipaleEtablissement": "86.10Z"},
                        {"dateFin": None, "activitePrincipaleEtablissement": "86.10Z"},
                    ],
                },
            },
        )

    transport = httpx.MockTransport(transport_handler)
    original_client = httpx.Client

    def _client_usine(**kwargs: Any) -> httpx.Client:
        """Injecte le MockTransport dans httpx.Client.

        Args:
            **kwargs: Arguments nommés de l'appel intercepté.

        Returns:
            Client HTTP équipé du transport simulé.
        """
        kwargs["transport"] = transport
        return original_client(**kwargs)

    monkeypatch.setattr("pipeline.enrichissement.entreprises.httpx.Client", _client_usine)

    client_insee = ClientInseeSirene("id-test", "secret-test")
    assert client_insee.rechercher_siren("abc") is None
    premier = client_insee.rechercher_siren("123456789")
    second = client_insee.rechercher_siren("123456789")
    assert premier is not None and premier["siren"] == "123456789"
    assert premier["siege"]["siret"] == "12345678900011"
    assert second == premier
    assert appels_token == 1
    assert appels_api == 2
    assert client_insee.rechercher_siren("999999999") is None

    # Jeton absent dans la réponse OAuth2 -> ValueError.
    def bad_token_handler(request: httpx.Request) -> httpx.Response:
        """Retourne une réponse OAuth2 sans access_token.

        Args:
            request: Requête reçue par le transport simulé.

        Returns:
            Réponse OAuth2 dépourvue de jeton exploitable.
        """
        return httpx.Response(200, json={"expires_in": 3600})

    bad_transport = httpx.MockTransport(bad_token_handler)
    monkeypatch.setattr(
        "pipeline.enrichissement.entreprises.httpx.Client",
        lambda **kw: original_client(**{**kw, "transport": bad_transport}),
    )
    client_invalide = ClientInseeSirene("id-test", "secret-test")
    with pytest.raises(ValueError, match="jeton exploitable"):
        client_invalide.rechercher_siren("123456789")


def test_repertoire_entreprises_fallback_cache_and_address_extraction(depot_isole: Depot) -> None:
    """Vérifie le repli INSEE, la tolérance au cache corrompu et l'extraction d'adresse.

    Args:
        depot_isole: Dépôt SQLite en mémoire propre au test.
    """
    appels: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        """Simule des réponses Recherche d'entreprises vides ou partielles.

        Args:
            request: Requête reçue par le transport simulé.

        Returns:
            Réponse HTTP prévue pour la requête du scénario.
        """
        appels.append(request.url.path)
        if request.url.path == "/search":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "siren": "123456789",
                            "nom_raison_sociale": "CLINIQUE TEST",
                            "nature_juridique": "5710",
                            "etat_administratif": "A",
                            "statut_diffusion": "O",
                            "categorie_entreprise": "MICRO-ENTREPRISE",
                            "siege": {
                                "siret": "12345678900011",
                                "activite_principale": "86.10Z",
                                "commune": "75101",
                                "libelle_commune": "PARIS",
                                "departement": "75",
                                "numero_voie": "10",
                                "type_voie": "RUE",
                                "libelle_voie": "DE RIVOLI",
                                "code_postal": "75001",
                                "statut_diffusion_etablissement": "O",
                            },
                        },
                        {
                            "siren": "223456789",
                            "nom_raison_sociale": "PERSONNE PHYSIQUE",
                            "nature_juridique": "1000",
                            "siege": {"siret": "22345678900011", "adresse": "[PROTÉGÉ]"},
                        },
                    ]
                },
            )
        return httpx.Response(200, json={"results": []})

    class FakeFallback:
        """Simule un repli INSEE retournant un candidat diffusible puis un masqué."""

        def rechercher_siren(self, siren: str) -> dict[str, Any] | None:
            """Retourne une réponse Sirene simulée selon le SIREN.

            Args:
                siren: Identifiant de l'unité légale.

            Returns:
                Fiche Sirene simulée ou None si la recherche échoue.
            """
            if siren == "555555555":
                return {
                    "siren": "555555555",
                    "nom_raison_sociale": "REPLI INSEE",
                    "nature_juridique": "5710",
                    "statut_diffusion": "O",
                    "siege": {
                        "siret": "55555555500019",
                        "activite_principale": "84.11Z",
                        "commune": "69123",
                        "departement": "69",
                        "statut_diffusion_etablissement": "O",
                    },
                }
            return {
                "siren": siren,
                "statut_diffusion": "N",
                "siege": {"statut_diffusion_etablissement": "O"},
            }

    depot_isole.enregistrer_cache("recherche-entreprises", "search:cache-corrompu", "{invalide")
    with _http_sync(handler) as fetcher:
        repertoire = RepertoireEntreprises(fetcher, depot_isole, fallback_insee=FakeFallback())
        assert repertoire.rechercher("   ") == []
        assert repertoire.rechercher_par_siren("123") == []
        assert repertoire.rechercher_par_siret("123") == []

        trouves = repertoire.rechercher("cache-corrompu")
        assert len(trouves) == 1
        assert trouves[0].categorie_entreprise == "PME"
        assert repertoire.adresse_pour_geocodage("12345678900011") == "10 RUE DE RIVOLI 75001 PARIS"
        assert repertoire.adresse_pour_geocodage(None) is None

        repli_siren = repertoire.rechercher_par_siren("555555555")
        assert len(repli_siren) == 1 and repli_siren[0].name == "REPLI INSEE"

        repli_masque = repertoire.rechercher_par_siret("44444444400012")
        assert repli_masque == []
        assert repertoire.dernier_statut_non_diffusible is True

    # Analyse directe de catégories variées.
    assert (
        analyser_resultats(
            {
                "results": [
                    {
                        "siren": "333333333",
                        "nom_raison_sociale": "GROUPE",
                        "nature_juridique": "5710",
                        "categorie_entreprise": "INCONNUE",
                        "siege": {"statut_diffusion_etablissement": "O"},
                    }
                ]
            }
        )[0].categorie_entreprise
        is None
    )


def test_geocoder_handles_corrupt_cache_http_errors_and_fallbacks(
    depot_isole: Depot, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vérifie le géocodage L1->L4, la tolérance aux pannes HTTP et les garde-fous WGS84.

    Args:
        depot_isole: Dépôt SQLite en mémoire propre au test.
        monkeypatch: Fixture pytest qui restaure les substitutions après le test.
    """
    monkeypatch.setattr("pipeline.enrichissement.geocodage.est_source_validee", lambda _: True)
    depot_isole.enregistrer_cache("geoplateforme-geocodage", "siret:123", "{cassé")
    depot_isole.enregistrer_cache(
        "geoplateforme-geocodage",
        "siret:hors-bornes",
        json.dumps(
            {
                "commune_code": "75101",
                "commune_name": "Paris",
                "latitude": 95.0,
                "longitude": 2.0,
                "department_code": "75",
                "precision": "L1",
            }
        ),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        """Simule une réponse L1 invalide puis une erreur réseau sur L2.

        Args:
            request: Requête reçue par le transport simulé.

        Returns:
            Réponse HTTP prévue pour la requête du scénario.

        Raises:
            httpx.ConnectError: Lorsque le service simulé est indisponible.
        """
        q = request.url.params.get("q", "")
        if "adresse" in q:
            return httpx.Response(500, request=request)
        if "commune-ok" in q:
            return httpx.Response(
                200,
                json={
                    "features": [
                        {
                            "properties": {"citycode": "69123", "city": "Lyon"},
                            "geometry": {"coordinates": [4.8357, 45.758]},
                        }
                    ]
                },
            )
        raise httpx.ConnectError("indisponible", request=request)

    with _http_sync(handler) as fetcher:
        geocodeur = GeocodeurCommunes(fetcher, depot_isole)
        # L1 échoue (HTTP 500), L2 réussit et met en cache.
        loc = geocodeur.localiser(
            "69123",
            "commune-ok",
            department_code="69",
            address="10 rue adresse",
            siret="123",
        )
        assert loc.precision == PRECISION_L2 and loc.commune_name == "Lyon"

        # L2 en cache.
        loc_cache = geocodeur.localiser("69123", "commune-ok", department_code="69")
        assert loc_cache == loc

        # L1 hors-bornes ignoré -> L2 échoue réseau -> repli L3 départemental.
        loc_l3 = geocodeur.localiser("33063", "Bordeaux", department_code="33", siret="hors-bornes")
        assert loc_l3.precision == PRECISION_L3 and loc_l3.latitude is None

        # Sans commune ni département -> repli L4 centroïde national.
        loc_l4 = geocodeur.localiser(None, None)
        assert loc_l4.precision == PRECISION_L4 and loc_l4.latitude is not None

    # Cas limites d'analyse GeoJSON et de normalisation de codes postaux.
    assert analyser_localisation("non-dict", "75101") is None
    assert analyser_localisation({"features": "non-liste"}, "75101") is None
    assert (
        analyser_localisation(
            {
                "features": [
                    "invalid",
                    {"properties": {}, "geometry": {"coordinates": [True, 45.0]}},
                    {"properties": {}, "geometry": {"coordinates": [200.0, 45.0]}},
                    {
                        "properties": {"type": "street", "score": 0.9, "citycode": "75101"},
                        "geometry": {"coordinates": [2.35, 48.85]},
                    },
                    {
                        "properties": {"type": "housenumber", "score": 0.3, "citycode": "75101"},
                        "geometry": {"coordinates": [2.35, 48.85]},
                    },
                    {
                        "properties": {"type": "housenumber", "score": 0.9, "citycode": "69123"},
                        "geometry": {"coordinates": [4.83, 45.75]},
                    },
                ]
            },
            "75101",
            department_code="75",
            precision=PRECISION_L1,
            adresse_exacte=True,
        )
        is None
    )
    assert normaliser_code_departement(None, None, "20000") == "2A"
    assert normaliser_code_departement(None, None, "20200") == "2B"
    assert normaliser_code_departement(None, "97411", None) == "974"
    assert normaliser_code_departement("75", "69123", None) is None


def test_resoluteur_edge_cases_ambiguity_and_provisional(
    depot_isole: Depot, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vérifie la résolution directe par SIREN/SIRET, les rejets et les cas provisoires.

    Args:
        depot_isole: Dépôt SQLite en mémoire propre au test.
        monkeypatch: Fixture pytest qui restaure les substitutions après le test.
    """
    monkeypatch.setattr("pipeline.enrichissement.geocodage.est_source_validee", lambda _: False)

    def _candidat(
        siren: str,
        nom: str,
        *,
        siret: str | None = None,
        naf: str | None = "86.10Z",
        dept: str | None = "75",
        sigle: str | None = None,
        site: str | None = None,
    ) -> CandidatEntreprise:
        """Construit un candidat d'entreprise de test.

        Args:
            siren: Identifiant de l'unité légale.
            nom: Nom du collecteur.
            siret: Identifiant de l'établissement.
            naf: Code NAF de l'entreprise fictive.
            dept: Code du département simulé.
            sigle: Sigle de l'entreprise simulée.
            site: Site de l'organisation fictive.

        Returns:
            Entreprise fictive utilisée pour le rapprochement.
        """
        return CandidatEntreprise(
            siren=siren,
            name=nom,
            sigle=sigle,
            naf_code=naf,
            naf_section="Q",
            commune_code=f"{dept}101" if dept else None,
            commune_name="Ville",
            department_code=dept,
            siret_siege=siret,
            site_internet=site,
        )

    assert score_similarite("", "Alpha") == 0.0
    assert score_similarite("Alpha", "Alpha") == 1.0
    # Deux SIREN ex-aequo -> choisir retourne None par prudence.
    ex_aequo = [
        _candidat("111111111", "Hôpital Nord", siret="11111111100011", site="https://hopital.fr"),
        _candidat("222222222", "Hôpital Nord", siret="22222222200011", site="https://hopital.fr"),
    ]
    assert choisir("Hôpital Nord", "hopital.fr", ex_aequo) is None

    with _http_sync(lambda req: httpx.Response(200, json={"results": []})) as fetcher:
        rep = RepertoireEntreprises(fetcher, depot_isole)
        geo = GeocodeurCommunes(fetcher, depot_isole)
        with pytest.raises(ValueError, match="seuil de résolution"):
            ResouteurOrganisations(rep, geo, threshold=1.5)
        with pytest.raises(ValueError, match="seuil flou"):
            ResouteurOrganisations(rep, geo, fuzzy_threshold=1.0)

        resoluteur = ResouteurOrganisations(
            rep, geo, siren_operateurs_regules=frozenset({"333333333"})
        )

        # Résolution directe par SIREN -> statut résolu + opérateur régulé critique.
        monkeypatch.setattr(
            rep,
            "rechercher_par_siren",
            lambda _: [
                _candidat("333333333", "Opérateur Cible", siret="33333333300015", naf="47.11D")
            ],
        )
        res_siren = resoluteur.resoudre("Inconnu", None, siren="333333333")
        assert res_siren.status == STATUT_RESOLU
        assert res_siren.method == "siren_exact"
        assert res_siren.critical_sector_match is True

        # Identité incomplète (pas de SIRET) -> rejetée.
        monkeypatch.setattr(
            rep,
            "rechercher_par_siren",
            lambda _: [_candidat("444444444", "Sans Siret", siret=None)],
        )
        res_incomplet = resoluteur.resoudre("Sans Siret", None, siren="444444444")
        assert res_incomplet.status == STATUT_NON_RESOLU
        assert res_incomplet.method == "identite_incomplete"

        # Département indéterminable -> rejetée.
        monkeypatch.setattr(
            rep,
            "rechercher_par_siren",
            lambda _: [_candidat("555555555", "Sans Dept", siret="55555555500011", dept=None)],
        )
        res_sans_dept = resoluteur.resoudre("Sans Dept", None, siren="555555555")
        assert res_sans_dept.status == STATUT_NON_RESOLU
        assert res_sans_dept.method == "departement_indeterminable"

        # Correspondance provisoire par sigle (sans confirmation géographique).
        monkeypatch.setattr(rep, "rechercher_par_siren", lambda _: [])
        monkeypatch.setattr(
            rep,
            "rechercher",
            lambda _: [
                _candidat("666666666", "Société ABCDE", siret="66666666600011", sigle="SABC")
            ],
        )
        res_prov = resoluteur.resoudre("SABC", None)
        assert res_prov.status == STATUT_PROVISOIRE
        assert res_prov.method == "sigle_exact_provisoire"

        # Entité non diffusible -> statut dédié.
        def _non_diff(_: str) -> list[CandidatEntreprise]:
            """Simule un répertoire signalant un statut non diffusible.

            Args:
                _: Argument imposé par l'interface et ignoré ici.

            Returns:
                Liste vide indiquant l'absence de candidat publiable.
            """
            rep.dernier_statut_non_diffusible = True
            return []

        monkeypatch.setattr(rep, "rechercher", _non_diff)
        res_nd = resoluteur.resoudre("Protégée", None)
        assert res_nd.status == STATUT_NON_DIFFUSIBLE
