import json
from pathlib import Path

import httpx
import pytest

import pipeline.enrichissement.geocodage as geocodage
from pipeline.collecteurs.http import ClientHttp
from pipeline.enrichissement.entreprises import (
    CandidatEntreprise,
    RepertoireEntreprises,
    analyser_resultats,
    classer_secteur_macro,
)
from pipeline.enrichissement.geocodage import GeocodeurCommunes
from pipeline.enrichissement.normalisation import libelle_domaine, normaliser_nom
from pipeline.enrichissement.resoluteur import (
    STATUT_NON_RESOLU,
    ResouteurOrganisations,
    choisir,
)
from pipeline.stockage import Depot, ouvrir_depot

FIXTURES = Path(__file__).parent / "fixtures" / "enrichment"


@pytest.fixture(autouse=True)
def autoriser_la_fixture_geoplateforme(monkeypatch: pytest.MonkeyPatch) -> None:
    """Active la source de géocodage uniquement pour ce test.

    Args:
        monkeypatch: Fixture pytest qui restaure les substitutions après le test.
    """
    monkeypatch.setattr(geocodage, "est_source_validee", lambda _: True)


def candidate(siren: str, name: str, sigle: str | None = None) -> CandidatEntreprise:
    """Construit un candidat entreprise valide pour le test.

    Args:
        siren: Identifiant de l'unité légale.
        name: Nom de la métrique.
        sigle: Sigle de l'entreprise simulée.

    Returns:
        Entreprise candidate pour les tests de résolution.
    """
    return CandidatEntreprise(siren, name, sigle, None, None, "69123", "LYON", "69")


@pytest.fixture
def repo() -> Depot:
    """Fournit un dépôt isolé pour les tests.

    Returns:
        Dépôt SQLite réservé au scénario.
    """
    return ouvrir_depot(":memory:")


def fake_api(calls: list[httpx.Request]) -> httpx.MockTransport:
    """Construit un transport HTTP factice pour les tests.

    Args:
        calls: Journal des requêtes émises par le client.

    Returns:
        Transport de test du répertoire des entreprises.
    """

    def handler(request: httpx.Request) -> httpx.Response:
        """Simule une réponse HTTP contrôlée par le scénario de test.

        Args:
            request: Requête reçue par le transport simulé.

        Returns:
            Réponse HTTP prévue pour la requête du scénario.
        """
        calls.append(request)
        if request.url.host == "recherche-entreprises.api.gouv.fr":
            if request.url.path.startswith(("/siren/", "/siret/")):
                body = (FIXTURES / "recherche_entreprises.json").read_bytes()
                return httpx.Response(200, content=body)
            query = request.url.params.get("q", "")
            if "entreprise protégée" in query:
                return httpx.Response(
                    200,
                    json={
                        "results": [
                            {
                                "siren": "999888777",
                                "nom_raison_sociale": "[PROTÉGÉ]",
                                "nature_juridique": "5710",
                                "statut_diffusion": "P",
                            }
                        ]
                    },
                )
            if "exemple industrie" in query:
                body = (FIXTURES / "recherche_entreprises.json").read_bytes()
                return httpx.Response(200, content=body)
            return httpx.Response(200, json={"results": []})
        if request.url.host == "data.geopf.fr":
            return httpx.Response(200, content=(FIXTURES / "geoplateforme_lyon.json").read_bytes())
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def resoluteur(
    repo: Depot,
    calls: list[httpx.Request],
    *,
    siren_operateurs_regules: frozenset[str] = frozenset(),
) -> ResouteurOrganisations:
    """Construit un résolveur adossé aux dépendances factices.

    Args:
        repo: Dépôt SQLite du pipeline.
        calls: Journal des requêtes émises par le client.
        siren_operateurs_regules: SIREN des opérateurs soumis à régulation.

    Returns:
        Résolveur configuré pour le scénario.
    """
    fetcher = ClientHttp(
        agent_utilisateur="test", delai=0.0, transport=fake_api(calls), sleep=lambda _: None
    )
    return ResouteurOrganisations(
        RepertoireEntreprises(fetcher, repo),
        GeocodeurCommunes(fetcher, repo),
        siren_operateurs_regules=siren_operateurs_regules,
    )


def test_normalization() -> None:
    """Vérifie le comportement attendu par le test normalization."""
    assert normaliser_nom("Exemple Industrie S.A.S.") == "exemple industrie"
    assert normaliser_nom("Société Générale") == "societe generale"
    assert normaliser_nom("mairie-exemple.fr") == "mairie exemple"
    assert libelle_domaine("www.exemple-industrie.fr") == "exempleindustrie"
    assert libelle_domaine("ville.gouv.fr") == "ville"
    assert libelle_domaine(None) is None


def test_parse_results_excludes_persons_closed_and_private_fields() -> None:
    """Vérifie le comportement attendu par le scénario."""
    data = json.loads((FIXTURES / "recherche_entreprises.json").read_text(encoding="utf-8"))
    candidates = analyser_resultats(data)
    assert [c.siren for c in candidates] == ["123456789"]
    serialized = json.dumps([c.__dict__ for c in candidates])
    for forbidden in ("DUPONT", "RUE FICTIVE", "45.76"):
        assert forbidden not in serialized


def test_resolves_and_locates_at_address_level(repo: Depot) -> None:
    """Vérifie le comportement attendu par le test resolves and locates at address level.

    Args:
        repo: Dépôt SQLite du pipeline.
    """
    calls: list[httpx.Request] = []
    result = resoluteur(repo, calls).resoudre("Exemple Industrie", "exemple-industrie.fr")
    assert result is not None
    assert result.candidate is not None
    assert result.candidate.siren == "123456789"
    assert result.method == "domaine_exact"
    assert result.confidence == 1.0
    assert result.candidate.department_code == "69"
    assert result.department_code == "69"
    assert result.location is not None
    assert result.location.precision == "L1"
    assert (result.location.latitude, result.location.longitude) == (45.758, 4.835659)
    geo = [c for c in calls if c.url.host == "data.geopf.fr"][0]
    assert dict(geo.url.params)["index"] == "address"
    assert "RUE FICTIVE" in dict(geo.url.params)["q"]


def test_cache_avoids_second_call(repo: Depot) -> None:
    """Vérifie le comportement attendu par le test cache avoids second call.

    Args:
        repo: Dépôt SQLite du pipeline.
    """
    calls: list[httpx.Request] = []
    resoluteur(repo, calls).resoudre("Exemple Industrie", None)
    count = len(calls)
    resoluteur(repo, calls).resoudre("Exemple Industrie", None)
    assert len(calls) == count


def test_unknown_victim_stays_unlocated(repo: Depot) -> None:
    """Vérifie le comportement attendu par le test unknown victim stays unlocated.

    Args:
        repo: Dépôt SQLite du pipeline.
    """
    result = resoluteur(repo, []).resoudre("Société Inconnue", "inconnue.fr")
    assert result.status == STATUT_NON_RESOLU
    assert result.candidate is None


def test_domain_match_and_ambiguity() -> None:
    """Vérifie le comportement attendu par le test domain match and ambiguity."""
    by_domain = choisir(
        "EXEMPLE INDUSTRIE", "exemple-industrie.fr", [candidate("1", "EXEMPLE INDUSTRIE")]
    )
    assert by_domain is not None and by_domain[1:] == ("nom_exact", 0.8)
    misleading_domain = choisir(
        "EXIND Group", "exemple-industrie.fr", [candidate("1", "EXEMPLE INDUSTRIE")]
    )
    assert misleading_domain is None
    ambiguous = [candidate("1", "EXEMPLE"), candidate("2", "EXEMPLE SAS")]
    assert choisir("Exemple", None, ambiguous) is None


def test_sigle_alone_is_below_default_threshold() -> None:
    """Vérifie le comportement attendu par le test sigle alone is below default threshold."""
    assert choisir("EXIND", None, [candidate("1", "EXEMPLE INDUSTRIE", "EXIND")]) is None
    assert (
        choisir("EXIND", None, [candidate("1", "EXEMPLE INDUSTRIE", "EXIND")], threshold=0.7)
        is None
    )


def test_company_metadata_and_sector_classification() -> None:
    """Vérifie le comportement attendu par le test company metadata and sector classification."""
    data = json.loads((FIXTURES / "recherche_entreprises.json").read_text(encoding="utf-8"))
    parsed = analyser_resultats(data)
    assert parsed[0].siret_siege == "12345678900016"
    assert parsed[0].tranche_effectif_salarie == "12"
    assert parsed[0].categorie_entreprise == "ETI"
    assert parsed[0].naf_code_2025 == "25.62A"
    assert classer_secteur_macro("86.10Z") == "Santé"
    assert classer_secteur_macro("35.11Z") == "Énergie"
    assert classer_secteur_macro("84.11Z") == "Collectivités & Administration"
    assert classer_secteur_macro("25.62B") == "Industrie Critique"
    assert classer_secteur_macro("62.01Z") == "Numérique & Télécoms"
    assert classer_secteur_macro("47.11D") is None


def test_domain_match_is_exact_and_gets_full_confidence() -> None:
    """Vérifie le comportement attendu par le scénario."""
    company = CandidatEntreprise(
        siren="123456789",
        name="EXEMPLE INDUSTRIE",
        sigle=None,
        naf_code="25.62B",
        naf_section="C",
        commune_code="69123",
        commune_name="LYON",
        department_code="69",
        siret_siege="12345678900016",
        site_internet="https://www.exemple-industrie.fr/",
    )
    chosen = choisir("Autre nom", "exemple-industrie.fr", [company])
    assert chosen is not None
    assert chosen[1:] == ("domaine_exact", 1.0)


def test_fuzzy_match_is_provisional_and_below_automatic_threshold() -> None:
    """Vérifie le comportement attendu par le scénario."""
    match = __import__("pipeline.enrichissement.resoluteur", fromlist=["trouver_candidat"])
    result = match.trouver_candidat("Exemple Industr", None, candidate("1", "EXEMPLE INDUSTRIE"))
    assert result == ("nom_flou_provisoire", 0.5)
    assert choisir("Exemple Industr", None, [candidate("1", "EXEMPLE INDUSTRIE")]) is None


def test_direct_siren_lookup_uses_official_endpoint(repo: Depot) -> None:
    """Vérifie le comportement attendu par le test direct siren lookup uses official endpoint.

    Args:
        repo: Dépôt SQLite du pipeline.
    """
    calls: list[httpx.Request] = []
    directory = RepertoireEntreprises(
        ClientHttp(agent_utilisateur="test", transport=fake_api(calls), sleep=lambda _: None),
        repo,
    )
    results = directory.rechercher_par_siren("123456789")
    assert [item.siren for item in results] == ["123456789"]
    assert calls[0].url.path == "/siren/123456789"
    assert directory.adresse_pour_geocodage("12345678900016") == "1 RUE FICTIVE 69001 LYON"
    assert directory.fetcher.responses == []


def test_non_diffusible_result_is_reported_without_persisting_masked_fields(repo: Depot) -> None:
    """Vérifie le comportement attendu par le scénario.

    Args:
        repo: Dépôt SQLite du pipeline.
    """
    calls: list[httpx.Request] = []
    directory = RepertoireEntreprises(
        ClientHttp(agent_utilisateur="test", transport=fake_api(calls), sleep=lambda _: None),
        repo,
    )
    assert directory.rechercher("Entreprise Protégée") == []
    assert directory.dernier_statut_non_diffusible is True
    cached = repo.obtenir_cache(
        "recherche-entreprises", "search:entreprise protégée", max_age_days=30
    )
    assert cached is not None and "[PROTÉGÉ]" not in cached


def test_resolution_metadata_is_persisted(repo: Depot) -> None:
    """Vérifie le comportement attendu par le test resolution metadata is persisted.

    Args:
        repo: Dépôt SQLite du pipeline.
    """
    calls: list[httpx.Request] = []
    result = resoluteur(repo, calls).resoudre("Exemple Industrie", "exemple-industrie.fr")
    assert result.status == "RESOLU"
    assert result.candidate is not None
    organization_id = repo.enregistrer_organisation(
        name=result.candidate.name,
        normalized_name=normaliser_nom(result.candidate.name),
        siren=result.siren,
        naf_code=result.code_naf,
        sector=result.secteur_macro,
        match_method=result.method,
        match_confidence=result.confidence,
        siret_siege=result.siret_siege,
        code_naf=result.code_naf,
        secteur_macro=result.secteur_macro,
        resolution_confidence=result.resolution_confidence,
        tranche_effectif_salarie=result.tranche_effectif_salarie,
        categorie_entreprise=result.categorie_entreprise,
        naf_version=result.naf_version,
        critical_sector_match=result.critical_sector_match,
        department_code=result.department_code,
        location_precision=result.location.precision if result.location else None,
    )
    saved = repo.obtenir_organisation(organization_id)
    assert saved is not None
    assert saved.siren == "123456789"
    assert saved.siret_siege == "12345678900016"
    assert saved.code_naf == "25.62B"
    assert saved.secteur_macro == "Industrie Critique"
    assert saved.resolution_confidence == 1.0
    assert saved.critical_sector_match is True
    assert saved.department_code == "69"
    assert saved.location_precision == "L1"


def test_regulated_operator_is_critical_outside_priority_sectors(
    repo: Depot,
) -> None:
    """Vérifie le comportement attendu par le scénario.

    Args:
        repo: Dépôt SQLite du pipeline.
    """
    resolver = resoluteur(repo, [], siren_operateurs_regules=frozenset({"123456789"}))
    company = CandidatEntreprise(
        siren="123456789",
        name="Entreprise Hors Secteur",
        sigle=None,
        naf_code="46.90Z",
        naf_section="G",
        commune_code=None,
        commune_name=None,
        department_code="75",
        siret_siege="12345678900016",
    )
    non_regulated = resoluteur(repo, [])._creer_resolution(company, "siren_exact", 1.0)
    assert non_regulated.critical_sector_match is False
    result = resolver._creer_resolution(company, "siren_exact", 1.0)
    assert result.secteur_macro == "Autre"
    assert result.critical_sector_match is True


def test_cache_hit_extends_its_ttl(repo: Depot) -> None:
    """Vérifie le comportement attendu par le test cache hit extends its ttl.

    Args:
        repo: Dépôt SQLite du pipeline.
    """
    from datetime import UTC, datetime, timedelta

    repo.enregistrer_cache("sliding", "company", "value")
    old_date = (datetime.now(UTC) - timedelta(days=29)).strftime("%Y-%m-%dT%H:%M:%SZ")
    repo.conn.execute(
        "UPDATE lookup_cache SET fetched_at = ? WHERE namespace = ? AND cache_key = ?",
        (old_date, "sliding", "company"),
    )
    assert repo.obtenir_cache("sliding", "company", max_age_days=30) == "value"
    refreshed = repo.conn.execute(
        "SELECT fetched_at FROM lookup_cache WHERE namespace = ? AND cache_key = ?",
        ("sliding", "company"),
    ).fetchone()
    assert refreshed is not None and refreshed[0] != old_date
