import json

import pytest

from pipeline.enrichissement.entreprises import CandidatEntreprise
from pipeline.enrichissement.geocodage import LocalisationCommune
from pipeline.enrichissement.resoluteur import Resolution
from pipeline.incidents import construire_incidents
from pipeline.stockage import Depot, ouvrir_depot


def claim(victim: str, group: str, day: str, website: str | None = None, **extra: str) -> str:
    """Construit une revendication fictive pour le test.

    Args:
        victim: Nom d'organisation fictif.
        group: Groupe à l'origine de la revendication.
        day: Date de la revendication simulée.
        website: Site web de l'organisation fictive.
        **extra: Champs supplémentaires de la revendication.

    Returns:
        Représentation sérialisée de la revendication fictive.
    """
    payload = {
        "victim": victim,
        "group": group,
        "attackdate": f"{day}T10:00:00+00:00",
        "country": "FR",
        "permalink": f"https://www.ransomware.live/id/{victim}{group}{day}",
    }
    if website:
        payload["website"] = website
    payload.update(extra)
    return json.dumps(payload)


@pytest.fixture
def repo() -> Depot:
    """Fournit un dépôt isolé pour les tests.

    Returns:
        Dépôt SQLite réservé au scénario.
    """
    return ouvrir_depot(":memory:")


def add(repo: Depot, external_id: str, payload: str) -> None:
    """Ajoute un incident de test au dépôt.

    Args:
        repo: Dépôt SQLite du pipeline.
        external_id: Identifiant attribué par la source simulée.
        payload: Charge utile reçue de la source.
    """
    repo.inserer_element_brut(source="ransomware.live", external_id=external_id, payload=payload)


class FakeResolver:
    """Fournit le type FakeResolver utilisé par les tests."""

    def resoudre(self, victim_name: str, domain: str | None) -> Resolution | None:
        """Retourne le résultat de résolution configuré pour le test.

        Args:
            victim_name: Nom de l'organisation mentionnée dans la revendication.
            domain: Domaine associé à l'organisation.

        Returns:
            Résolution configurée pour ce scénario ou None.
        """
        if victim_name != "Exemple Industrie":
            return None
        candidate = CandidatEntreprise(
            "123456789", "EXEMPLE INDUSTRIE", None, "25.62B", "C", "69123", "LYON", "69"
        )
        location = LocalisationCommune("69123", "Lyon", 45.758, 4.8357)
        return Resolution(candidate, "nom_exact", 0.9, location)


def test_creates_claimed_incidents_and_never_duplicates(repo: Depot) -> None:
    """Vérifie le comportement attendu par le scénario.

    Args:
        repo: Dépôt SQLite du pipeline.
    """
    add(repo, "a", claim("Exemple Industrie", "groupe-a", "2026-10-01", "exemple-industrie.fr"))
    add(repo, "b", claim("Autre SA", "groupe-b", "2026-10-02"))
    first = construire_incidents(repo)
    assert (first.created, first.merged) == (2, 0)
    second = construire_incidents(repo)
    assert second.processed == 0
    incidents = repo.lister_incidents()
    assert len(incidents) == 2
    assert {i.verification_status for i in incidents} == {"claimed"}
    events = repo.lister_evenements_verification(incidents[0].id)
    assert "non confirmé" in events[0].reason


def test_same_victim_within_window_is_merged(repo: Depot) -> None:
    """Vérifie le comportement attendu par le test same victim within window is merged.

    Args:
        repo: Dépôt SQLite du pipeline.
    """
    add(repo, "a", claim("Exemple Industrie", "groupe-a", "2026-10-05", "exemple-industrie.fr"))
    add(
        repo,
        "b",
        claim(
            "EXEMPLE INDUSTRIE SAS",
            "groupe-b",
            "2026-10-01",
            press="https://presse.example.org/article",
        ),
    )
    add(repo, "c", claim("Exemple Industrie", "groupe-a", "2026-12-20", "exemple-industrie.fr"))
    report = construire_incidents(repo)
    assert (report.created, report.merged) == (2, 1)
    incidents = sorted(repo.lister_incidents(), key=lambda i: i.first_claim_date)
    assert incidents[0].first_claim_date == "2026-10-01"
    types = [s.source_type for s in repo.lister_sources_incident(incidents[0].id)]
    assert sorted(types) == ["claim_aggregator", "claim_aggregator", "press"]


def test_reprocessing_same_payload_does_not_add_sources(repo: Depot) -> None:
    """Vérifie le comportement attendu par le scénario.

    Args:
        repo: Dépôt SQLite du pipeline.
    """
    payload = claim("Exemple Industrie", "groupe-a", "2026-10-05")
    add(repo, "a", payload)
    add(repo, "a-bis", payload)
    construire_incidents(repo)
    incident = repo.lister_incidents()[0]
    assert len(repo.lister_sources_incident(incident.id)) == 1


def test_resolution_links_organization(repo: Depot) -> None:
    """Vérifie le comportement attendu par le test resolution links organization.

    Args:
        repo: Dépôt SQLite du pipeline.
    """
    add(repo, "a", claim("Exemple Industrie", "groupe-a", "2026-10-05", activity="Manufacturing"))
    add(repo, "b", claim("Inconnue", "groupe-a", "2026-10-05"))
    report = construire_incidents(repo, FakeResolver())  # type: ignore[arg-type]
    assert report.located == 1
    linked = [i for i in repo.lister_incidents() if i.organization_id is not None]
    assert len(linked) == 1 and linked[0].claimed_sector == "Manufacturing"
    org = repo.obtenir_organisation(linked[0].organization_id)  # type: ignore[arg-type]
    assert org is not None and org.department_code == "69" and org.latitude == 45.758


def test_invalid_payload_is_rejected(repo: Depot) -> None:
    """Vérifie le comportement attendu par le test invalid payload is rejected.

    Args:
        repo: Dépôt SQLite du pipeline.
    """
    add(repo, "x", json.dumps({"victim": "Sans date"}))
    report = construire_incidents(repo)
    assert report.rejected == 1
    assert repo.lister_incidents() == []
