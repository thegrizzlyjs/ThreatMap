import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import pytest
from pydantic import ValidationError

from pipeline.collecteurs.cert_fr import analyser_flux, vers_avis_securite
from pipeline.enrichissement.entreprises import CandidatEntreprise
from pipeline.enrichissement.geocodage import LocalisationCommune
from pipeline.enrichissement.resoluteur import Resolution
from pipeline.exportation import construire_exports, ecrire_exports, schemas_export, valider_exports
from pipeline.incidents import construire_incidents
from pipeline.stockage import Depot, ouvrir_depot

FIXTURES = Path(__file__).parent / "fixtures"
SCHEMA_DIR = Path(__file__).resolve().parent.parent / "schemas"
NOW = datetime(2026, 10, 17, 12, tzinfo=UTC)


class FakeResolver:
    """Fournit le type FakeResolver utilisé par les tests."""

    def resoudre(self, victim_name: str, domain: str | None) -> Resolution | None:
        """Retourne le résultat de résolution configuré pour le test."""
        if victim_name != "Exemple Industrie":
            return None
        candidate = CandidatEntreprise(
            "123456789", "EXEMPLE INDUSTRIE", None, "25.62B", "C", "69123", "LYON", "69"
        )
        return Resolution(
            candidate, "nom_exact", 0.9, LocalisationCommune("69123", "Lyon", 45.758, 4.8357)
        )


def claim(victim: str, day: str) -> str:
    """Construit une revendication fictive pour le test."""
    return json.dumps(
        {
            "victim": victim,
            "group": "groupe-a",
            "attackdate": f"{day}T10:00:00Z",
            "country": "FR",
            "permalink": f"https://www.ransomware.live/id/{victim}",
            "screenshot": "https://exemple.invalid/capture.png",
        }
    )


@pytest.fixture
def repo() -> Depot:
    """Fournit un dépôt isolé pour les tests."""
    repo = ouvrir_depot(":memory:")
    for victim, day in (("Exemple Industrie", "2026-10-05"), ("Inconnue", "2026-09-30")):
        repo.inserer_element_brut(
            source="ransomware.live", external_id=victim, payload=claim(victim, day)
        )
    construire_incidents(repo, FakeResolver())  # type: ignore[arg-type]
    for payload in analyser_flux((FIXTURES / "cert_fr" / "alerte_feed.xml").read_bytes(), "alerte"):
        advisory = vers_avis_securite(payload)
        assert advisory is not None
        repo.enregistrer_avis(advisory)
    return repo


def test_exports_are_valid_and_cautious(repo: Depot, tmp_path: Path) -> None:
    """Vérifie le comportement attendu par le test exports are valid and cautious."""
    ecrire_exports(repo, tmp_path, NOW)
    contours = json.loads((tmp_path / "departements.geojson").read_text())
    assert len(contours["features"]) == 109
    geo = json.loads((tmp_path / "incidents.geojson").read_text())
    assert geo["type"] == "FeatureCollection" and len(geo["features"]) == 2
    located = [f for f in geo["features"] if f["geometry"]]
    assert len(located) == 1
    assert located[0]["geometry"]["coordinates"] == [4.8357, 45.758]
    props = located[0]["properties"]
    assert props["status"] == "claimed"
    assert props["naf_section"] == "C"
    assert props["claim_label"] == "claimed by groupe-a — Revendiqué (non confirmé)"
    assert props["status_label"] == "Revendiqué (non confirmé)"
    assert props["location_precision"] == "L2" and props["commune"] == "Lyon"
    unlocated = [f for f in geo["features"] if not f["geometry"]][0]["properties"]
    assert unlocated["commune"] is None and unlocated["location_precision"] is None
    assert "capture" not in (tmp_path / "incidents.geojson").read_text()
    stats = json.loads((tmp_path / "stats.json").read_text())
    assert stats["incidents_total"] == 2 and stats["incidents_located"] == 1
    assert stats["by_month"] == {"2026-09": 1, "2026-10": 1}
    assert "69" in stats["departments_summary"]
    assert stats["top_threat_actors"][0]["actor"] == "claimed by groupe-a [status: claimed]"
    assert stats["critical_alerts"] == []
    feed = json.loads((tmp_path / "feed.json").read_text())
    assert len(feed["advisories"]) == 2 and "pas une preuve" in geo["disclaimer"]


def test_invalid_export_fails_validation(repo: Depot, tmp_path: Path) -> None:
    """Vérifie le comportement attendu par le test invalid export fails validation."""
    ecrire_exports(repo, tmp_path)
    geo = json.loads((tmp_path / "incidents.geojson").read_text())
    geo["features"][0]["properties"]["status"] = "certain"
    (tmp_path / "incidents.geojson").write_text(json.dumps(geo))
    with pytest.raises(ValidationError):
        valider_exports(tmp_path)


def test_unknown_field_is_rejected(repo: Depot, tmp_path: Path) -> None:
    """Vérifie le comportement attendu par le test unknown field is rejected."""
    ecrire_exports(repo, tmp_path)
    stats = json.loads((tmp_path / "stats.json").read_text())
    stats["raw_payload"] = "interdit"
    (tmp_path / "stats.json").write_text(json.dumps(stats))
    with pytest.raises(ValidationError):
        valider_exports(tmp_path)


@pytest.mark.parametrize(
    ("precision", "department", "latitude", "longitude"),
    [("L1", "75", 48.8, 2.3), ("L3", "75", None, None), ("L4", None, 46.603354, 1.888334)],
)
def test_export_limite_les_points_aux_centroides_communaux(
    repo: Depot,
    tmp_path: Path,
    precision: Literal["L1", "L3", "L4"],
    department: str | None,
    latitude: float | None,
    longitude: float | None,
) -> None:
    """Vérifie le comportement attendu par le scénario."""
    repo.enregistrer_organisation(
        name="EXEMPLE INDUSTRIE",
        normalized_name="exemple industrie",
        siren="123456789",
        department_code=department,
        latitude=latitude,
        longitude=longitude,
        location_precision=precision,
    )
    ecrire_exports(repo, tmp_path)
    geo = json.loads((tmp_path / "incidents.geojson").read_text())
    feature = next(
        feature
        for feature in geo["features"]
        if feature["properties"]["organization"] == "EXEMPLE INDUSTRIE"
    )

    assert feature["geometry"] is None
    assert feature["properties"]["location_precision"] == precision
    assert feature["properties"]["department"] == department


def test_exports_are_deterministic(repo: Depot) -> None:
    """Vérifie le comportement attendu par le test exports are deterministic."""
    assert construire_exports(repo, NOW) == construire_exports(repo, NOW)


def test_committed_schemas_are_up_to_date() -> None:
    """Vérifie le comportement attendu par le test committed schemas are up to date."""
    for name, content in schemas_export().items():
        assert (SCHEMA_DIR / name).read_text(encoding="utf-8") == content, (
            f"{name} obsolète : lancer `uv run python -m pipeline export --schemas_export`"
        )


def test_chronologie_ignore_les_features_invalides_sans_tronquer(repo: Depot) -> None:
    """Des features invalides en tête ne tronquent pas les incidents valides."""
    from pipeline.data_engine import LIMITE_CHRONOLOGIE, _incidents_flux

    valides = json.loads(construire_exports(repo, NOW)["incidents.geojson"])["features"]
    invalides = [{"properties": {"id": "x"}}] * LIMITE_CHRONOLOGIE
    assert len(_incidents_flux(invalides + valides, None)) == len(valides)


@pytest.mark.parametrize("genre", ["siren", "organization", "incident"])
def test_registre_filtre_tous_les_exports(
    repo: Depot, tmp_path: Path, genre: Literal["siren", "organization", "incident"]
) -> None:
    """Écarte les entités exclues de la carte, des agrégats et du journal."""
    from uuid import uuid4

    from pipeline.registre import ajouter, ecrire
    from pipeline.securite import SecuriteDonnees
    from pipeline.stockage.registre import importer, signer

    cible = next(i for i in repo.lister_incidents() if i.victim_name == "Exemple Industrie")
    identifiant = {
        "siren": "123 456 789",
        "organization": "EXEMPLE Industrie SAS",
        "incident": cible.id,
    }[genre]
    cle = SecuriteDonnees(uuid4().bytes)
    repo.securite = cle
    registre = ajouter(signer((), cle), cle, genre, identifiant, "right_of_reply", None)
    fichier = tmp_path / "registre.json"
    ecrire(fichier, registre, cle)
    importer(fichier, repo)
    ecrire_exports(repo, tmp_path / "public", NOW)
    valider_exports(tmp_path / "public")
    for chemin in (tmp_path / "public").iterdir():
        texte = chemin.read_text()
        assert cible.id not in texte
        assert "EXEMPLE INDUSTRIE" not in texte
        assert registre.rules[0].fingerprint not in texte
    stats = json.loads((tmp_path / "public/stats.json").read_text())
    assert stats["incidents_total"] == 1
    assert stats["incidents_located"] == 0
