import json
from pathlib import Path

import pytest

from pipeline.demonstration import (
    ecrire_demonstration,
    exports_demonstration,
    peupler_depot_demo,
)
from pipeline.exportation import construire_exports, valider_exports
from pipeline.stockage import ouvrir_depot


def test_demo_exports_are_valid_and_fictional(tmp_path: Path) -> None:
    """Vérifie le comportement attendu par le test demo exports are valid and fictional."""
    ecrire_demonstration(tmp_path, count=50)
    valider_exports(tmp_path)
    content = (tmp_path / "incidents.geojson").read_text(encoding="utf-8")
    assert "Organisation fictive" in content and "demo.invalid" in content
    assert (tmp_path / "DEMO").is_file()


def test_demo_generation_uses_reproducible_seed_42() -> None:
    """Vérifie le comportement attendu par le test demo generation uses reproducible seed 42."""
    default = exports_demonstration(count=20)
    explicit = exports_demonstration(count=20, seed=42)
    different = exports_demonstration(count=20, seed=43)

    assert default == explicit
    assert default != different


def test_demo_populates_database_and_exports_deterministic_dataset() -> None:
    """Vérifie le comportement attendu par le scénario."""
    repo = ouvrir_depot(":memory:")

    counts = peupler_depot_demo(repo)
    exports = construire_exports(repo)
    feed = json.loads(exports["feed.json"])
    stats = json.loads(exports["stats.json"])

    assert counts == (20, 30, 15)
    assert len(repo.lister_incidents()) == 20
    assert len(repo.lister_vulnerabilites()) == 30
    assert len(repo.lister_avis()) == 15
    assert stats["incidents_total"] == 20
    assert stats["incidents_located"] > 0
    assert stats["vulnerabilities_total"] == 30
    assert stats["advisories_total"] == 15
    assert set(stats["by_sector"]) == {
        "Santé",
        "Collectivités locales",
        "Services publics",
        "Industrie",
    }
    assert all(
        incident["claim_label"].startswith("claimed by ")
        and "claimed" in incident["claim_label"]
        for incident in feed["incidents"]
    )
    assert all(
        vulnerability["source_name"].startswith("Démonstration")
        for vulnerability in feed["vulnerabilities"]
    )


def test_demo_cli_exports_sqlite_dataset_without_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vérifie le comportement attendu par le scénario."""
    from pipeline import lanceur

    monkeypatch.setenv("CYBERCARTE_EXPORT_DIR", str(tmp_path))
    monkeypatch.setattr(lanceur, "configurer_journalisation", lambda: None)

    assert lanceur.principal(["--demo"]) == 0

    feed = json.loads((tmp_path / "feed.json").read_text(encoding="utf-8"))
    stats = json.loads((tmp_path / "stats.json").read_text(encoding="utf-8"))
    assert len(feed["incidents"]) == 20
    assert len(feed["vulnerabilities"]) == 30
    assert len(feed["advisories"]) == 15
    assert stats["incidents_total"] == 20
    assert stats["vulnerabilities_total"] == 30
    assert stats["advisories_total"] == 15
    assert (tmp_path / "DEMO").is_file()
