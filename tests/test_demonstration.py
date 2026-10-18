from pathlib import Path

from pipeline.demonstration import ecrire_demonstration
from pipeline.exportation import valider_exports


def test_demo_exports_are_valid_and_fictional(tmp_path: Path) -> None:
    ecrire_demonstration(tmp_path, count=50)
    valider_exports(tmp_path)
    content = (tmp_path / "incidents.geojson").read_text(encoding="utf-8")
    assert "Organisation fictive" in content and "demo.invalid" in content
    assert (tmp_path / "DEMO").is_file()
