from pathlib import Path

from pipeline.demo import write_demo
from pipeline.export import validate_exports


def test_demo_exports_are_valid_and_fictional(tmp_path: Path) -> None:
    write_demo(tmp_path, count=50)
    validate_exports(tmp_path)
    content = (tmp_path / "incidents.geojson").read_text(encoding="utf-8")
    assert "Organisation fictive" in content and "demo.invalid" in content
    assert (tmp_path / "DEMO").is_file()
