"""Tests de génération statique des pages ThreatMap."""

import re
from datetime import UTC, date, datetime
from pathlib import Path

from pipeline.modeles_export import CollectionIncidents
from pipeline.rendu_web import ecrire_site


def test_site_is_local_and_escapes_collected_content(tmp_path: Path) -> None:
    """Vérifie le comportement attendu par le test site is local and escapes collected content."""
    data_dir = tmp_path / "data"
    site_dir = tmp_path / "site"
    data_dir.mkdir()
    collection = CollectionIncidents.model_validate(
        {
            "type": "FeatureCollection",
            "generated_at": datetime.now(UTC),
            "disclaimer": "Une revendication n'est pas une confirmation.",
            "attribution": [],
            "features": [
                {
                    "type": "Feature",
                    "id": "test-inc-1",
                    "geometry": {"type": "Point", "coordinates": [2.35, 48.86]},
                    "properties": {
                        "id": "test-inc-1",
                        "organization": "<img src=x onerror=alert(1)>",
                        "claimed_by": "Example Group",
                        "claim_label": "revendication",
                        "threat_type": "ransomware",
                        "status": "claimed",
                        "status_label": "Revendiqué (non confirmé)",
                        "first_claim_date": date(2026, 12, 1),
                        "sector": None,
                        "naf_section": None,
                        "siren": None,
                        "commune": "Paris",
                        "department": "75",
                        "location_precision": "L2",
                        "sources": [
                            {
                                "name": "Public source",
                                "type": "official",
                                "url": "https://example.org/report",
                                "published_at": date(2026, 12, 1),
                            }
                        ],
                    },
                }
            ],
        }
    )
    (data_dir / "incidents.geojson").write_text(
        collection.model_dump_json(), encoding="utf-8"
    )
    (data_dir / "DEMO").write_text("fictif", encoding="utf-8")

    written = ecrire_site(data_dir, site_dir)
    home = (site_dir / "index.html").read_text(encoding="utf-8")
    incident_path = next(path for path in written if path.parent.name == "incidents")
    detail = incident_path.read_text(encoding="utf-8")

    assert 'script-src \'none\'' in home
    assert "<script" not in home.lower()
    assert '<svg class="map-svg"' in home
    assert 'class="map-marker status-claimed"' in home
    assert not (site_dir / "vendor/leaflet/leaflet.js").exists()
    assert 'href="https://www.ransomware.live/">Ransomware.live</a>' in home
    assert 'href="https://www.cert.ssi.gouv.fr/">CERT-FR (ANSSI)</a>' in home
    assert "https://cdn." not in home
    assert "Données de démonstration" in home
    assert "claimed by Example Group [status: claimed]" in home
    assert "&lt;img" in home
    assert "<img src=x onerror=alert(1)>" not in home
    assert re.search(r"claimed by Example Group\s+\[status: claimed\]", detail)
    assert "<script" not in detail.lower()
    assert "https://example.org/report" in detail
    assert not re.search(r"<script[^>]+src=['\"]https?://", home)
    assert not re.search(r"<link[^>]+href=['\"]https?://", home)

    empty_data = collection.model_dump(mode="json")
    empty_data["features"] = []
    empty_collection = CollectionIncidents.model_validate(empty_data)
    (data_dir / "incidents.geojson").write_text(
        empty_collection.model_dump_json(), encoding="utf-8"
    )
    ecrire_site(data_dir, site_dir)
    assert not incident_path.exists()
