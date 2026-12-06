"""Tests de génération statique des pages ThreatMap."""

import json
import re
from datetime import UTC, date, datetime
from pathlib import Path

from pipeline.filter_engine import FiltresValides
from pipeline.modeles_export import CollectionIncidents, Statistiques
from pipeline.rendu_web import (
    RACINE_PROJET,
    _environnement,
    _generer_carte_svg,
    _resumer_departements,
    ecrire_site,
    preparer_contexte_accueil,
)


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
    (data_dir / "stats.json").write_text(
        json.dumps(
            {
                "generated_at": "2026-12-01T00:00:00Z",
                "incidents_total": 1,
                "incidents_located": 1,
                "by_status": {"claimed": 1},
                "by_department": {"75": 1},
                "by_month": {},
                "by_group": {},
                "by_sector": {},
                "departments_summary": {
                    "75": {
                        "index": 5.5,
                        "status": "critical",
                        "active_incidents_count": 1,
                        "trend_percentage": 12.5,
                        "anomaly_score": 3.0,
                        "anomaly_detected": True,
                    }
                },
                "top_threat_actors": [],
                "critical_alerts": [],
                "vulnerabilities_total": 0,
                "advisories_total": 0,
                "sources": [],
            }
        ),
        encoding="utf-8",
    )
    (data_dir / "DEMO").write_text("fictif", encoding="utf-8")

    written = ecrire_site(data_dir, site_dir)
    home = (site_dir / "index.html").read_text(encoding="utf-8")
    incident_path = next(path for path in written if path.parent.name == "incidents")
    detail = incident_path.read_text(encoding="utf-8")

    assert 'script-src \'none\'' in home
    assert "<script" not in home.lower()
    assert '<header class="hud-kpi kpi-grid"' in home
    assert "Signalements actifs · 7 jours" in home
    assert 'class="timeline-feed"' in home
    assert "claimed by Example Group [status: claimed]" in home
    assert '<svg class="map-svg"' in home
    assert 'class="map-marker status-claimed"' in home
    assert 'href="?dept=75#department-75"' in home
    assert 'data-severity="critical"' in home
    assert 'id="department-75"' in home
    assert "indice de tension Bloc 3" in home
    assert "incidents actifs : 1" in home
    assert 'class="hud-kpi kpi-grid"' in home
    assert "Signalements actifs · 7 jours" in home
    assert 'class="timeline-feed"' in home
    assert "claimed by Example Group [status: claimed]" in home
    assert '<form class="filter-form" method="get" action="/"' in home
    assert 'name="status" value="claimed"' in home
    assert 'href="/">Réinitialiser</a>' in home
    assert "appliqués côté serveur" in home
    assert "pas une fenêtre exacte de 24 heures" in home
    assert 'data-code="971"' in home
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


def test_filtered_dashboard_keeps_map_kpis_timeline_and_form_in_sync() -> None:
    generated_at = datetime(2026, 12, 6, 12, tzinfo=UTC)
    collection = CollectionIncidents.model_validate(
        {
            "type": "FeatureCollection",
            "generated_at": generated_at,
            "disclaimer": "Une revendication n'est pas une confirmation.",
            "attribution": [],
            "features": [
                {
                    "type": "Feature",
                    "id": "sante-selectionnee",
                    "geometry": {"type": "Point", "coordinates": [2.35, 48.86]},
                    "properties": {
                        "id": "sante-selectionnee",
                        "organization": "Hôpital public",
                        "claimed_by": "Groupe A",
                        "claim_label": "Revendication publique",
                        "threat_type": "ransomware",
                        "status": "claimed",
                        "status_label": "Revendiqué (non confirmé)",
                        "first_claim_date": date(2026, 12, 6),
                        "sector": "Santé",
                        "naf_section": "Q",
                        "siren": None,
                        "commune": "Paris",
                        "department": "75",
                        "location_precision": "L2",
                        "sources": [
                            {
                                "name": "Source publique",
                                "type": "official",
                                "url": "https://example.org/hopital",
                                "published_at": date(2026, 12, 6),
                            }
                        ],
                    },
                },
                {
                    "type": "Feature",
                    "id": "industrie-exclue",
                    "geometry": {"type": "Point", "coordinates": [4.83, 45.76]},
                    "properties": {
                        "id": "industrie-exclue",
                        "organization": "Industrie publique",
                        "claimed_by": "Groupe B",
                        "claim_label": "Revendication publique",
                        "threat_type": "ransomware",
                        "status": "confirmed",
                        "status_label": "Confirmé",
                        "first_claim_date": date(2026, 12, 5),
                        "sector": "Industrie",
                        "naf_section": "C",
                        "siren": None,
                        "commune": "Lyon",
                        "department": "69",
                        "location_precision": "L2",
                        "sources": [
                            {
                                "name": "Source publique",
                                "type": "official",
                                "url": "https://example.org/industrie",
                                "published_at": date(2026, 12, 5),
                            }
                        ],
                    },
                },
            ],
        }
    )
    stats = Statistiques.model_validate(
        {
            "generated_at": generated_at,
            "incidents_total": 2,
            "incidents_located": 2,
            "by_status": {"claimed": 1, "confirmed": 1},
            "by_department": {"75": 1, "69": 1},
            "by_month": {},
            "by_group": {},
            "by_sector": {"Énergie": 99, "Santé": 2},
            "departments_summary": {
                "75": {
                    "index": 5.2,
                    "status": "critical",
                    "active_incidents_count": 1,
                    "trend_percentage": 0,
                    "anomaly_score": 0,
                    "anomaly_detected": False,
                },
                "69": {
                    "index": 1.2,
                    "status": "normal",
                    "active_incidents_count": 1,
                    "trend_percentage": 0,
                    "anomaly_score": 0,
                    "anomaly_detected": False,
                },
            },
            "top_threat_actors": [],
            "critical_alerts": [],
            "vulnerabilities_total": 0,
            "advisories_total": 0,
            "sources": [],
        }
    )
    limites = json.loads(
        (RACINE_PROJET / "web" / "geo" / "departements.geojson").read_text(
            encoding="utf-8"
        )
    )
    filters = FiltresValides(
        period="7d",
        departments=("75",),
        sectors=("sante",),
        groups=("Groupe A",),
        statuses=("claimed",),
        severities=("critical",),
    )

    contexte = preparer_contexte_accueil(
        collection,
        stats,
        None,
        limites,
        incidents_selectionnes=(collection.features[0],),
        filtres=filters,
    )
    rendu = _environnement().get_template("accueil.html.j2").render(**contexte)

    assert contexte["total"] == 1
    assert contexte["localises"] == 1
    assert contexte["tableau"].active_incidents == 1
    assert [(item.label, item.count) for item in contexte["tableau"].top_sectors] == [
        ("Santé", 1)
    ]
    assert [
        event.title for event in contexte["tableau"].events if event.kind == "incident"
    ] == ["Hôpital public"]
    assert contexte["map_svg"].count('class="map-marker') == 1
    assert "sante-selectionnee" not in contexte["map_svg"]
    assert "industrie-exclue" not in contexte["map_svg"]
    assert 'value="7d" selected' in rendu
    assert 'value="75" selected' in rendu
    assert 'name="sector" value="sante" checked' in rendu
    assert 'value="Groupe A" selected' in rendu
    assert 'name="status" value="claimed" checked' in rendu
    assert 'name="sev" value="critical" checked' in rendu


def test_svg_map_links_and_colors_all_departments() -> None:
    """La carte rend tous les territoires et reprend la synthèse Bloc 3."""
    geojson_path = RACINE_PROJET / "web" / "geo" / "departements.geojson"
    limites = json.loads(geojson_path.read_text(encoding="utf-8"))
    synthese = {
        "75": {
            "index": 5.5,
            "status": "critical",
            "active_incidents_count": 4,
            "trend_percentage": 12.5,
            "anomaly_score": 3.0,
            "anomaly_detected": True,
        }
    }

    departements = _resumer_departements(limites, synthese, {"75": 9})
    feature_outremer = {
        "type": "Feature",
        "id": "map-inc-1",
        "geometry": {"type": "Point", "coordinates": [-61.55, 16.25]},
        "properties": {
            "id": "map-inc-1",
            "organization": "Organisation de test",
            "claimed_by": "Groupe de test",
            "status": "claimed",
            "department": "971",
        },
    }
    svg = _generer_carte_svg(limites, [feature_outremer], departements)

    assert svg.count('class="department-link') == len(limites["features"])
    assert 'href="?dept=75#department-75"' in svg
    assert 'data-severity="critical"' in svg
    assert 'data-index="5.5"' in svg
    assert 'data-active-count="4"' in svg
    assert 'data-code="971"' in svg
    assert "Guadeloupe" in svg
    assert 'data-code="984"' in svg
    assert 'class="map-marker status-claimed"' in svg
    assert 'class="department-shape severity-unknown"' in svg
