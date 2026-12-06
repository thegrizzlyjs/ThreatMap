"""Tests d'intégration ASGI pour le tableau de bord filtré."""

import html
import json
import re
from datetime import UTC, date, datetime
from pathlib import Path
from statistics import median
from time import perf_counter
from urllib.parse import parse_qs, urlsplit

from fastapi.testclient import TestClient

from app import create_app
from pipeline.data_engine import identifiant_page
from pipeline.filter_engine import construire_options_filtres, filtrer_incidents, valider_filtres
from pipeline.modeles_export import CollectionIncidents, Statistiques

DATE_REFERENCE = date(2026, 12, 6)
HORODATAGE = datetime(2026, 12, 6, 12, tzinfo=UTC)


def _incident(
    identifiant: str,
    organisation: str,
    groupe: str,
    statut: str,
    jour: date,
    secteur: str,
    section_naf: str,
    departement: str,
    coordonnees: tuple[float, float],
) -> dict[str, object]:
    """Construit une feature conforme au contrat d'export."""
    libelles = {
        "claimed": "Revendiqué (non confirmé)",
        "confirmed": "Confirmé",
    }
    return {
        "type": "Feature",
        "id": identifiant,
        "geometry": {"type": "Point", "coordinates": list(coordonnees)},
        "properties": {
            "id": identifiant,
            "organization": organisation,
            "claimed_by": groupe,
            "claim_label": "Revendication publique",
            "threat_type": "ransomware",
            "status": statut,
            "status_label": libelles[statut],
            "first_claim_date": jour,
            "sector": secteur,
            "naf_section": section_naf,
            "siren": None,
            "commune": "Paris" if departement == "75" else "Lyon",
            "department": departement,
            "location_precision": "L2",
            "sources": [
                {
                    "name": "Source publique",
                    "type": "official",
                    "url": f"https://example.org/{identifiant}",
                    "published_at": jour,
                }
            ],
        },
    }


def _statistiques(nombre: int = 2) -> dict[str, object]:
    """Construit des statistiques minimales conformes au schéma strict."""
    return {
        "generated_at": HORODATAGE,
        "incidents_total": nombre,
        "incidents_located": nombre,
        "by_status": {"claimed": nombre - 1, "confirmed": 1},
        "by_department": {"75": nombre - 1, "69": 1},
        "by_month": {},
        "by_group": {},
        "by_sector": {"Énergie": 99, "Santé": nombre - 1},
        "departments_summary": {
            "75": {
                "index": 5.2,
                "status": "critical",
                "active_incidents_count": nombre - 1,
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


def _ecrire_exports(dossier: Path, *, volume: int = 2) -> CollectionIncidents:
    """Écrit uniquement des exports locaux validés pour les tests ASGI."""
    features = [
        _incident(
            "sante-selectionnee",
            "Hôpital public",
            "Groupe A",
            "claimed",
            DATE_REFERENCE,
            "Santé",
            "Q",
            "75",
            (2.35, 48.86),
        ),
        _incident(
            "industrie-exclue",
            "Industrie publique",
            "Groupe B",
            "confirmed",
            date(2026, 12, 5),
            "Industrie",
            "C",
            "69",
            (4.83, 45.76),
        ),
    ]
    if volume > 2:
        features.extend(
            _incident(
                f"incident-{index}",
                f"Organisation {index}",
                "Groupe A",
                "claimed",
                DATE_REFERENCE,
                "Santé",
                "Q",
                "75",
                (2.35, 48.86),
            )
            for index in range(2, volume)
        )
    collection = CollectionIncidents.model_validate(
        {
            "type": "FeatureCollection",
            "generated_at": HORODATAGE,
            "disclaimer": "Une revendication n'est pas une confirmation.",
            "attribution": [],
            "features": features,
        }
    )
    dossier.mkdir(parents=True, exist_ok=True)
    (dossier / "incidents.geojson").write_text(
        collection.model_dump_json(), encoding="utf-8"
    )
    (dossier / "stats.json").write_text(
        json.dumps(_statistiques(volume), default=str), encoding="utf-8"
    )
    return collection


def test_get_filters_resources_and_validated_incident_pages(tmp_path: Path) -> None:
    collection = _ecrire_exports(tmp_path)
    client_app = create_app(
        tmp_path,
        date_reference=lambda: DATE_REFERENCE,
    )
    with TestClient(client_app) as client:
        response = client.get(
            "/",
            params=[
                ("period", "all"),
                ("dept", "75"),
                ("sector", "sante"),
                ("group", "Groupe A"),
                ("status", "claimed"),
                ("sev", "critical"),
            ],
        )
        assert response.status_code == 200
        page = response.text
        assert "Hôpital public" in page
        assert "Industrie publique" not in page
        assert 'value="all" selected' in page
        assert 'value="75" selected' in page
        assert 'name="sector" value="sante" checked' in page
        assert 'value="Groupe A" selected' in page
        assert 'name="status" value="claimed" checked' in page
        assert 'name="sev" value="critical" checked' in page
        assert page.count('class="map-marker') == 1
        assert 'href="/">Réinitialiser</a>' in page

        invalid = client.get(
            "/",
            params={"period": "invalid", "dept": "999", "status": "untrusted"},
        )
        assert invalid.status_code == 200
        assert 'value="all" selected' in invalid.text
        assert "Hôpital public" in invalid.text
        assert "Industrie publique" in invalid.text
        assert 'name="status" value="claimed" checked' not in invalid.text

        css = client.get("/css/style.css")
        assert css.status_code == 200
        assert "text/css" in css.headers["content-type"]
        for page_path in (
            "/about.html",
            "/methodologie.html",
            "/mentions-legales.html",
            "/droit-de-reponse.html",
        ):
            assert client.get(page_path).status_code == 200

        page_id = identifiant_page(collection.features[0].properties.id)
        detail = client.get(f"/incidents/{page_id}.html")
        assert detail.status_code == 200
        assert "Hôpital public" in detail.text
        assert "claimed by Groupe A" in detail.text
        assert "[status: claimed]" in detail.text
        assert client.get("/incidents/unknown.html").status_code == 404
        assert client.get("/data/incidents.geojson").status_code == 404
        assert client.get("/geo/departements.geojson").status_code == 404
        assert client.get("/docs").status_code == 404


def test_share_url_replays_state_without_cookies_or_javascript(tmp_path: Path) -> None:
    _ecrire_exports(tmp_path)
    client_app = create_app(
        tmp_path,
        date_reference=lambda: DATE_REFERENCE,
    )
    with TestClient(client_app) as client:
        response = client.get(
            "/",
            params=[
                ("period", "7d"),
                ("dept", "75"),
                ("sector", "sante"),
                ("group", "Groupe A"),
                ("status", "claimed"),
                ("sev", "critical"),
                ("theme", "light"),
            ],
        )
        assert response.status_code == 200
        assert response.headers.get("set-cookie") is None
        assert 'data-theme="light"' in response.text
        assert 'aria-current="page">Clair</a>' in response.text
        assert "Hôpital public" in response.text
        assert "Industrie publique" not in response.text
        assert response.text.count('class="map-marker') == 1
        assert "<script" not in response.text.lower()

        share_url_match = re.search(
            r'<input class="share-url" type="text" id="share-url" '
            r'readonly value="([^"]+)"',
            response.text,
        )
        assert share_url_match is not None
        share_url = html.unescape(share_url_match.group(1))
        parsed_url = urlsplit(share_url)
        assert parsed_url.scheme == "http"
        assert parse_qs(parsed_url.query) == {
            "period": ["7d"],
            "dept": ["75"],
            "sector": ["sante"],
            "group": ["Groupe A"],
            "status": ["claimed"],
            "sev": ["critical"],
            "theme": ["light"],
        }

        replay = client.get(f"{parsed_url.path}?{parsed_url.query}")
        assert replay.status_code == 200
        assert replay.headers.get("set-cookie") is None
        assert 'data-theme="light"' in replay.text
        assert 'name="sector" value="sante" checked' in replay.text
        assert 'name="sev" value="critical" checked' in replay.text
        assert replay.text.count('class="map-marker') == 1

        dark_url_match = re.search(r'<a href="([^"]+)"[^>]*>Sombre</a>', response.text)
        assert dark_url_match is not None
        dark_query = parse_qs(urlsplit(html.unescape(dark_url_match.group(1))).query)
        assert dark_query == {**parse_qs(parsed_url.query), "theme": ["dark"]}

        css = client.get("/css/style.css")
        assert css.status_code == 200
        assert css.headers.get("set-cookie") is None
        assert "@page { size: A4 portrait;" in css.text
        assert "@media print" in css.text


def test_filter_and_full_response_meet_targets_for_2000_incidents(tmp_path: Path) -> None:
    collection = _ecrire_exports(tmp_path, volume=2000)
    stats = Statistiques.model_validate(_statistiques(2000))
    options = construire_options_filtres(collection.features, stats)
    filtres = valider_filtres(
        options,
        period="all",
        departments=("75",),
        sectors=("sante",),
        statuses=("claimed",),
    )

    debut_filtre = perf_counter()
    selection = filtrer_incidents(
        collection.features, filtres, stats, DATE_REFERENCE
    )
    duree_filtre = perf_counter() - debut_filtre
    assert len(selection) == 1999
    assert duree_filtre < 0.03

    client_app = create_app(
        tmp_path,
        date_reference=lambda: DATE_REFERENCE,
    )
    with TestClient(client_app) as client:
        params = [
            ("period", "all"),
            ("dept", "75"),
            ("sector", "sante"),
            ("status", "claimed"),
        ]
        assert client.get("/", params=params).status_code == 200
        durees: list[float] = []
        for _ in range(3):
            debut_requete = perf_counter()
            response = client.get("/", params=params)
            durees.append(perf_counter() - debut_requete)
            assert response.status_code == 200
            assert response.text.count('class="map-marker') == 1999
    assert median(durees) < 0.04
