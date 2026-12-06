"""Tests de génération statique des pages ThreatMap."""

import json
import re
from datetime import UTC, date, datetime
from html.parser import HTMLParser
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
    (data_dir / "incidents.geojson").write_text(collection.model_dump_json(), encoding="utf-8")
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
    events_page = (site_dir / "evenements.html").read_text(encoding="utf-8")
    incident_path = next(path for path in written if path.parent.name == "incidents")
    detail = incident_path.read_text(encoding="utf-8")

    assert (site_dir / "evenements.html") in written
    assert "script-src 'none'" in home
    assert "<script" not in home.lower()
    assert 'id="theme-override-light"' in home
    assert 'id="app-viewport"' in home
    assert '<header class="soc-header" role="banner">' in home
    assert "SYS_STATUS: <strong>NOMINAL</strong>" in home
    assert '<span class="status-indicator live"' in home
    assert '<footer class="site-footer"' in home or '<footer class="site-footer">' in home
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
    assert 'id="theme-override-light"' in detail
    assert 'id="app-viewport"' in detail
    assert '<footer class="site-footer"' in detail or '<footer class="site-footer">' in detail
    assert "https://example.org/report" in detail
    assert not re.search(r"<script[^>]+src=['\"]https?://", home)
    assert not re.search(r"<link[^>]+href=['\"]https?://", home)

    class _Html5Validator(HTMLParser):
        VOID_TAGS = frozenset(
            {
                "area",
                "base",
                "br",
                "col",
                "embed",
                "hr",
                "img",
                "input",
                "link",
                "meta",
                "param",
                "source",
                "track",
                "wbr",
            }
        )

        def __init__(self) -> None:
            super().__init__()
            self.script_tags = 0
            self.inline_handlers: list[str] = []
            self.tag_stack: list[str] = []
            self.seen_ids: set[str] = set()
            self.duplicate_ids: list[str] = []
            self.nested_links = False
            self.in_soc_nav = False
            self.soc_nav_links: list[dict[str, str | None]] = []
            self.status_timestamps: list[str] = []

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            tag_l = tag.lower()
            attr_map = dict(attrs)
            if tag_l == "script":
                self.script_tags += 1
            for attr, _ in attrs:
                if attr.lower().startswith("on"):
                    self.inline_handlers.append(f"{tag_l}.{attr}")
            elem_id = attr_map.get("id")
            if elem_id:
                if elem_id in self.seen_ids:
                    self.duplicate_ids.append(elem_id)
                self.seen_ids.add(elem_id)
            if tag_l == "a" and "a" in self.tag_stack:
                self.nested_links = True
            if tag_l == "nav" and "soc-nav" in (attr_map.get("class") or "").split():
                self.in_soc_nav = True
            if self.in_soc_nav and tag_l == "a":
                self.soc_nav_links.append(attr_map)
            if tag_l == "time" and "status-timestamp" in (attr_map.get("class") or "").split():
                self.status_timestamps.append(attr_map.get("datetime") or "")
            if tag_l not in self.VOID_TAGS:
                self.tag_stack.append(tag_l)

        def handle_endtag(self, tag: str) -> None:
            tag_l = tag.lower()
            if tag_l in self.VOID_TAGS:
                return
            assert self.tag_stack and self.tag_stack[-1] == tag_l, (
                f"Balise HTML5 déséquilibrée : fermeture </{tag_l}>, pile={self.tag_stack[-5:]}"
            )
            self.tag_stack.pop()
            if tag_l == "nav" and self.in_soc_nav:
                self.in_soc_nav = False

    expected_nav = [
        (home, "index.html", "evenements.html", "index.html"),
        (events_page, "index.html", "evenements.html", "evenements.html"),
        (detail, "../index.html", "../evenements.html", None),
    ]
    for document, expected_map, expected_events, expected_active in expected_nav:
        validator = _Html5Validator()
        validator.feed(document)
        validator.close()
        assert validator.script_tags == 0
        assert validator.inline_handlers == []
        assert validator.tag_stack == []
        assert validator.duplicate_ids == []
        assert not validator.nested_links
        assert len(validator.soc_nav_links) == 2
        assert [link.get("href") for link in validator.soc_nav_links] == [
            expected_map,
            expected_events,
        ]
        active_links = [
            link for link in validator.soc_nav_links if link.get("aria-current") == "page"
        ]
        if expected_active is None:
            assert active_links == []
        else:
            assert len(active_links) == 1
            assert active_links[0].get("href") == expected_active
            assert "active" in (active_links[0].get("class") or "").split()
        assert len(validator.status_timestamps) == 1
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", validator.status_timestamps[0])
        datetime.fromisoformat(validator.status_timestamps[0])

    assert "script-src 'none'" in events_page
    assert '<form class="filter-form" method="get" action="/evenements.html"' in events_page
    assert "claimed by Example Group [status: claimed]" in events_page

    empty_data = collection.model_dump(mode="json")
    empty_data["features"] = []
    empty_collection = CollectionIncidents.model_validate(empty_data)
    (data_dir / "incidents.geojson").write_text(
        empty_collection.model_dump_json(), encoding="utf-8"
    )
    ecrire_site(data_dir, site_dir)
    assert not incident_path.exists()


def test_filtered_dashboard_keeps_map_kpis_timeline_and_form_in_sync() -> None:
    """Vérifie la cohérence entre carte, indicateurs, chronologie et formulaire."""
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
        (RACINE_PROJET / "web" / "geo" / "departements.geojson").read_text(encoding="utf-8")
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
    assert [(item.label, item.count) for item in contexte["tableau"].top_sectors] == [("Santé", 1)]
    assert [event.title for event in contexte["tableau"].events if event.kind == "incident"] == [
        "Hôpital public"
    ]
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


def _luminance_relative(hex_color: str) -> float:
    """Calcule la luminance relative WCAG 2.1 d'une couleur hexadécimale."""
    brut = hex_color.lstrip("#")
    canaux = [int(brut[i : i + 2], 16) / 255.0 for i in (0, 2, 4)]
    lineaires = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in canaux]
    return 0.2126 * lineaires[0] + 0.7152 * lineaires[1] + 0.0722 * lineaires[2]


def _ratio_contraste(couleur_a: str, couleur_b: str) -> float:
    """Calcule le ratio de contraste WCAG 2.1 entre deux couleurs."""
    lum_a = _luminance_relative(couleur_a)
    lum_b = _luminance_relative(couleur_b)
    claire, sombre = max(lum_a, lum_b), min(lum_a, lum_b)
    return (claire + 0.05) / (sombre + 0.05)


def test_soc_stylesheet_tokens_layout_and_wcag_aa_contrasts() -> None:
    """Vérifie les jetons SOC 6.1, le layout 100dvh, le thème pur CSS et WCAG 2.1 AA."""
    css = (RACINE_PROJET / "web" / "css" / "style.css").read_text(encoding="utf-8")

    for jeton_attendu in (
        "--color-bg-base: #05070b;",
        "--color-bg-surface: #0b0f17;",
        "--color-bg-elevated: #111827;",
        "--layout-header-height: 48px;",
        "--layout-footer-height: 84px;",
        "--font-mono:",
        "--font-sans:",
        "height: 100dvh;",
        "overflow: hidden;",
        "@media (prefers-color-scheme: light)",
        "body:has(#theme-override-light:checked)",
        "@media (prefers-reduced-motion: reduce)",
        ".soc-header {",
        ".soc-nav-item.active {",
        ".status-indicator.live {",
        "@keyframes pulse-dot {",
    ):
        assert jeton_attendu in css

    bloc_sombre = re.search(r":root\s*\{([^}]+)\}", css)
    bloc_clair = re.search(r"body:has\(#theme-override-light:checked\)[^{]*\{([^}]+)\}", css)
    assert bloc_sombre is not None
    assert bloc_clair is not None

    tokens_sombre = dict(
        re.findall(r"(--[a-z0-9-]+)\s*:\s*(#[0-9a-fA-F]{6})\s*;", bloc_sombre.group(1))
    )
    tokens_clair = dict(
        re.findall(r"(--[a-z0-9-]+)\s*:\s*(#[0-9a-fA-F]{6})\s*;", bloc_clair.group(1))
    )

    fonds = ("--color-bg-base", "--color-bg-surface", "--color-bg-elevated")
    premiers_plans = (
        "--color-text-primary",
        "--color-text-secondary",
        "--color-text-muted",
        "--color-hud-cyan",
        "--color-threat-critical",
        "--color-threat-high",
        "--color-threat-medium",
        "--color-threat-info",
        "--color-status-claimed",
        "--color-status-corroborated",
        "--color-status-confirmed",
        "--color-status-denied",
        "--color-status-nominal",
    )

    for nom_theme, tokens in (("sombre", tokens_sombre), ("clair", tokens_clair)):
        for fond in fonds:
            for premier_plan in premiers_plans:
                ratio = _ratio_contraste(tokens[premier_plan], tokens[fond])
                assert ratio >= 4.5, f"{nom_theme}: {premier_plan} sur {fond} = {ratio:.2f}"
        ratio_avertissement = _ratio_contraste(
            tokens["--color-warning-text"], tokens["--color-warning-bg"]
        )
        assert ratio_avertissement >= 4.5, f"{nom_theme}: avertissement = {ratio_avertissement:.2f}"
