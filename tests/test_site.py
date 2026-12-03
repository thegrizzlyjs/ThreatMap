"""Vérifications statiques du site : accessibilité de base et absence de ressource externe."""

import re
from html.parser import HTMLParser
from pathlib import Path

WEB = Path(__file__).resolve().parent.parent / "web"


class Collecteur(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))


def parse(name: str) -> Collecteur:
    parser = Collecteur()
    parser.feed((WEB / name).read_text(encoding="utf-8"))
    return parser


def test_index_has_accessible_landmarks() -> None:
    tags = parse("index.html").tags
    names = [t for t, _ in tags]
    assert ("html", {"lang": "fr"}) in tags
    for landmark in ("header", "main", "footer", "nav"):
        assert landmark in names
    assert any(t == "a" and a.get("class") == "skip-link" for t, a in tags)
    assert any(a.get("role") == "status" and a.get("aria-live") for _, a in tags)


def test_no_external_scripts_or_styles() -> None:
    for page in WEB.glob("*.html"):
        for tag, attrs in parse(page.name).tags:
            url = {"script": attrs.get("src"), "link": attrs.get("href")}.get(tag)
            assert not url or not re.match(r"^(https?:)?//", url), f"{page.name} : {url}"


def test_warning_about_claims_is_visible() -> None:
    assert "Revendiqué n'est pas confirmé" in (WEB / "index.html").read_text(encoding="utf-8")


def test_map_uses_vendored_maplibre_and_local_contours() -> None:
    map_js = (WEB / "js" / "map.js").read_text(encoding="utf-8")
    assert 'from "../vendor/maplibre-gl/maplibre-gl.mjs"' in map_js
    assert "geo/departements.geojson" in map_js
    assert 'clusterProperties: { heat_weight: ["+", ["get", "heat_weight"]] }' in map_js
    assert '"heatmap-weight": ["get", "heat_weight"]' in map_js
    assert "heat_weight: 1 / max" in map_js
    assert not re.search(r"https?://", map_js), "aucune tuile ni clé d'API tierce"
    for name in ("maplibre-gl.mjs", "maplibre-gl-shared.mjs", "maplibre-gl-worker.mjs"):
        assert (WEB / "vendor" / "maplibre-gl" / name).is_file()


def test_popup_never_injects_html() -> None:
    assert "innerHTML" not in "".join(
        p.read_text(encoding="utf-8") for p in (WEB / "js").glob("*.js")
    )


def test_filters_are_reflected_in_shareable_url() -> None:
    filters = (WEB / "js" / "filters.js").read_text(encoding="utf-8")
    for param in ('"q"', '"statut"', '"groupe"', '"dep"', '"periode"'):
        assert param in filters
    assert "history.replaceState" in filters


def test_incident_page_shows_claim_status_sources_and_warning() -> None:
    tags = parse("incident.html").tags
    ids = {a.get("id") for _, a in tags}
    assert {"i-claim", "i-status", "i-sources", "i-dates", "i-warning"} <= ids
    script = (WEB / "js" / "incident.js").read_text(encoding="utf-8")
    assert "noopener" in script and "safeUrl" in script
    assert "droit-de-reponse.html" in (WEB / "incident.html").read_text(encoding="utf-8")


def test_trust_pages_exist_and_legal_drafts_are_flagged() -> None:
    for page in (
        "about.html",
        "methodologie.html",
        "mentions-legales.html",
        "droit-de-reponse.html",
    ):
        tags = parse(page).tags
        assert ("html", {"lang": "fr"}) in tags
        assert any(t == "main" for t, _ in tags)
    for page in ("mentions-legales.html", "droit-de-reponse.html"):
        assert "Brouillon à valider" in (WEB / page).read_text(encoding="utf-8")


def test_all_internal_links_resolve() -> None:
    for page in WEB.glob("*.html"):
        for tag, attrs in parse(page.name).tags:
            href = attrs.get("href") if tag == "a" else None
            if href and not re.match(r"^(https?:|#|\./?$)", href):
                assert (WEB / href.split("?")[0]).is_file(), f"{page.name} -> {href}"
