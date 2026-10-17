"""Vérifications statiques du site : accessibilité de base et absence de ressource externe."""

import re
from html.parser import HTMLParser
from pathlib import Path

WEB = Path(__file__).resolve().parent.parent / "web"


class Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))


def parse(name: str) -> Collector:
    parser = Collector()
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
