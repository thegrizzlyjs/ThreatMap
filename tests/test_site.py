"""Vérifications des pages éditoriales statiques."""

from html.parser import HTMLParser
from pathlib import Path

WEB = Path(__file__).resolve().parent.parent / "web"
PAGES = ("about.html", "methodologie.html", "mentions-legales.html", "droit-de-reponse.html")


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


def test_trust_pages_exist_and_legal_drafts_are_flagged() -> None:
    for page in PAGES:
        tags = parse(page).tags
        assert ("html", {"lang": "fr"}) in tags
        assert any(t == "main" for t, _ in tags)
        assert not any(tag == "script" for tag, _ in tags)
    for page in ("mentions-legales.html", "droit-de-reponse.html"):
        assert "Brouillon à valider" in (WEB / page).read_text(encoding="utf-8")
