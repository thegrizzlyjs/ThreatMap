"""Serveur HTTP pour le tableau de bord ThreatMap."""

import json
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from fastapi import FastAPI, Query, Request
from fastapi.responses import FileResponse, HTMLResponse
from jinja2 import Template
from pydantic import ValidationError

from pipeline.data_engine import identifiant_page
from pipeline.filter_engine import (
    FiltresValides,
    OptionsFiltres,
    construire_options_filtres,
    filtrer_incidents,
    valider_filtres,
)
from pipeline.modeles_export import CollectionIncidents, Flux, Statistiques
from pipeline.rendu_web import (
    RACINE_PROJET,
    _environnement,
    _horodatages_build,
    preparer_contexte_accueil,
)

DOSSIER_WEB = RACINE_PROJET / "web"
DOSSIER_DONNEES = DOSSIER_WEB / "data"
CHEMIN_LIMITES = DOSSIER_WEB / "geo" / "departements.geojson"
CHEMIN_CSS = DOSSIER_WEB / "css" / "style.css"
FUSEAU_REFERENCE = ZoneInfo("Europe/Paris")
CSP_HEADER = (
    "default-src 'self'; style-src 'self'; script-src 'none'; "
    "img-src 'self' data:; connect-src 'none'"
)


def _reponse_html(contenu: str, *, status_code: int = 200) -> HTMLResponse:
    """Construit une réponse HTML assortie de l'en-tête CSP strict."""
    return HTMLResponse(
        content=contenu,
        status_code=status_code,
        headers={"Content-Security-Policy": CSP_HEADER},
    )


def date_du_jour_paris() -> date:
    """Retourne la date civile courante à Paris, indépendamment du fuseau du serveur."""
    return datetime.now(FUSEAU_REFERENCE).date()


@dataclass(frozen=True, slots=True)
class DonneesTableau:
    """Exports validés chargés une fois au démarrage du serveur."""

    collection: CollectionIncidents
    statistiques: Statistiques | None
    flux: Flux | None
    limites: dict[str, Any]
    demonstration: bool


def _charger_statistiques(chemin: Path) -> Statistiques | None:
    """Charge les statistiques si elles existent et respectent leur contrat."""
    try:
        return Statistiques.model_validate_json(chemin.read_text(encoding="utf-8"))
    except (OSError, ValidationError, json.JSONDecodeError):
        return None


def _charger_flux(chemin: Path) -> Flux | None:
    """Charge le flux de contexte s'il existe et respecte son contrat."""
    try:
        return Flux.model_validate_json(chemin.read_text(encoding="utf-8"))
    except (OSError, ValidationError, json.JSONDecodeError):
        return None


def charger_donnees_tableau(
    dossier_donnees: Path = DOSSIER_DONNEES,
    chemin_limites: Path = CHEMIN_LIMITES,
) -> DonneesTableau:
    """Charge et valide en mémoire les exports nécessaires au tableau.

    Args:
        dossier_donnees: Répertoire contenant les exports JSON validés.
        chemin_limites: Chemin du GeoJSON local des départements.

    Returns:
        Les incidents obligatoires, les contextes facultatifs et les limites.

    Raises:
        RuntimeError: Si les incidents ou les limites sont absents ou invalides.
    """
    try:
        collection = CollectionIncidents.model_validate_json(
            (dossier_donnees / "incidents.geojson").read_text(encoding="utf-8")
        )
    except (OSError, ValidationError, json.JSONDecodeError) as erreur:
        raise RuntimeError("L'export incidents.geojson est absent ou invalide.") from erreur

    try:
        limites = json.loads(chemin_limites.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as erreur:
        raise RuntimeError("Le GeoJSON des départements est absent ou invalide.") from erreur
    if not isinstance(limites, dict) or not isinstance(limites.get("features"), list):
        raise RuntimeError("Le GeoJSON des départements ne contient pas de features valides.")

    return DonneesTableau(
        collection=collection,
        statistiques=_charger_statistiques(dossier_donnees / "stats.json"),
        flux=_charger_flux(dossier_donnees / "feed.json"),
        limites=limites,
        demonstration=(dossier_donnees / "DEMO").exists(),
    )


def _page_information(nom_fichier: str) -> HTMLResponse:
    """Renvoie une page éditoriale choisie dans la liste des routes fixes."""
    try:
        contenu = (DOSSIER_WEB / nom_fichier).read_text(encoding="utf-8")
    except OSError:
        return _reponse_html("Page introuvable.", status_code=404)
    return _reponse_html(contenu)


def _url_canonique(
    base_url: str,
    filtres: FiltresValides,
    theme: str,
    *,
    route_path: str = "",
) -> str:
    """Sérialise les critères validés dans un ordre stable et partageable."""
    parametres: list[tuple[str, str]] = [("period", filtres.period)]
    for nom, valeurs in (
        ("dept", filtres.departments),
        ("sector", filtres.sectors),
        ("group", filtres.groups),
        ("status", filtres.statuses),
        ("sev", filtres.severities),
    ):
        parametres.extend((nom, valeur) for valeur in valeurs)
    parametres.append(("theme", theme))
    return f"{base_url}{route_path}?{urlencode(parametres)}"


def create_app(
    dossier_donnees: Path = DOSSIER_DONNEES,
    chemin_limites: Path = CHEMIN_LIMITES,
    date_reference: Callable[[], date] = date_du_jour_paris,
) -> FastAPI:
    """Construit l'application et valide les exports au démarrage ASGI.

    Args:
        dossier_donnees: Répertoire des exports à charger au démarrage.
        chemin_limites: GeoJSON local des départements.
        date_reference: Fournisseur de date civile, injectable pour les tests.

    Returns:
        Application FastAPI sans routes de documentation ni montage de fichiers.
    """
    donnees: DonneesTableau | None = None
    options_filtres: OptionsFiltres | None = None
    environnement = _environnement()
    template_accueil = environnement.get_template("accueil.html.j2")
    template_evenements = environnement.get_template("evenements.html.j2")
    template_incident = environnement.get_template("incident.html.j2")

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        nonlocal donnees, options_filtres
        donnees = charger_donnees_tableau(dossier_donnees, chemin_limites)
        options_filtres = construire_options_filtres(
            donnees.collection.features, donnees.statistiques
        )
        yield

    app = FastAPI(
        title="ThreatMap",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    def _render_dashboard_view(
        request: Request,
        *,
        template: Template,
        active_route: str,
        form_action: str,
        canonical_route: str,
        period: str,
        theme: str,
        dept: list[str] | None,
        sector: list[str] | None,
        group: list[str] | None,
        status: list[str] | None,
        sev: list[str] | None,
    ) -> HTMLResponse:
        if donnees is None or options_filtres is None:
            raise RuntimeError("Les exports ne sont pas initialisés.")
        filtres: FiltresValides = valider_filtres(
            options_filtres,
            period=period,
            departments=dept,
            sectors=sector,
            groups=group,
            statuses=status,
            severities=sev,
        )
        theme_valide = theme if theme in {"dark", "light"} else "dark"
        incidents_selectionnes = filtrer_incidents(
            donnees.collection.features,
            filtres,
            donnees.statistiques,
            date_reference(),
        )
        contexte = preparer_contexte_accueil(
            donnees.collection,
            donnees.statistiques,
            donnees.flux,
            donnees.limites,
            incidents_selectionnes=incidents_selectionnes,
            filtres=filtres,
            options_filtres=options_filtres,
            demo=donnees.demonstration,
        )
        base_url = str(request.base_url)
        contexte["theme"] = theme_valide
        contexte["canonical_url"] = _url_canonique(
            base_url, filtres, theme_valide, route_path=canonical_route
        )
        contexte["theme_urls"] = {
            choix: _url_canonique(base_url, filtres, choix, route_path=canonical_route)
            for choix in ("dark", "light")
        }
        contexte["stylesheet_href"] = "/css/style.css"
        contexte["home_href"] = "/"
        contexte["nav_prefix"] = "/"
        contexte["map_href"] = "/"
        contexte["events_href"] = "/evenements.html"
        contexte["active_route"] = active_route
        contexte["active_page"] = active_route
        contexte["form_action"] = form_action
        return _reponse_html(template.render(**contexte))

    @app.get("/", response_class=HTMLResponse)
    @app.get("/index.html", response_class=HTMLResponse)
    async def accueil(
        request: Request,
        period: str = "all",
        theme: str = "dark",
        dept: Annotated[list[str] | None, Query()] = None,
        sector: Annotated[list[str] | None, Query()] = None,
        group: Annotated[list[str] | None, Query()] = None,
        status: Annotated[list[str] | None, Query()] = None,
        sev: Annotated[list[str] | None, Query()] = None,
    ) -> HTMLResponse:
        return _render_dashboard_view(
            request,
            template=template_accueil,
            active_route="carte",
            form_action="/",
            canonical_route="",
            period=period,
            theme=theme,
            dept=dept,
            sector=sector,
            group=group,
            status=status,
            sev=sev,
        )

    @app.get("/evenements.html", response_class=HTMLResponse)
    async def evenements(
        request: Request,
        period: str = "all",
        theme: str = "dark",
        dept: Annotated[list[str] | None, Query()] = None,
        sector: Annotated[list[str] | None, Query()] = None,
        group: Annotated[list[str] | None, Query()] = None,
        status: Annotated[list[str] | None, Query()] = None,
        sev: Annotated[list[str] | None, Query()] = None,
    ) -> HTMLResponse:
        return _render_dashboard_view(
            request,
            template=template_evenements,
            active_route="evenements",
            form_action="/evenements.html",
            canonical_route="evenements.html",
            period=period,
            theme=theme,
            dept=dept,
            sector=sector,
            group=group,
            status=status,
            sev=sev,
        )

    @app.get("/css/style.css")
    async def style_css() -> FileResponse:
        return FileResponse(CHEMIN_CSS, media_type="text/css")

    @app.get("/about.html", response_class=HTMLResponse)
    async def about() -> HTMLResponse:
        return _page_information("about.html")

    @app.get("/methodologie.html", response_class=HTMLResponse)
    async def methodologie() -> HTMLResponse:
        return _page_information("methodologie.html")

    @app.get("/mentions-legales.html", response_class=HTMLResponse)
    async def mentions_legales() -> HTMLResponse:
        return _page_information("mentions-legales.html")

    @app.get("/droit-de-reponse.html", response_class=HTMLResponse)
    async def droit_de_reponse() -> HTMLResponse:
        return _page_information("droit-de-reponse.html")

    @app.get("/incidents/{page_id}.html", response_class=HTMLResponse)
    async def incident(page_id: str) -> HTMLResponse:
        if donnees is None:
            raise RuntimeError("Les exports ne sont pas initialisés.")
        selection = next(
            (
                element
                for element in donnees.collection.features
                if identifiant_page(element.properties.id) == page_id
            ),
            None,
        )
        if selection is None:
            return _reponse_html("Fiche introuvable.", status_code=404)
        build_iso_date, build_short_date = _horodatages_build(donnees.collection.generated_at)
        contenu = template_incident.render(
            incident=selection.properties,
            detail_path="/",
            response_path="/droit-de-reponse.html",
            disclaimer=donnees.collection.disclaimer,
            stylesheet_href="/css/style.css",
            home_href="/",
            nav_prefix="/",
            map_href="/",
            events_href="/evenements.html",
            active_route="",
            active_page="",
            build_iso_date=build_iso_date,
            build_short_date=build_short_date,
        )
        return _reponse_html(contenu)

    return app


app = create_app()
