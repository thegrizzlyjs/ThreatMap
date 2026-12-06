"""Génération Python des pages statiques ThreatMap."""

import html
import json
import math
import re
import shutil
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader
from pydantic import ValidationError

from pipeline.data_engine import construire_tableau_bord, identifiant_page
from pipeline.filter_engine import (
    FiltresValides,
    OptionsFiltres,
    construire_options_filtres,
)
from pipeline.modeles_export import (
    CollectionIncidents,
    ElementIncident,
    Flux,
    Statistiques,
)

RACINE_PROJET = Path(__file__).resolve().parent.parent
TEMPLATES = RACINE_PROJET / "web" / "templates"
ASSETS = {
    "css/style.css": RACINE_PROJET / "web" / "css" / "style.css",
    "about.html": RACINE_PROJET / "web" / "about.html",
    "methodologie.html": RACINE_PROJET / "web" / "methodologie.html",
    "mentions-legales.html": RACINE_PROJET / "web" / "mentions-legales.html",
    "droit-de-reponse.html": RACINE_PROJET / "web" / "droit-de-reponse.html",
}
COULEURS_STATUT = {
    "claimed": "#f97316",
    "corroborated": "#8b5cf6",
    "confirmed": "#ef4444",
    "denied": "#64748b",
}
LIBELLES_STATUT = {
    "claimed": "Revendiqué (non confirmé)",
    "corroborated": "Corroboré",
    "confirmed": "Confirmé",
    "denied": "Démenti",
}

LARGEUR_CARTE = 1120
HAUTEUR_CARTE = 700
LIMITE_LONGITUDE = (-5.5, 10.5)
LIMITE_LATITUDE = (41.0, 52.0)
FACTEUR_LONGITUDE = math.cos(math.radians(46.5))
ZONE_METROPOLE = (20.0, 20.0, 690.0, 660.0)
ZONE_OUTREMER = (730.0, 20.0, 380.0, 660.0)
COLONNES_OUTREMER = 3
SEVERITES_DEPARTEMENT = {
    "normal": "Niveau usuel",
    "warning": "Tension en hausse",
    "critical": "Tension critique",
}
LIBELLES_PERIODE = {
    "24h": "Dernières 24 heures",
    "7d": "7 derniers jours",
    "30d": "30 derniers jours",
    "all": "Toute la période",
}


def _horodatages_build(generated_at: datetime) -> tuple[str, str]:
    """Formate l'horodatage de génération en ISO-8601 UTC et format court lisible."""
    horodatage = (
        generated_at.replace(tzinfo=UTC)
        if generated_at.tzinfo is None
        else generated_at.astimezone(UTC)
    )
    return (
        horodatage.strftime("%Y-%m-%dT%H:%M:%SZ"),
        horodatage.strftime("%Y-%m-%d %H:%MZ"),
    )


def _environnement() -> Environment:
    """Configure Jinja avec auto-échappement et le filtre d'identifiant local."""
    environment = Environment(
        loader=FileSystemLoader(TEMPLATES),
        autoescape=True,
    )
    environment.filters["hash_id"] = identifiant_page
    return environment


def _feature_localisee(feature: dict[str, Any]) -> bool:
    """Vérifie qu'une feature contient une géométrie ponctuelle à deux coordonnées."""
    geometry = feature.get("geometry")
    return (
        isinstance(geometry, dict)
        and geometry.get("type") == "Point"
        and isinstance(geometry.get("coordinates"), list)
        and len(geometry["coordinates"]) == 2
    )


def _anneaux(geometrie: Any) -> list[list[tuple[float, float]]]:
    """Extrait les anneaux de coordonnées d'une géométrie GeoJSON polygonale."""
    if not isinstance(geometrie, dict):
        return []
    type_geometrie = geometrie.get("type")
    coordonnees = geometrie.get("coordinates")
    if not isinstance(coordonnees, list):
        return []
    polygones = [coordonnees] if type_geometrie == "Polygon" else coordonnees
    if type_geometrie not in {"Polygon", "MultiPolygon"}:
        return []

    anneaux: list[list[tuple[float, float]]] = []
    for polygone in polygones:
        if not isinstance(polygone, list):
            continue
        for anneau in polygone:
            if not isinstance(anneau, list):
                continue
            points: list[tuple[float, float]] = []
            for coordonnee in anneau:
                if (
                    not isinstance(coordonnee, list)
                    or len(coordonnee) < 2
                    or isinstance(coordonnee[0], bool)
                    or isinstance(coordonnee[1], bool)
                    or not isinstance(coordonnee[0], (float, int))
                    or not isinstance(coordonnee[1], (float, int))
                ):
                    continue
                longitude, latitude = float(coordonnee[0]), float(coordonnee[1])
                if math.isfinite(longitude) and math.isfinite(latitude):
                    points.append((longitude, latitude))
            if len(points) >= 3:
                anneaux.append(points)
    return anneaux


def _projeter(
    longitude: float,
    latitude: float,
    limites: tuple[float, float, float, float],
    zone: tuple[float, float, float, float],
    facteur_longitude: float,
) -> tuple[float, float]:
    """Projette une coordonnée dans une zone donnée du SVG."""
    longitude_min, latitude_min, longitude_max, latitude_max = limites
    gauche, haut, largeur_zone, hauteur_zone = zone
    marge = min(8.0, largeur_zone / 8, hauteur_zone / 8)
    largeur_geo = max((longitude_max - longitude_min) * facteur_longitude, 1e-6)
    hauteur_geo = max(latitude_max - latitude_min, 1e-6)
    echelle = min(
        (largeur_zone - 2 * marge) / largeur_geo,
        (hauteur_zone - 2 * marge) / hauteur_geo,
    )
    largeur = largeur_geo * echelle
    hauteur = hauteur_geo * echelle
    decalage_x = gauche + (largeur_zone - largeur) / 2
    decalage_y = haut + (hauteur_zone - hauteur) / 2
    x = decalage_x + (longitude - longitude_min) * facteur_longitude * echelle
    y = decalage_y + (latitude_max - latitude) * echelle
    return x, y


def _nombre_fini(valeur: Any) -> float | None:
    """Retourne un nombre fini et non booléen, sinon None."""
    if isinstance(valeur, bool) or not isinstance(valeur, (float, int)):
        return None
    nombre = float(valeur)
    return nombre if math.isfinite(nombre) else None


def _compter_departements(features: list[dict[str, Any]]) -> dict[str, int]:
    """Compte les incidents par code départemental dans l'export courant."""
    comptages: dict[str, int] = {}
    for feature in features:
        proprietes = feature.get("properties", {})
        code = str(proprietes.get("department") or "")
        if re.fullmatch(r"(?:\d{2,3}|2[AB])", code):
            comptages[code] = comptages.get(code, 0) + 1
    return comptages


def _resumer_departements(
    limites: dict[str, Any],
    syntheses: Any,
    comptages: Any,
) -> list[dict[str, Any]]:
    """Prépare des indicateurs départementaux sûrs pour le SVG et son détail HTML."""
    if not isinstance(syntheses, dict):
        syntheses = {}
    if not isinstance(comptages, dict):
        comptages = {}
    resumes: list[dict[str, Any]] = []
    for feature in limites.get("features", []):
        if not isinstance(feature, dict):
            continue
        proprietes = feature.get("properties", {})
        if not isinstance(proprietes, dict):
            continue
        code = str(proprietes.get("code", ""))
        if not re.fullmatch(r"(?:\d{2,3}|2[AB])", code):
            continue
        synthese = syntheses.get(code, {})
        if not isinstance(synthese, dict):
            synthese = {}
        statut = synthese.get("status")
        if not isinstance(statut, str) or statut not in SEVERITES_DEPARTEMENT:
            statut = "unknown"
        indice = _nombre_fini(synthese.get("index"))
        incidents_actifs = synthese.get("active_incidents_count")
        if (
            isinstance(incidents_actifs, bool)
            or not isinstance(incidents_actifs, int)
            or incidents_actifs < 0
        ):
            incidents_actifs = None
        incidents_total = comptages.get(code)
        if (
            isinstance(incidents_total, bool)
            or not isinstance(incidents_total, int)
            or incidents_total < 0
        ):
            incidents_total = 0
        tendance = _nombre_fini(synthese.get("trend_percentage"))
        score_anomalie = _nombre_fini(synthese.get("anomaly_score"))
        resumes.append(
            {
                "code": code,
                "nom": str(proprietes.get("nom") or f"Département {code}"),
                "status": statut,
                "status_label": SEVERITES_DEPARTEMENT.get(statut, "Aucune synthèse Bloc 3 publiée"),
                "index": indice,
                "active_count": incidents_actifs,
                "incident_count": incidents_total,
                "trend": tendance,
                "anomaly_score": score_anomalie,
                "anomaly_detected": synthese.get("anomaly_detected") is True,
            }
        )
    return resumes


def _chemin_svg(
    anneaux: list[list[tuple[float, float]]],
    limites: tuple[float, float, float, float],
    zone: tuple[float, float, float, float],
    facteur_longitude: float,
) -> str:
    """Construit les commandes SVG d'une géométrie polygonale."""
    chemins: list[str] = []
    for anneau in anneaux:
        debut_x, debut_y = _projeter(*anneau[0], limites, zone, facteur_longitude)
        commandes = [f"M{debut_x:.2f},{debut_y:.2f}"]
        commandes.extend(
            f"L{x:.2f},{y:.2f}"
            for x, y in (
                _projeter(*point, limites, zone, facteur_longitude) for point in anneau[1:]
            )
        )
        commandes.append("Z")
        chemins.append(" ".join(commandes))
    return " ".join(chemins)


def _est_en_metropole(points: list[tuple[float, float]]) -> bool:
    """Ne conserve que les géométries dont le centre est en France métropolitaine."""
    if not points:
        return False
    longitude = sum(point[0] for point in points) / len(points)
    latitude = sum(point[1] for point in points) / len(points)
    return (
        LIMITE_LONGITUDE[0] <= longitude <= LIMITE_LONGITUDE[1]
        and LIMITE_LATITUDE[0] <= latitude <= LIMITE_LATITUDE[1]
    )


def _generer_carte_svg(
    limites: dict[str, Any],
    features: list[dict[str, Any]],
    departements: list[dict[str, Any]],
) -> str:
    """Construit une carte SVG locale, accessible et dépourvue de script client."""
    elements = [
        f'<svg class="map-svg" viewBox="0 0 {LARGEUR_CARTE} {HAUTEUR_CARTE}" '
        'role="group" '
        'aria-labelledby="map-title map-description">',
        '<title id="map-title">Carte des incidents publics en France et outre-mer</title>',
        '<desc id="map-description">Contours interactifs des départements métropolitains et '
        "ultramarins, colorés selon les indicateurs Bloc 3 lorsqu’ils sont disponibles. Les "
        "incidents sont localisés au centre de leur commune.</desc>",
        '<text class="map-region-label" x="30" y="42">France métropolitaine</text>',
    ]
    resumes = {departement["code"]: departement for departement in departements}
    projection_par_code: dict[
        str, tuple[tuple[float, float, float, float], tuple[float, float, float, float], float]
    ] = {}
    nombre_outremer = sum(
        1
        for departement in limites.get("features", [])
        if isinstance(departement, dict)
        and isinstance(departement.get("properties"), dict)
        and str(departement["properties"].get("code", "")).startswith(("97", "98"))
    )
    hauteur_cellule = ZONE_OUTREMER[3] / max(1, math.ceil(nombre_outremer / COLONNES_OUTREMER))
    elements.append(
        f'<text class="map-region-label" x="{ZONE_OUTREMER[0]:.0f}" '
        f'y="{ZONE_OUTREMER[1] + 12:.0f}">Territoires ultramarins</text>'
    )
    index_outremer = 0
    for departement in limites.get("features", []):
        if not isinstance(departement, dict):
            continue
        anneaux = _anneaux(departement.get("geometry"))
        points = [point for anneau in anneaux for point in anneau]
        proprietes = departement.get("properties", {})
        if not isinstance(proprietes, dict):
            continue
        code_brut = str(proprietes.get("code", ""))
        resume = resumes.get(code_brut)
        if resume is None or not points:
            continue
        nom_brut = str(proprietes.get("nom") or f"Département {code_brut}")
        if _est_en_metropole(points):
            limites_projection = (
                LIMITE_LONGITUDE[0],
                LIMITE_LATITUDE[0],
                LIMITE_LONGITUDE[1],
                LIMITE_LATITUDE[1],
            )
            zone = ZONE_METROPOLE
            facteur_longitude = FACTEUR_LONGITUDE
        else:
            index_colonne = index_outremer % COLONNES_OUTREMER
            index_ligne = index_outremer // COLONNES_OUTREMER
            largeur_cellule = ZONE_OUTREMER[2] / COLONNES_OUTREMER
            zone = (
                ZONE_OUTREMER[0] + index_colonne * largeur_cellule + 5,
                ZONE_OUTREMER[1] + index_ligne * hauteur_cellule + 20,
                largeur_cellule - 10,
                hauteur_cellule - 27,
            )
            facteur_longitude = math.cos(
                math.radians(sum(point[1] for point in points) / len(points))
            )
            limites_projection = (
                min(point[0] for point in points),
                min(point[1] for point in points),
                max(point[0] for point in points),
                max(point[1] for point in points),
            )
            code_texte = html.escape(code_brut)
            x_case = ZONE_OUTREMER[0] + index_colonne * largeur_cellule + 2
            y_case = ZONE_OUTREMER[1] + index_ligne * hauteur_cellule + 17
            elements.append(
                f'<rect class="department-inset-frame" x="{x_case:.2f}" '
                f'y="{y_case:.2f}" width="{largeur_cellule - 4:.2f}" '
                f'height="{hauteur_cellule - 4:.2f}" rx="4"/>'
            )
            elements.append(
                f'<text class="department-inset-label" x="{x_case + 6:.2f}" '
                f'y="{y_case + 14:.2f}">{code_texte}</text>'
            )
            index_outremer += 1
        projection_par_code[code_brut] = (
            limites_projection,
            zone,
            facteur_longitude,
        )
        chemin = _chemin_svg(anneaux, limites_projection, zone, facteur_longitude)
        code = html.escape(code_brut, quote=True)
        statut = resume["status"]
        index = resume["index"]
        index_texte = "non disponible" if index is None else f"{index:g}"
        actifs = resume["active_count"]
        actifs_texte = "non disponible" if actifs is None else str(actifs)
        total = resume["incident_count"]
        titre = (
            f"{nom_brut} ({code_brut}) — {resume['status_label']}; "
            f"indice de tension Bloc 3 : {index_texte}; "
            f"incidents actifs : {actifs_texte}; incidents publics recensés : {total}."
        )
        aria = html.escape(titre, quote=True)
        titre_echappe = html.escape(titre)
        elements.append(
            f'<a class="department-link" href="?dept={code}#department-{code}" '
            f'aria-label="{aria}"><path class="department-shape severity-{statut}" '
            f'data-code="{code}" data-severity="{statut}" '
            f'data-index="{index_texte}" data-active-count="{actifs_texte}" '
            f'data-total-count="{total}" d="{chemin}">'
            f"<title>{titre_echappe}</title></path></a>"
        )

    for feature in features:
        if not _feature_localisee(feature):
            continue
        longitude, latitude = feature["geometry"]["coordinates"]
        longitude_nombre = _nombre_fini(longitude)
        latitude_nombre = _nombre_fini(latitude)
        if (
            longitude_nombre is None
            or latitude_nombre is None
            or not -180 <= longitude_nombre <= 180
            or not -90 <= latitude_nombre <= 90
        ):
            continue
        proprietes = feature.get("properties", {})
        if not isinstance(proprietes, dict):
            continue
        code_departement = str(proprietes.get("department") or "")
        if (
            LIMITE_LONGITUDE[0] <= longitude_nombre <= LIMITE_LONGITUDE[1]
            and LIMITE_LATITUDE[0] <= latitude_nombre <= LIMITE_LATITUDE[1]
        ):
            limites_projection = (
                LIMITE_LONGITUDE[0],
                LIMITE_LATITUDE[0],
                LIMITE_LONGITUDE[1],
                LIMITE_LATITUDE[1],
            )
            zone = ZONE_METROPOLE
            facteur_longitude = FACTEUR_LONGITUDE
        elif code_departement in projection_par_code:
            limites_projection, zone, facteur_longitude = projection_par_code[code_departement]
        else:
            continue
        statut = proprietes.get("status")
        if statut not in COULEURS_STATUT:
            statut = "claimed"
        identifiant = str(proprietes.get("id", ""))
        organisation = str(proprietes.get("organization", "Organisation inconnue"))
        groupe = str(proprietes.get("claimed_by") or "unknown")
        claim = f"claimed by {groupe} [status: {statut}]"
        libelle = f"{organisation}, {claim}. Voir la fiche."
        x, y = _projeter(
            longitude_nombre,
            latitude_nombre,
            limites_projection,
            zone,
            facteur_longitude,
        )
        href = f"incidents/{identifiant_page(identifiant)}.html"
        elements.append(
            f'<a class="map-marker status-{statut}" data-status="{statut}" '
            f'href="{href}" aria-label="{html.escape(libelle, quote=True)}">'
            f"<title>{html.escape(libelle)}</title>"
            f'<circle cx="{x:.2f}" cy="{y:.2f}" r="5"/></a>'
        )
    elements.append("</svg>")
    return "\n".join(elements)


def preparer_contexte_accueil(
    collection: CollectionIncidents,
    statistiques: Statistiques | None,
    flux: Flux | None,
    limites: dict[str, Any],
    *,
    incidents_selectionnes: Sequence[ElementIncident] | None = None,
    filtres: FiltresValides | None = None,
    options_filtres: OptionsFiltres | None = None,
    demo: bool = False,
) -> dict[str, Any]:
    """Prépare un contexte partagé par l'export statique et la route dynamique.

    Args:
        collection: Collection GeoJSON validée des incidents.
        statistiques: Synthèse statistique validée ou ``None``.
        flux: Flux de vulnérabilités et avis récents ou ``None``.
        limites: GeoJSON local des limites départementales.
        incidents_selectionnes: Sous-ensemble filtré d'incidents à afficher.
        filtres: Paramètres de filtrage validés pour la vue courante.
        options_filtres: Listes blanches d'options disponibles dans le formulaire.
        demo: Indique si les données proviennent du mode démonstration.

    Returns:
        Dictionnaire de contexte destiné au gabarit Jinja2 d'accueil.
    """
    donnees = collection.model_dump(mode="json")
    toutes_features: list[dict[str, Any]] = donnees["features"]
    toutes_features.sort(
        key=lambda feature: feature["properties"]["first_claim_date"], reverse=True
    )
    features = toutes_features
    if incidents_selectionnes is not None:
        identifiants_selectionnes = {incident.properties.id for incident in incidents_selectionnes}
        features = [
            feature
            for feature in toutes_features
            if feature.get("properties", {}).get("id") in identifiants_selectionnes
        ]

    filtres_actifs = filtres or FiltresValides()
    options_actives = options_filtres or construire_options_filtres(
        collection.features, statistiques
    )
    incidents_tableau = (
        tuple(incident.properties for incident in incidents_selectionnes)
        if incidents_selectionnes is not None
        else None
    )
    tableau = construire_tableau_bord(
        features,
        statistiques,
        flux,
        collection.generated_at,
        incidents_filtres=incidents_tableau,
    )
    donnees_stats = statistiques.model_dump(mode="json") if statistiques is not None else {}
    comptages_departements = _compter_departements(toutes_features)
    comptages_exportes = donnees_stats.get("by_department", {})
    if isinstance(comptages_exportes, dict):
        for code, nombre in comptages_exportes.items():
            if (
                isinstance(code, str)
                and re.fullmatch(r"(?:\d{2,3}|2[AB])", code)
                and isinstance(nombre, int)
                and not isinstance(nombre, bool)
                and nombre >= 0
            ):
                comptages_departements[code] = nombre
    departements = _resumer_departements(
        limites,
        donnees_stats.get("departments_summary"),
        comptages_departements,
    )
    compteurs = {status: 0 for status in COULEURS_STATUT}
    for feature in features:
        statut = feature.get("properties", {}).get("status")
        compteurs[statut if statut in compteurs else "claimed"] += 1

    build_iso_date, build_short_date = _horodatages_build(collection.generated_at)

    return {
        "generated_at": donnees.get("generated_at", "Date inconnue"),
        "build_iso_date": build_iso_date,
        "build_short_date": build_short_date,
        "active_route": "carte",
        "active_page": "carte",
        "disclaimer": donnees.get("disclaimer", "Une revendication n'est pas une confirmation."),
        "features": features,
        "tableau": tableau,
        "compteurs": compteurs,
        "total": len(features),
        "localises": sum(_feature_localisee(feature) for feature in features),
        "departements": departements,
        "map_svg": _generer_carte_svg(limites, features, departements),
        "demo": demo,
        "filters": filtres_actifs,
        "filter_options": options_actives,
        "period_options": LIBELLES_PERIODE,
    }


def ecrire_site(dossier_donnees: Path, dossier_site: Path | None = None) -> list[Path]:
    """Génère la carte et les fiches statiques à partir de l'export GeoJSON.

    Args:
        dossier_donnees: Répertoire contenant ``incidents.geojson`` et les exports associés.
        dossier_site: Répertoire cible du site généré (parent de ``dossier_donnees`` par défaut).

    Returns:
        Liste des chemins des fichiers HTML et ressources écrits sur disque.
    """
    dossier_donnees = dossier_donnees.resolve()
    dossier_site = (dossier_site or dossier_donnees.parent).resolve()
    collection = CollectionIncidents.model_validate_json(
        (dossier_donnees / "incidents.geojson").read_text(encoding="utf-8")
    )
    donnees = collection.model_dump(mode="json")
    features: list[dict[str, Any]] = donnees["features"]
    features.sort(key=lambda feature: feature["properties"]["first_claim_date"], reverse=True)
    dossier_incidents = dossier_site / "incidents"
    dossier_incidents.mkdir(parents=True, exist_ok=True)
    for ancienne_fiche in dossier_incidents.glob("*.html"):
        if re.fullmatch(r"[a-f0-9]{20}\.html", ancienne_fiche.name):
            ancienne_fiche.unlink()

    for chemin_relatif, source in ASSETS.items():
        destination = dossier_site / chemin_relatif
        destination.parent.mkdir(parents=True, exist_ok=True)
        if source.resolve() != destination.resolve():
            shutil.copyfile(source, destination)

    limites = RACINE_PROJET / "web" / "geo" / "departements.geojson"
    donnees_limites = json.loads(limites.read_text(encoding="utf-8"))
    chemin_stats = dossier_donnees / "stats.json"
    statistiques: Statistiques | None = None
    if chemin_stats.exists():
        try:
            statistiques = Statistiques.model_validate_json(
                chemin_stats.read_text(encoding="utf-8")
            )
        except (OSError, json.JSONDecodeError, ValidationError):
            statistiques = None
    chemin_flux = dossier_donnees / "feed.json"
    flux: Flux | None = None
    if chemin_flux.exists():
        try:
            flux = Flux.model_validate_json(chemin_flux.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, ValidationError):
            flux = None
    environnement = _environnement()
    contexte = preparer_contexte_accueil(
        collection,
        statistiques,
        flux,
        donnees_limites,
        demo=(dossier_donnees / "DEMO").exists(),
    )
    contexte["stylesheet_href"] = "css/style.css"
    contexte["home_href"] = "index.html"
    contexte["nav_prefix"] = ""
    contexte["map_href"] = "index.html"
    contexte["events_href"] = "evenements.html"
    contexte["active_route"] = "carte"
    contexte["active_page"] = "carte"
    contexte["form_action"] = "/"
    contenu = environnement.get_template("accueil.html.j2").render(**contexte)
    index = dossier_site / "index.html"
    index.write_text(contenu, encoding="utf-8")
    ecrits = [index]

    contexte_evenements = {
        **contexte,
        "active_route": "evenements",
        "active_page": "evenements",
        "map_href": "index.html",
        "events_href": "evenements.html",
        "form_action": "/evenements.html",
    }
    evenements_html = environnement.get_template("evenements.html.j2").render(**contexte_evenements)
    page_evenements = dossier_site / "evenements.html"
    page_evenements.write_text(evenements_html, encoding="utf-8")
    ecrits.append(page_evenements)

    build_iso_date, build_short_date = _horodatages_build(collection.generated_at)
    template_fiche = environnement.get_template("incident.html.j2")
    for feature in features:
        properties = feature.get("properties", {})
        identifiant = str(properties.get("id", ""))
        if not identifiant:
            continue
        destination = dossier_incidents / f"{identifiant_page(identifiant)}.html"
        destination.write_text(
            template_fiche.render(
                incident=properties,
                detail_path="../index.html",
                response_path="../droit-de-reponse.html",
                disclaimer=donnees.get(
                    "disclaimer", "Une revendication n'est pas une confirmation."
                ),
                stylesheet_href="../css/style.css",
                home_href="../index.html",
                nav_prefix="../",
                map_href="../index.html",
                events_href="../evenements.html",
                active_route="",
                active_page="",
                build_iso_date=build_iso_date,
                build_short_date=build_short_date,
            ),
            encoding="utf-8",
        )
        ecrits.append(destination)
    return ecrits
