"""Génération Python des pages statiques ThreatMap."""

import hashlib
import html
import json
import math
import re
import shutil
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader

from pipeline.modeles_export import CollectionIncidents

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

LARGEUR_CARTE = 900
HAUTEUR_CARTE = 700
MARGE_CARTE = 30
LIMITE_LONGITUDE = (-5.5, 10.5)
LIMITE_LATITUDE = (41.0, 52.0)
FACTEUR_LONGITUDE = math.cos(math.radians(46.5))


def _environnement() -> Environment:
    """Configure Jinja avec auto-échappement et le filtre d'identifiant local."""
    environment = Environment(
        loader=FileSystemLoader(TEMPLATES),
        autoescape=True,
    )
    environment.filters["hash_id"] = _identifiant_page
    return environment


def _identifiant_page(identifiant: str) -> str:
    """Produit un identifiant court non réversible pour les pages d'incidents."""
    return hashlib.sha256(identifiant.encode("utf-8")).hexdigest()[:20]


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


def _projeter(longitude: float, latitude: float) -> tuple[float, float]:
    """Projette une coordonnée géographique dans le repère du SVG."""
    longitude_min, longitude_max = LIMITE_LONGITUDE
    latitude_min, latitude_max = LIMITE_LATITUDE
    largeur_utile = LARGEUR_CARTE - 2 * MARGE_CARTE
    hauteur_utile = HAUTEUR_CARTE - 2 * MARGE_CARTE
    largeur_geo = (longitude_max - longitude_min) * FACTEUR_LONGITUDE
    hauteur_geo = latitude_max - latitude_min
    echelle = min(largeur_utile / largeur_geo, hauteur_utile / hauteur_geo)
    largeur = largeur_geo * echelle
    hauteur = hauteur_geo * echelle
    decalage_x = (LARGEUR_CARTE - largeur) / 2
    decalage_y = (HAUTEUR_CARTE - hauteur) / 2
    x = decalage_x + (longitude - longitude_min) * FACTEUR_LONGITUDE * echelle
    y = decalage_y + (latitude_max - latitude) * echelle
    return x, y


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
    limites: dict[str, Any], features: list[dict[str, Any]]
) -> str:
    """Construit une carte SVG locale, accessible et dépourvue de script client."""
    elements = [
        '<svg class="map-svg" viewBox="0 0 900 700" role="img" '
        'aria-labelledby="map-title map-description">',
        '<title id="map-title">Carte des incidents publics en France métropolitaine</title>',
        '<desc id="map-description">Contours des départements et incidents localisés au ' +
        'centre de leur commune. Chaque point mène à une fiche détaillée.</desc>',
    ]
    for departement in limites.get("features", []):
        if not isinstance(departement, dict):
            continue
        anneaux = _anneaux(departement.get("geometry"))
        points = [point for anneau in anneaux for point in anneau]
        if not _est_en_metropole(points):
            continue
        chemins: list[str] = []
        for anneau in anneaux:
            debut_x, debut_y = _projeter(*anneau[0])
            commandes = [f"M{debut_x:.2f},{debut_y:.2f}"]
            commandes.extend(
                f"L{_projeter(*point)[0]:.2f},{_projeter(*point)[1]:.2f}"
                for point in anneau[1:]
            )
            commandes.append("Z")
            chemins.append(" ".join(commandes))
        proprietes = departement.get("properties", {})
        code = html.escape(str(proprietes.get("code", "")), quote=True)
        nom = html.escape(str(proprietes.get("nom", "Département")))
        elements.append(
            f'<path class="department-shape" data-code="{code}" '
            f'd="{" ".join(chemins)}"><title>{nom} ({code})</title></path>'
        )

    for feature in features:
        if not _feature_localisee(feature):
            continue
        longitude, latitude = feature["geometry"]["coordinates"]
        if (
            not isinstance(longitude, (float, int))
            or isinstance(longitude, bool)
            or not isinstance(latitude, (float, int))
            or isinstance(latitude, bool)
            or not math.isfinite(float(longitude))
            or not math.isfinite(float(latitude))
            or not LIMITE_LONGITUDE[0] <= longitude <= LIMITE_LONGITUDE[1]
            or not LIMITE_LATITUDE[0] <= latitude <= LIMITE_LATITUDE[1]
        ):
            continue
        proprietes = feature.get("properties", {})
        statut = proprietes.get("status")
        if statut not in COULEURS_STATUT:
            statut = "claimed"
        identifiant = str(proprietes.get("id", ""))
        organisation = str(proprietes.get("organization", "Organisation inconnue"))
        groupe = str(proprietes.get("claimed_by") or "unknown")
        claim = f"claimed by {groupe} [status: {statut}]"
        libelle = f"{organisation}, {claim}. Voir la fiche."
        x, y = _projeter(float(longitude), float(latitude))
        href = f"incidents/{_identifiant_page(identifiant)}.html"
        elements.append(
            f'<a class="map-marker status-{statut}" data-status="{statut}" '
            f'href="{href}" aria-label="{html.escape(libelle, quote=True)}">'
            f'<title>{html.escape(libelle)}</title>'
            f'<circle cx="{x:.2f}" cy="{y:.2f}" r="5"/></a>'
        )
    elements.append("</svg>")
    return "\n".join(elements)


def ecrire_site(dossier_donnees: Path, dossier_site: Path | None = None) -> list[Path]:
    """Génère la carte et les fiches statiques à partir de l'export GeoJSON."""
    dossier_donnees = dossier_donnees.resolve()
    dossier_site = (dossier_site or dossier_donnees.parent).resolve()
    donnees = CollectionIncidents.model_validate_json(
        (dossier_donnees / "incidents.geojson").read_text(encoding="utf-8")
    ).model_dump(mode="json")
    features: list[dict[str, Any]] = donnees["features"]
    features.sort(
        key=lambda feature: feature["properties"]["first_claim_date"], reverse=True
    )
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
    compteurs = {status: 0 for status in COULEURS_STATUT}
    for feature in features:
        statut = feature.get("properties", {}).get("status")
        compteurs[statut if statut in compteurs else "claimed"] += 1

    environnement = _environnement()
    contenu = environnement.get_template("accueil.html.j2").render(
        generated_at=donnees.get("generated_at", "Date inconnue"),
        disclaimer=donnees.get("disclaimer", "Une revendication n'est pas une confirmation."),
        features=features[:200],
        compteurs=compteurs,
        total=len(features),
        localises=sum(_feature_localisee(feature) for feature in features),
        map_svg=_generer_carte_svg(donnees_limites, features[:200]),
        demo=(dossier_donnees / "DEMO").exists(),
    )
    index = dossier_site / "index.html"
    index.write_text(contenu, encoding="utf-8")
    ecrits = [index]

    template_fiche = environnement.get_template("incident.html.j2")
    for feature in features:
        properties = feature.get("properties", {})
        identifiant = str(properties.get("id", ""))
        if not identifiant:
            continue
        destination = dossier_incidents / f"{_identifiant_page(identifiant)}.html"
        destination.write_text(
            template_fiche.render(
                incident=properties,
                detail_path="../index.html",
                response_path="../droit-de-reponse.html",
                disclaimer=donnees.get(
                    "disclaimer", "Une revendication n'est pas une confirmation."
                ),
            ),
            encoding="utf-8",
        )
        ecrits.append(destination)
    return ecrits
