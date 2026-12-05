"""Génération Python des pages statiques ThreatMap."""

import hashlib
import html
import json
import re
import shutil
from pathlib import Path
from typing import Any

import folium
from branca.element import Element, Figure
from folium.template import Template
from jinja2 import Environment, FileSystemLoader

from pipeline.modeles_export import CollectionIncidents

RACINE_PROJET = Path(__file__).resolve().parent.parent
TEMPLATES = RACINE_PROJET / "web" / "templates"
ASSETS = {
    "css/rebuilt.css": RACINE_PROJET / "web" / "css" / "rebuilt.css",
    "css/style.css": RACINE_PROJET / "web" / "css" / "style.css",
    "vendor/leaflet/leaflet.js": RACINE_PROJET / "web" / "vendor" / "leaflet" / "leaflet.js",
    "vendor/leaflet/leaflet.css": RACINE_PROJET / "web" / "vendor" / "leaflet" / "leaflet.css",
    "vendor/leaflet/LICENSE.txt": RACINE_PROJET / "web" / "vendor" / "leaflet" / "LICENSE.txt",
    "about.html": RACINE_PROJET / "web" / "about.html",
    "methodologie.html": RACINE_PROJET / "web" / "methodologie.html",
    "mentions-legales.html": RACINE_PROJET / "web" / "mentions-legales.html",
    "droit-de-reponse.html": RACINE_PROJET / "web" / "droit-de-reponse.html",
}
COULEURS_STATUT = {
    "claimed": "#b35900",
    "corroborated": "#8250df",
    "confirmed": "#c62828",
    "denied": "#57606a",
}
LIBELLES_STATUT = {
    "claimed": "Revendiqué (non confirmé)",
    "corroborated": "Corroboré",
    "confirmed": "Confirmé",
    "denied": "Démenti",
}


class CarteThreatMap(folium.Map):
    """Carte Folium limitée aux ressources locales et au contenu embarqué."""

    default_js = [("leaflet", "vendor/leaflet/leaflet.js")]
    default_css = [("leaflet_css", "vendor/leaflet/leaflet.css")]
    _template = Template(
        """
        {% macro html(this, kwargs) %}
        <div class="folium-map" id="{{ this.get_name() }}"
             role="region" aria-label="Carte interactive des incidents"></div>
        {% endmacro %}
        """
    )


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


def _ajouter_couches(
    carte: CarteThreatMap, features: list[dict[str, Any]]
) -> dict[str, int]:
    """Ajoute les incidents localisés aux couches cartographiques par statut."""
    compteurs = {status: 0 for status in COULEURS_STATUT}
    couches = {
        status: folium.FeatureGroup(name=LIBELLES_STATUT[status], show=True).add_to(carte)
        for status in COULEURS_STATUT
    }

    for feature in features:
        if not _feature_localisee(feature):
            continue
        properties = feature.get("properties", {})
        status = properties.get("status")
        if status not in couches:
            status = "claimed"
        longitude, latitude = feature["geometry"]["coordinates"]
        identifiant = str(properties.get("id", ""))
        detail = f"incidents/{_identifiant_page(identifiant)}.html"
        organisation = html.escape(str(properties.get("organization", "Organisation inconnue")))
        group = html.escape(str(properties.get("claimed_by") or "unknown"))
        claim = f"claimed by {group} [status: {html.escape(str(status))}]"
        statut = html.escape(str(properties.get("status_label", LIBELLES_STATUT[status])))
        date = html.escape(str(properties.get("first_claim_date", "Date inconnue")))
        popup = (
            f"<strong>{organisation}</strong><p>{claim}</p><p>{statut} · {date}</p>"
            f'<a href="{detail}">Voir la fiche</a>'
        )
        folium.CircleMarker(
            location=[latitude, longitude],
            radius=6,
            color=COULEURS_STATUT[status],
            fill=True,
            fill_opacity=0.8,
            popup=folium.Popup(popup, max_width=320),
        ).add_to(couches[status])
        compteurs[status] += 1

    folium.LayerControl(collapsed=False).add_to(carte)
    return compteurs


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

    carte = CarteThreatMap(
        location=[46.7, 2.4],
        zoom_start=6,
        tiles=None,
        control_scale=True,
        prefer_canvas=True,
        width="100%",
        height="100%",
    )
    limites = RACINE_PROJET / "web" / "geo" / "departements.geojson"
    folium.GeoJson(
        json.loads(limites.read_text(encoding="utf-8")),
        name="Départements",
        style_function=lambda _: {
            "color": "#57606a",
            "weight": 0.7,
            "fillColor": "#dbeafe",
            "fillOpacity": 0.08,
        },
    ).add_to(carte)
    compteurs = _ajouter_couches(carte, features)

    environnement = _environnement()
    entete = environnement.get_template("entete.html.j2").render()
    contenu = environnement.get_template("accueil.html.j2").render(
        generated_at=donnees.get("generated_at", "Date inconnue"),
        disclaimer=donnees.get("disclaimer", "Une revendication n'est pas une confirmation."),
        features=features[:200],
        compteurs=compteurs,
        demo=(dossier_donnees / "DEMO").exists(),
    )
    figure = Figure()
    carte.add_to(figure)
    figure.header.add_child(Element(entete))
    figure.html.add_child(Element(contenu))
    index = dossier_site / "index.html"
    index.write_text(figure.render(), encoding="utf-8")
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
