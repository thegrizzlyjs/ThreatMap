"""Données de démonstration **fictives** pour le développement du site et les tests de charge.

Les noms sont explicitement fictifs et les sources pointent vers le domaine réservé ``.invalid`` :
ces fichiers ne doivent jamais être publiés.
"""

# Sérialisation JSON
import json

# Génération de valeurs pseudo-aléatoires
import random

# Manipulation des dates et fuseaux horaires UTC
from datetime import UTC, date, datetime, timedelta

# Manipulation de chemins de fichiers
from pathlib import Path

# Fonction de validation des exports
from pipeline.exportation import valider_exports

# Statuts de vérification
from pipeline.modeles import StatutVerification

# Modèles d'exportation statiques
from pipeline.modeles_export import (
    ATTRIBUTION,
    DISCLAIMER,
    STATUS_LABELS,
    CollectionIncidents,
    ElementIncident,
    Flux,
    GeometriePoint,
    ProprietesIncident,
    SourceExport,
    Statistiques,
)

# Communes françaises types pour le jeu d'essai (département, nom, longitude, latitude)
CITIES: list[tuple[str, str, float, float]] = [
    ("75", "Paris", 2.347, 48.859),
    ("69", "Lyon", 4.836, 45.758),
    ("13", "Marseille", 5.405, 43.282),
    ("31", "Toulouse", 1.432, 43.604),
    ("33", "Bordeaux", -0.587, 44.851),
    ("59", "Lille", 3.047, 50.632),
    ("44", "Nantes", -1.555, 47.232),
    ("67", "Strasbourg", 7.768, 48.571),
    ("35", "Rennes", -1.681, 48.112),
    ("06", "Nice", 7.238, 43.712),
    ("34", "Montpellier", 3.869, 43.613),
    ("38", "Grenoble", 5.722, 45.182),
    ("21", "Dijon", 5.037, 47.323),
    ("29", "Brest", -4.503, 48.401),
    ("974", "Saint-Denis", 55.453, -20.890),
]
# Liste des statuts de vérification simulés
STATUSES: list[StatutVerification] = ["claimed", "corroborated", "confirmed", "denied"]
# Groupes d'attaquants fictifs
GROUPS: list[str] = ["groupe-alpha", "groupe-beta", "groupe-gamma", "groupe-delta"]
# Sections NAF fictives
SECTIONS: list[str] = ["C", "F", "G", "J", "M", "Q", "P"]


def exports_demonstration(count: int = 1000, seed: int = 1) -> dict[str, str]:
    """Génère un jeu de données de démonstration entièrement synthétique."""
    # Initialise le générateur aléatoire déterministe
    rng: random.Random = random.Random(seed)
    # Horodatage fixe de génération
    now: datetime = datetime(2026, 10, 17, tzinfo=UTC)
    # Liste des entités GeoJSON fictives
    features: list[ElementIncident] = []
    # Génère le nombre spécifié d'incidents
    for n in range(count):
        # Choisit une ville au hasard
        dept, city, lon, lat = rng.choice(CITIES)
        # Détermine aléatoirement si l'incident est localisé (85% de chances)
        located: bool = rng.random() > 0.15
        # Génère une date sur l'année écoulée
        day: date = date(2026, 10, 17) - timedelta(days=rng.randrange(365))
        # Choisit un statut pondéré
        status: StatutVerification = rng.choices(STATUSES, weights=[80, 10, 7, 3])[0]
        # Choisit un groupe fictif
        group: str = rng.choice(GROUPS)
        # Construit les propriétés de l'incident fictif
        props = ProprietesIncident(
            id=f"demo-{n:04d}",
            organization=f"Organisation fictive {n}",
            claimed_by=group,
            claim_label=f"Revendiqué par {group}",
            threat_type="ransomware",
            status=status,
            status_label=STATUS_LABELS[status],
            first_claim_date=day,
            sector=None,
            naf_section=rng.choice(SECTIONS),
            siren=None,
            commune=city if located else None,
            department=dept,
            location_precision="commune" if located else None,
            sources=(
                SourceExport.model_validate(
                    {
                        "name": "démo",
                        "type": "claim",
                        "url": f"https://demo.invalid/{n}",
                        "published_at": day,
                    }
                ),
            ),
        )
        # Positionne les coordonnées avec un léger bruit aléatoire
        geometry: GeometriePoint | None = None
        if located:
            coords = (
                round(lon + rng.uniform(-0.25, 0.25), 4),
                round(lat + rng.uniform(-0.2, 0.2), 4),
            )
            geometry = GeometriePoint(type="Point", coordinates=coords)
        # Ajoute la feature
        features.append(
            ElementIncident(type="Feature", id=props.id, geometry=geometry, properties=props)
        )
    # Liste des propriétés d'incidents
    incidents = [f.properties for f in features]
    # Instancie la collection GeoJSON
    collection = CollectionIncidents(
        type="FeatureCollection",
        generated_at=now,
        disclaimer=DISCLAIMER,
        attribution=ATTRIBUTION,
        features=tuple(features),
    )
    # Instancie le flux
    feed = Flux(
        generated_at=now,
        disclaimer=DISCLAIMER,
        attribution=ATTRIBUTION,
        incidents=tuple(incidents[:200]),
        vulnerabilities=(),
        advisories=(),
    )
    # Calcule les répartitions statistiques
    by: dict[str, dict[str, int]] = {
        "status": {},
        "dept": {},
        "month": {},
        "group": {},
        "sector": {},
    }
    for i in incidents:
        for key, value in (
            ("status", i.status),
            ("dept", i.department),
            ("month", i.first_claim_date.strftime("%Y-%m")),
            ("group", i.claimed_by),
            ("sector", i.naf_section),
        ):
            if value:
                by[key][value] = by[key].get(value, 0) + 1
    # Instancie les statistiques
    stats = Statistiques(
        generated_at=now,
        incidents_total=count,
        incidents_located=sum(1 for f in features if f.geometry),
        by_status=by["status"],
        by_department=by["dept"],
        by_month=dict(sorted(by["month"].items())),
        by_group=by["group"],
        by_sector=by["sector"],
        vulnerabilities_total=0,
        advisories_total=0,
        sources=(),
    )
    # Dictionnaire des modèles
    models = {"incidents.geojson": collection, "feed.json": feed, "stats.json": stats}
    # Sérialise en chaînes JSON
    return {name: model.model_dump_json() for name, model in models.items()}


def ecrire_demonstration(out_dir: Path, count: int = 1000) -> None:
    """Écrit les exports fictifs de démonstration dans le dossier spécifié."""
    # Crée le dossier cible
    out_dir.mkdir(parents=True, exist_ok=True)
    # Écrit chaque fichier démo
    for name, content in exports_demonstration(count).items():
        (out_dir / name).write_text(content, encoding="utf-8")
    # Valide la conformité des fichiers produits
    valider_exports(out_dir)
    # Dépose un fichier témoin DEMO
    (out_dir / "DEMO").write_text(json.dumps({"fictif": True, "count": count}), encoding="utf-8")
