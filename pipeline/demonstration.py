"""Données de démonstration **fictives** pour le développement du site et les tests de charge.

Les noms sont explicitement fictifs et les sources pointent vers le domaine réservé ``.invalid`` :
ces fichiers ne doivent jamais être publiés.
"""

# Sérialisation JSON
import json

# Génération de valeurs pseudo-aléatoires
import random
from dataclasses import asdict
from datetime import UTC, date, datetime, timedelta

# Manipulation de chemins de fichiers
from pathlib import Path
from typing import Any

from pydantic import HttpUrl, TypeAdapter

from pipeline.correlateur import IncidentAnalytique, calculer_synthese_analytique

# Fonction de validation des exports
from pipeline.exportation import valider_exports

# Modèles et dépôt nécessaires au peuplement isolé du jeu synthétique
from pipeline.modeles import AvisSecurite, StatutVerification, Vulnerabilite

# Modèles d'exportation statiques
from pipeline.modeles_export import (
    ATTRIBUTION,
    DISCLAIMER,
    STATUS_LABELS,
    ActeurMenaceExport,
    AlerteCritiqueExport,
    CollectionIncidents,
    ElementIncident,
    Flux,
    GeometriePoint,
    ProprietesIncident,
    ResumeDepartement,
    SourceExport,
    Statistiques,
)
from pipeline.stockage import Depot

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
_HTTP_URL: TypeAdapter[HttpUrl] = TypeAdapter(HttpUrl)


def exports_demonstration(count: int = 1000, seed: int = 42) -> dict[str, str]:
    """Génère un jeu de données de démonstration entièrement synthétique.

    Args:
        count: Nombre d'incidents fictifs à générer.
        seed: Graine du générateur pseudo-aléatoire pour la reproductibilité.

    Returns:
        Dictionnaire associant chaque nom de fichier exporté à son contenu JSON.
    """
    # Initialise le générateur aléatoire déterministe
    rng: random.Random = random.Random(seed)
    # Horodatage fixe de génération
    now: datetime = datetime(2026, 10, 17, tzinfo=UTC)
    # Liste des entités GeoJSON fictives
    features: list[ElementIncident] = []
    incidents_analytiques: list[IncidentAnalytique] = []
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
            location_precision="L2" if located else None,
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
        incidents_analytiques.append(
            IncidentAnalytique(
                id=f"demo-{n:04d}",
                department=dept,
                threat_type="ransomware",
                group=group,
                first_claim_date=day,
                verification_status=status,
                sector=None,
            )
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
    synthese = calculer_synthese_analytique(incidents_analytiques, now)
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
        departments_summary={
            department: ResumeDepartement(**asdict(statistique))
            for department, statistique in synthese.departments_summary.items()
        },
        top_threat_actors=tuple(
            ActeurMenaceExport(**asdict(actor)) for actor in synthese.top_threat_actors
        ),
        critical_alerts=tuple(
            AlerteCritiqueExport(**asdict(alert)) for alert in synthese.critical_alerts
        ),
        vulnerabilities_total=0,
        advisories_total=0,
        sources=(),
    )
    # Dictionnaire des modèles
    models = {"incidents.geojson": collection, "feed.json": feed, "stats.json": stats}
    # Sérialise en chaînes JSON
    return {name: model.model_dump_json() for name, model in models.items()}


def ecrire_demonstration(out_dir: Path, count: int = 1000, seed: int = 42) -> None:
    """Écrit les exports fictifs de démonstration dans le dossier spécifié.

    Args:
        out_dir: Répertoire de destination des exports synthétiques.
        count: Nombre d'incidents fictifs à produire.
        seed: Graine pseudo-aléatoire garantissant un jeu déterministe.
    """
    # Crée le dossier cible
    out_dir.mkdir(parents=True, exist_ok=True)
    # Écrit chaque fichier démo
    for name, content in exports_demonstration(count, seed).items():
        (out_dir / name).write_text(content, encoding="utf-8")
    # Valide la conformité des fichiers produits
    valider_exports(out_dir)
    # Dépose un fichier témoin DEMO
    (out_dir / "DEMO").write_text(json.dumps({"fictif": True, "count": count}), encoding="utf-8")


def peupler_depot_demo(depot: Depot, seed: int = 42) -> tuple[int, int, int]:
    """Ajoute 20 incidents, 30 vulnérabilités et 15 avis fictifs, sans accès réseau.

    Args:
        depot: Dépôt SQLite cible à alimenter en données de démonstration.
        seed: Graine pseudo-aléatoire garantissant des enregistrements reproductibles.

    Returns:
        Tuple ``(incidents_crees, vulnerabilites_creees, avis_crees)`` dans le dépôt.
    """
    rng = random.Random(seed)
    origine = date(2026, 10, 17)
    secteurs = ("Santé", "Collectivités locales", "Services publics", "Industrie")

    for index in range(20):
        identifiant = f"demo-incident-{index + 1:02d}"
        if depot.obtenir_incident(identifiant) is not None:
            continue
        groupe = GROUPS[index % len(GROUPS)]
        date_revendication = origine - timedelta(days=rng.randrange(365))
        organisation = f"Organisation fictive {index + 1:02d}"
        department, city, longitude, latitude = CITIES[index % len(CITIES)]
        localisee = index % 7 != 0
        organisation_id = depot.enregistrer_organisation(
            name=organisation,
            normalized_name=organisation.casefold(),
            domain=f"organisation-{index + 1:02d}.demo.invalid",
            sector=secteurs[index % len(secteurs)],
            commune_name=city,
            department_code=department,
            latitude=latitude if localisee else None,
            longitude=longitude if localisee else None,
            match_method="synthetic",
            match_confidence=1.0,
        )
        depot.creer_incident(
            identifiant_incident=identifiant,
            victim_name=organisation,
            normalized_name=organisation.casefold(),
            threat_type="ransomware",
            first_claim_date=date_revendication.isoformat(),
            verification_status="claimed",
            organization_id=organisation_id,
            group_name=groupe,
            claimed_sector=secteurs[index % len(secteurs)],
        )
        depot.ajouter_source_incident(
            identifiant_incident=identifiant,
            source_name="Démonstration synthétique",
            source_type="claim",
            url=f"https://demo.invalid/incidents/{index + 1:02d}",
            published_at=date_revendication.isoformat(),
        )

    for index in range(30):
        cve = f"CVE-2026-{9_000_000 + index}"
        depot.enregistrer_vulnerabilite(
            Vulnerabilite(
                cve_id=cve,
                vendor_project="Éditeur fictif",
                product=f"Produit de démonstration {index + 1:02d}",
                name=f"Vulnérabilité fictive {index + 1:02d}",
                short_description="Donnée synthétique réservée à la démonstration.",
                required_action="Aucune action réelle : enregistrement fictif.",
                date_added=origine - timedelta(days=index),
                known_ransomware_use=False,
                cwes=(),
                source_name="Démonstration (fictif)",
                source_url=_HTTP_URL.validate_python(f"https://demo.invalid/vulnerabilities/{cve}"),
            )
        )
    for index in range(15):
        cve = f"CVE-2026-{9_000_000 + index}"
        depot.enregistrer_avis(
            AvisSecurite(
                source_name="Démonstration (fictif)",
                kind="demo",
                title=f"Bulletin fictif {index + 1:02d}",
                url=_HTTP_URL.validate_python(f"https://demo.invalid/advisories/{index + 1:02d}"),
                published_at=origine - timedelta(days=index),
                excerpt="Publication synthétique, sans fait ni cible réelle.",
                cves=(cve,),
            )
        )

    depot.valider()
    return 20, 30, 15


def flux_demonstration(seed: int = 42) -> dict[str, Any]:
    """Génère des réponses HTTP fictives et déterministes pour les tests hors ligne.

    Args:
        seed: Graine pseudo-aléatoire garantissant un jeu déterministe.

    Returns:
        Dictionnaire associant chaque clé de flux (``ransomware_live``, ``cisa_kev``,
        ``cert_fr``) à une charge utile brute représentative sans aucune donnée réelle.
    """
    rng = random.Random(seed)
    origine = date(2026, 10, 17)
    secteurs = ("Santé", "Industrie", "Collectivités locales", "Services publics")

    victimes = [
        {
            "id": f"demo-rw-{index + 1:02d}",
            "victim": f"Organisation fictive {index + 1:02d}",
            "group": GROUPS[index % len(GROUPS)],
            "attackdate": (origine - timedelta(days=rng.randrange(15))).isoformat()
            + "T09:00:00+00:00",
            "country": "FR",
            "activity": secteurs[index % len(secteurs)],
            "website": f"https://organisation-{index + 1:02d}.demo.invalid",
            "permalink": f"https://www.ransomware.live/id/demo-rw-{index + 1:02d}",
        }
        for index in range(6)
    ]

    vulnerabilities = [
        {
            "cveID": f"CVE-2026-{9_000_000 + index}",
            "vendorProject": "Éditeur fictif",
            "product": f"Passerelle {index + 1:02d}",
            "vulnerabilityName": f"Faille de démonstration {index + 1:02d}",
            "dateAdded": (origine - timedelta(days=index)).isoformat(),
            "shortDescription": "Vulnérabilité synthétique utilisée hors ligne.",
            "requiredAction": "Appliquer le correctif simulé.",
            "dueDate": (origine + timedelta(days=14)).isoformat(),
            "knownRansomwareCampaignUse": "Known" if index == 0 else "Unknown",
            "cwes": ["CWE-94"],
        }
        for index in range(4)
    ]

    rss_items = "\n".join(
        f"""    <item>
      <title>Alerte démo CERTFR-2026-DEMO-{index + 1:03d} — CVE-2026-{9_000_000 + index}</title>
      <link>https://www.cert.ssi.gouv.fr/alerte/CERTFR-2026-DEMO-{index + 1:03d}/</link>
      <pubDate>Sat, 17 Oct 2026 08:00:00 +0000</pubDate>
      <description>Criticité : critique — PACS/DICOM CVE-2026-{9_000_000 + index}.</description>
    </item>"""
        for index in range(3)
    )
    cert_fr_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<rss version="2.0"><channel><title>CERT-FR Demo</title>\n'
        f"{rss_items}\n"
        "</channel></rss>\n"
    ).encode()

    return {
        "ransomware_live": victimes,
        "cisa_kev": {"vulnerabilities": vulnerabilities},
        "cert_fr": cert_fr_xml,
    }
