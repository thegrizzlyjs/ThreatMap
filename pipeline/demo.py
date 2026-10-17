"""Données de démonstration **fictives** pour le développement du site et les tests de charge.

Les noms sont explicitement fictifs et les sources pointent vers le domaine réservé ``.invalid`` :
ces fichiers ne doivent jamais être publiés.
"""

import json
import random
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from pipeline.export import validate_exports
from pipeline.export_models import (
    ATTRIBUTION,
    DISCLAIMER,
    STATUS_LABELS,
    ExportSource,
    Feed,
    IncidentCollection,
    IncidentFeature,
    IncidentProperties,
    PointGeometry,
    Stats,
)
from pipeline.models import VerificationStatus

CITIES = [
    ("75", "Paris", 2.347, 48.859), ("69", "Lyon", 4.836, 45.758),
    ("13", "Marseille", 5.405, 43.282),
    ("31", "Toulouse", 1.432, 43.604), ("33", "Bordeaux", -0.587, 44.851),
    ("59", "Lille", 3.047, 50.632), ("44", "Nantes", -1.555, 47.232),
    ("67", "Strasbourg", 7.768, 48.571), ("35", "Rennes", -1.681, 48.112),
    ("06", "Nice", 7.238, 43.712), ("34", "Montpellier", 3.869, 43.613),
    ("38", "Grenoble", 5.722, 45.182), ("21", "Dijon", 5.037, 47.323),
    ("29", "Brest", -4.503, 48.401), ("974", "Saint-Denis", 55.453, -20.890),
]
STATUSES: list[VerificationStatus] = ["claimed", "corroborated", "confirmed", "denied"]
GROUPS = ["groupe-alpha", "groupe-beta", "groupe-gamma", "groupe-delta"]
SECTIONS = ["C", "F", "G", "J", "M", "Q", "P"]


def demo_exports(count: int = 1000, seed: int = 1) -> dict[str, str]:
    rng = random.Random(seed)
    now = datetime(2026, 10, 17, tzinfo=UTC)
    features = []
    for n in range(count):
        dept, city, lon, lat = rng.choice(CITIES)
        located = rng.random() > 0.15
        day = date(2026, 10, 17) - timedelta(days=rng.randrange(365))
        status: VerificationStatus = rng.choices(STATUSES, weights=[80, 10, 7, 3])[0]
        group = rng.choice(GROUPS)
        props = IncidentProperties(
            id=f"demo-{n:04d}", organization=f"Organisation fictive {n}", claimed_by=group,
            claim_label=f"Revendiqué par {group}", threat_type="ransomware", status=status,
            status_label=STATUS_LABELS[status], first_claim_date=day, sector=None,
            naf_section=rng.choice(SECTIONS), siren=None, commune=city if located else None,
            department=dept, location_precision="commune" if located else None,
            sources=[ExportSource.model_validate({"name": "démo", "type": "claim",
                                                  "url": f"https://demo.invalid/{n}",
                                                  "published_at": day})],
        )
        geometry = None
        if located:
            coords = (round(lon + rng.uniform(-.25, .25), 4), round(lat + rng.uniform(-.2, .2), 4))
            geometry = PointGeometry(type="Point", coordinates=coords)
        features.append(IncidentFeature(type="Feature", geometry=geometry, properties=props))
    incidents = [f.properties for f in features]
    collection = IncidentCollection(type="FeatureCollection", generated_at=now,
                                    disclaimer=DISCLAIMER, attribution=ATTRIBUTION,
                                    features=features)
    feed = Feed(generated_at=now, disclaimer=DISCLAIMER, attribution=ATTRIBUTION,
                incidents=incidents[:200], vulnerabilities=[], advisories=[])
    by: dict[str, dict[str, int]] = {"status": {}, "dept": {}, "month": {}, "group": {},
                                     "sector": {}}
    for i in incidents:
        for key, value in (("status", i.status), ("dept", i.department),
                           ("month", i.first_claim_date.strftime("%Y-%m")),
                           ("group", i.claimed_by), ("sector", i.naf_section)):
            if value:
                by[key][value] = by[key].get(value, 0) + 1
    stats = Stats(generated_at=now, incidents_total=count,
                  incidents_located=sum(1 for f in features if f.geometry),
                  by_status=by["status"], by_department=by["dept"],
                  by_month=dict(sorted(by["month"].items())), by_group=by["group"],
                  by_sector=by["sector"], vulnerabilities_total=0, advisories_total=0, sources=[])
    models = {"incidents.geojson": collection, "feed.json": feed, "stats.json": stats}
    return {name: model.model_dump_json() for name, model in models.items()}


def write_demo(out_dir: Path, count: int = 1000) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, content in demo_exports(count).items():
        (out_dir / name).write_text(content, encoding="utf-8")
    validate_exports(out_dir)
    (out_dir / "DEMO").write_text(json.dumps({"fictif": True, "count": count}), encoding="utf-8")
