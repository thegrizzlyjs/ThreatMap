"""Exports statiques publics : incidents.geojson, feed.json et stats.json.

Seules des métadonnées publiques sont exportées : aucun contenu brut de source, aucune donnée
personnelle, et des coordonnées au niveau de la commune uniquement.
"""

import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from pipeline.export_models import (
    ATTRIBUTION,
    DISCLAIMER,
    EXPORTS,
    STATUS_LABELS,
    ExportSource,
    Feed,
    IncidentCollection,
    IncidentFeature,
    IncidentProperties,
    PointGeometry,
    SourceFreshness,
    Stats,
)
from pipeline.storage import Repository

FEED_LIMIT = 200
SCHEMA_DIR = Path(__file__).resolve().parent.parent / "schemas"


def build_features(repo: Repository) -> list[IncidentFeature]:
    features = []
    for incident in repo.list_incidents():
        org = repo.get_organization(incident.organization_id) if incident.organization_id else None
        located = org is not None and org.latitude is not None and org.longitude is not None
        group = incident.group_name
        claim = f"Revendiqué par {group}" if group else "Revendication d'origine inconnue"
        properties = IncidentProperties(
            id=incident.id,
            organization=org.name if org else incident.victim_name,
            claimed_by=group,
            claim_label=claim if incident.verification_status == "claimed" else claim + " ; "
            + STATUS_LABELS[incident.verification_status].lower(),
            threat_type=incident.threat_type,
            status=incident.verification_status,  # type: ignore[arg-type]
            status_label=STATUS_LABELS[incident.verification_status],
            first_claim_date=incident.first_claim_date,  # type: ignore[arg-type]
            sector=incident.claimed_sector,
            naf_section=org.sector if org else None,
            siren=org.siren if org else None,
            commune=org.commune_name if located and org else None,
            department=org.department_code if org else None,
            location_precision="commune" if located else None,
            sources=[
                ExportSource.model_validate(
                    {"name": s.source_name, "type": s.source_type, "url": s.url,
                     "published_at": s.published_at[:10]}
                )
                for s in repo.list_incident_sources(incident.id)
            ],
        )
        geometry = None
        if located and org and org.latitude is not None and org.longitude is not None:
            coords = (round(org.longitude, 4), round(org.latitude, 4))
            geometry = PointGeometry(type="Point", coordinates=coords)
        features.append(IncidentFeature(type="Feature", geometry=geometry, properties=properties))
    return features


def build_exports(repo: Repository, now: datetime | None = None) -> dict[str, str]:
    now = now or datetime.now(UTC)
    features = build_features(repo)
    incidents = [f.properties for f in features]
    vulnerabilities = repo.list_vulnerabilities()
    advisories = repo.list_advisories()
    collection = IncidentCollection(
        type="FeatureCollection", generated_at=now, disclaimer=DISCLAIMER,
        attribution=ATTRIBUTION, features=features,
    )
    feed = Feed(
        generated_at=now, disclaimer=DISCLAIMER, attribution=ATTRIBUTION,
        incidents=incidents[:FEED_LIMIT], vulnerabilities=vulnerabilities[:FEED_LIMIT],
        advisories=advisories[:FEED_LIMIT],
    )
    stats = Stats(
        generated_at=now,
        incidents_total=len(incidents),
        incidents_located=sum(1 for f in features if f.geometry),
        by_status=dict(Counter(i.status for i in incidents)),
        by_department=dict(Counter(i.department for i in incidents if i.department)),
        by_month=dict(sorted(Counter(i.first_claim_date.strftime("%Y-%m") for i in incidents)
                             .items())),
        by_group=dict(Counter(i.claimed_by for i in incidents if i.claimed_by).most_common()),
        by_sector=dict(Counter(i.naf_section for i in incidents if i.naf_section)),
        vulnerabilities_total=len(vulnerabilities),
        advisories_total=len(advisories),
        sources=freshness(repo),
    )
    models = {"incidents.geojson": collection, "feed.json": feed, "stats.json": stats}
    return {name: model.model_dump_json(indent=2) for name, model in models.items()}


def freshness(repo: Repository) -> list[SourceFreshness]:
    result: dict[str, SourceFreshness] = {}
    for run in sorted(repo.list_collector_runs(), key=lambda r: r.started_at):
        previous = result.get(run.source)
        last_success = previous.last_success if previous else None
        if run.status == "success" and run.finished_at:
            last_success = datetime.fromisoformat(run.finished_at)
        result[run.source] = SourceFreshness(
            source=run.source, last_success=last_success, last_status=run.status
        )
    return list(result.values())


def write_exports(repo: Repository, out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for name, content in build_exports(repo).items():
        path = out_dir / name
        path.write_text(content + "\n", encoding="utf-8")
        written.append(path)
    validate_exports(out_dir)
    return written


def validate_exports(out_dir: Path) -> None:
    """Lève une erreur si un fichier manque ou ne respecte pas son contrat."""
    for name, model in EXPORTS.items():
        model.model_validate_json((out_dir / name).read_text(encoding="utf-8"))


def schemas() -> dict[str, str]:
    return {
        name.split(".")[0] + ".schema.json": json.dumps(
            model.model_json_schema(), indent=2, ensure_ascii=False
        ) + "\n"
        for name, model in EXPORTS.items()
    }


def write_schemas(directory: Path = SCHEMA_DIR) -> None:
    directory.mkdir(exist_ok=True)
    for name, content in schemas().items():
        (directory / name).write_text(content, encoding="utf-8")
