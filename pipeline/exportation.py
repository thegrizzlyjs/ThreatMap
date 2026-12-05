"""Exports statiques publics : incidents.geojson, feed.json et stats.json.

Seules des métadonnées publiques sont exportées : aucun contenu brut de source, aucune donnée
personnelle, et des coordonnées au niveau de la commune uniquement.
"""

# Sérialisation JSON
import json

# Compteur d'éléments pour les agrégats statistiques
from collections import Counter

# Gestion des dates et horodatages UTC
from datetime import UTC, datetime

# Manipulation des chemins de fichiers
from pathlib import Path

# Modèles et constantes d'exportation
from pipeline.modeles_export import (
    ATTRIBUTION,
    DISCLAIMER,
    EXPORTS,
    STATUS_LABELS,
    CollectionIncidents,
    ElementIncident,
    Flux,
    FraicheurSource,
    GeometriePoint,
    ProprietesIncident,
    SourceExport,
    Statistiques,
)

# Couche d'accès aux données
from pipeline.stockage import Depot

# Limite du nombre d'éléments inclus dans feed.json
FEED_LIMIT: int = 200
# Répertoire où sont enregistrés les schémas JSON
SCHEMA_DIR: Path = Path(__file__).resolve().parent.parent / "schemas"


def construire_elements(repo: Depot) -> list[ElementIncident]:
    """Construit la liste des entités GeoJSON à partir des incidents stockés."""
    # Liste des features GeoJSON
    features: list[ElementIncident] = []
    # Parcourt tous les incidents en base
    for incident in repo.lister_incidents():
        # Récupère l'organisation rattachée si existante
        org = (
            repo.obtenir_organisation(incident.organization_id)
            if incident.organization_id
            else None
        )
        # Indique si l'incident est géolocalisable au niveau de la commune
        located: bool = org is not None and org.latitude is not None and org.longitude is not None
        # Groupe d'attaquants
        group: str | None = incident.group_name
        # Libellé de revendication
        claim: str = f"Revendiqué par {group}" if group else "Revendication d'origine inconnue"
        # Construit les propriétés de l'incident
        properties = ProprietesIncident(
            id=incident.id,
            organization=org.name if org else incident.victim_name,
            claimed_by=group,
            claim_label=claim
            if incident.verification_status == "claimed"
            else claim + " ; " + STATUS_LABELS[incident.verification_status].lower(),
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
            sources=tuple(
                SourceExport.model_validate(
                    {
                        "name": s.source_name,
                        "type": s.source_type,
                        "url": s.url,
                        "published_at": s.published_at[:10],
                    }
                )
                for s in repo.lister_sources_incident(incident.id)
            ),
        )
        # Géométrie GeoJSON initiale à None
        geometry: GeometriePoint | None = None
        # Associe les coordonnées si l'incident est localisé
        if located and org and org.latitude is not None and org.longitude is not None:
            coords: tuple[float, float] = (round(org.longitude, 4), round(org.latitude, 4))
            geometry = GeometriePoint(type="Point", coordinates=coords)
        # Ajoute l'entité à la liste
        features.append(ElementIncident(type="Feature", geometry=geometry, properties=properties))
    # Retourne l'ensemble des entités GeoJSON
    return features


def construire_exports(repo: Depot, now: datetime | None = None) -> dict[str, str]:
    """Génère le contenu JSON textuel des trois exports publics."""
    # Date et heure de génération
    now = now or datetime.now(UTC)
    # Construit la liste des features
    features: list[ElementIncident] = construire_elements(repo)
    # Extrait la liste des propriétés d'incidents
    incidents: list[ProprietesIncident] = [f.properties for f in features]
    # Récupère les vulnérabilités et avis de sécurité
    vulnerabilities = repo.lister_vulnerabilites()
    advisories = repo.lister_avis()
    # Instancie le modèle GeoJSON
    collection = CollectionIncidents(
        type="FeatureCollection",
        generated_at=now,
        disclaimer=DISCLAIMER,
        attribution=ATTRIBUTION,
        features=tuple(features),
    )
    # Instancie le flux feed.json
    feed = Flux(
        generated_at=now,
        disclaimer=DISCLAIMER,
        attribution=ATTRIBUTION,
        incidents=tuple(incidents[:FEED_LIMIT]),
        vulnerabilities=tuple(vulnerabilities[:FEED_LIMIT]),
        advisories=tuple(advisories[:FEED_LIMIT]),
    )
    # Instancie les statistiques stats.json
    stats = Statistiques(
        generated_at=now,
        incidents_total=len(incidents),
        incidents_located=sum(1 for f in features if f.geometry),
        by_status=dict(Counter(i.status for i in incidents)),
        by_department=dict(Counter(i.department for i in incidents if i.department)),
        by_month=dict(
            sorted(Counter(i.first_claim_date.strftime("%Y-%m") for i in incidents).items())
        ),
        by_group=dict(Counter(i.claimed_by for i in incidents if i.claimed_by).most_common()),
        by_sector=dict(Counter(i.naf_section for i in incidents if i.naf_section)),
        vulnerabilities_total=len(vulnerabilities),
        advisories_total=len(advisories),
        sources=tuple(fraicheur(repo)),
    )
    # Regroupe les modèles instanciés
    models = {"incidents.geojson": collection, "feed.json": feed, "stats.json": stats}
    # Sérialise chaque modèle en JSON indenté
    return {name: model.model_dump_json(indent=2) for name, model in models.items()}


def fraicheur(repo: Depot) -> list[FraicheurSource]:
    """Calcule l'état de fraîcheur et le dernier statut de chaque collecteur."""
    # Dictionnaire des états par source
    result: dict[str, FraicheurSource] = {}
    # Parcourt les exécutions triées par date de début
    for run in sorted(repo.lister_executions_collecteurs(), key=lambda r: r.started_at):
        previous = result.get(run.source)
        last_success = previous.last_success if previous else None
        if run.status == "success" and run.finished_at:
            last_success = datetime.fromisoformat(run.finished_at)
        result[run.source] = FraicheurSource(
            source=run.source, last_success=last_success, last_status=run.status
        )
    # Retourne la liste des fraîcheurs
    return list(result.values())


def ecrire_exports(repo: Depot, out_dir: Path) -> list[Path]:
    """Génère, écrit sur disque et valide l'ensemble des fichiers d'export."""
    # Crée le dossier de destination si nécessaire
    out_dir.mkdir(parents=True, exist_ok=True)
    # Liste des chemins de fichiers écrits
    written: list[Path] = []
    # Écrit chaque fichier d'export
    for name, content in construire_exports(repo).items():
        path: Path = out_dir / name
        path.write_text(content + "\n", encoding="utf-8")
        written.append(path)
    # Valide la conformité des exports produits
    valider_exports(out_dir)
    marqueur_demo = out_dir / "DEMO"
    if marqueur_demo.exists():
        marqueur_demo.unlink()
    # Retourne la liste des fichiers créés
    return written


def valider_exports(out_dir: Path) -> None:
    """Lève une erreur si un fichier manque ou ne respecte pas son contrat."""
    # Valide chaque fichier par rapport à son modèle Pydantic
    for name, model in EXPORTS.items():
        model.model_validate_json((out_dir / name).read_text(encoding="utf-8"))


def schemas_export() -> dict[str, str]:
    """Génère les schémas JSON Schema pour chaque contrat d'export."""
    # Génère les schémas JSON au format texte indenté
    return {
        name.split(".")[0] + ".schema.json": json.dumps(
            model.model_json_schema(), indent=2, ensure_ascii=False
        )
        + "\n"
        for name, model in EXPORTS.items()
    }


def ecrire_schemas(directory: Path = SCHEMA_DIR) -> None:
    """Écrit les schémas JSON Schema dans le dossier cible."""
    # Crée le dossier de destination
    directory.mkdir(exist_ok=True)
    # Écrit chaque fichier de schéma
    for name, content in schemas_export().items():
        (directory / name).write_text(content, encoding="utf-8")
