"""Exports statiques publics : incidents.geojson, feed.json et stats.json.

Seules des métadonnées publiques sont exportées : aucun contenu brut de source, aucune donnée
personnelle, et des coordonnées au niveau de la commune uniquement.
"""

# Sérialisation JSON
import json
import os
import tempfile

# Compteur d'éléments pour les agrégats statistiques
from collections import Counter
from collections.abc import Callable
from dataclasses import asdict, dataclass, field

# Gestion des dates et horodatages UTC
from datetime import UTC, date, datetime

# Manipulation des chemins de fichiers
from pathlib import Path
from typing import Any, TextIO

from pipeline.correlateur import IncidentAnalytique, calculer_synthese_analytique, recouper_avis_kev

# Modèles et constantes d'exportation
from pipeline.modeles_export import (
    ATTRIBUTION,
    DISCLAIMER,
    EXPORTS,
    STATUS_LABELS,
    CollectionIncidents,
    Departements,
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
from pipeline.stockage.enregistrements import EnregistrementIncident, EnregistrementOrganisation
from pipeline.validation import valider_donnees

# Limite du nombre d'éléments inclus dans feed.json
FEED_LIMIT: int = 200
# Répertoire où sont enregistrés les schémas JSON
SCHEMA_DIR: Path = Path(__file__).resolve().parent.parent / "schemas"


def _departements(now: datetime) -> Departements:
    """Charge le référentiel GeoJSON des départements et actualise son horodatage.

    Args:
        now: Horodatage à inscrire dans le référentiel.

    Returns:
        Collection validée et datée pour l'export.
    """
    reference = SCHEMA_DIR.parent / "web/geo/departements.geojson"
    return Departements.model_validate(
        {**json.loads(reference.read_text("utf-8")), "generated_at": now}
    )


def construire_elements(repo: Depot) -> list[ElementIncident]:
    """Construit la liste des entités GeoJSON à partir des incidents stockés.

    Args:
        repo: Dépôt SQLite contenant les incidents, organisations et sources.

    Returns:
        Liste des entités GeoJSON ``ElementIncident`` prêtes pour l'export.
    """
    return [_construire_element(repo, incident) for incident in repo.iterer_incidents()]


def _construire_element(
    repo: Depot,
    incident: EnregistrementIncident,
    organisation: EnregistrementOrganisation | None = None,
) -> ElementIncident:
    """Construit une Feature à partir d'un enregistrement d'incident.

    Args:
        repo: Dépôt SQLite du pipeline.
        incident: Incident à traiter.
        organisation: Organisation rattachée à l'incident.

    Returns:
        Entité GeoJSON de l'incident.
    """
    # Récupère l'organisation rattachée si existante
    org = organisation
    if org is None and incident.organization_id:
        org = repo.obtenir_organisation(incident.organization_id)
    precision = org.location_precision if org else None
    if org and precision is None and org.latitude is not None and org.longitude is not None:
        precision = "L2"
    located: bool = (
        org is not None
        and org.latitude is not None
        and org.longitude is not None
        and precision == "L2"
    )
    group: str | None = incident.group_name
    claim = f"claimed by {group}" if group else "claimed by unknown group"
    status_label = STATUS_LABELS[incident.verification_status]
    properties = ProprietesIncident(
        id=incident.id,
        organization=org.name if org else incident.victim_name,
        claimed_by=group,
        claim_label=f"{claim} — {status_label}",
        threat_type=incident.threat_type,
        status=incident.verification_status,  # type: ignore[arg-type]
        status_label=status_label,
        first_claim_date=incident.first_claim_date,  # type: ignore[arg-type]
        sector=incident.claimed_sector,
        naf_section=org.sector if org else None,
        siren=org.siren if org else None,
        commune=org.commune_name if org else None,
        department=org.department_code if org else None,
        location_precision=precision,
        sources=tuple(
            SourceExport.model_validate(
                {
                    "name": source.source_name,
                    "type": source.source_type,
                    "url": source.url,
                    "published_at": source.published_at[:10],
                }
            )
            for source in repo.lister_sources_incident(incident.id)
        ),
    )
    geometry: GeometriePoint | None = None
    if located and org and org.latitude is not None and org.longitude is not None:
        coordinates: tuple[float, float] = (round(org.longitude, 6), round(org.latitude, 6))
        geometry = GeometriePoint(type="Point", coordinates=coordinates)
    return ElementIncident(type="Feature", id=incident.id, geometry=geometry, properties=properties)


def construire_exports(repo: Depot, now: datetime | None = None) -> dict[str, str]:
    """Génère le contenu JSON textuel des quatre exports publics.

    Args:
        repo: Dépôt SQLite contenant les données consolidées.
        now: Horodatage UTC de génération (horloge courante par défaut).

    Returns:
        Dictionnaire associant chaque nom de fichier d'export à son JSON validé.
    """
    # Date et heure de génération
    now = now or datetime.now(UTC)
    # Construit la liste des features
    features: list[ElementIncident] = construire_elements(repo)
    # Extrait la liste des propriétés d'incidents
    incidents: list[ProprietesIncident] = [f.properties for f in features]
    incidents_analytiques = _construire_incidents_analytiques(repo)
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
        by_sector=dict(
            Counter(
                secteur
                for incident in incidents
                if (secteur := incident.sector or incident.naf_section) is not None
            )
        ),
        **_champs_synthese_analytique(incidents_analytiques, now),
        vulnerabilities_total=len(vulnerabilities),
        advisories_total=len(advisories),
        cert_kev_cves=recouper_avis_kev(advisories, vulnerabilities),
        sources=tuple(fraicheur(repo)),
    )
    # Regroupe les modèles instanciés
    models = {
        "incidents.geojson": collection,
        "feed.json": feed,
        "stats.json": stats,
        "departements.geojson": _departements(now),
    }
    # Sérialise chaque modèle en JSON indenté
    contents = {
        name: model.model_dump_json(indent=2, by_alias=True) for name, model in models.items()
    }
    for name, content in contents.items():
        valider_donnees(json.loads(content), SCHEMA_DIR / f"{name.split('.')[0]}.schema.json")
    return contents


def fraicheur(repo: Depot) -> list[FraicheurSource]:
    """Calcule l'état de fraîcheur et le dernier statut de chaque collecteur.

    Args:
        repo: Dépôt SQLite contenant l'historique des exécutions de collecte.

    Returns:
        Liste synthétique des états de fraîcheur par nom de source.
    """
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


@dataclass
class _AgregatsExport:
    """Accumule les compteurs publics et éléments exportables d'un parcours."""

    incidents_total: int = 0
    incidents_localises: int = 0
    par_statut: Counter[str] = field(default_factory=Counter)
    par_departement: Counter[str] = field(default_factory=Counter)
    par_mois: Counter[str] = field(default_factory=Counter)
    par_groupe: Counter[str] = field(default_factory=Counter)
    par_secteur: Counter[str] = field(default_factory=Counter)
    incidents_flux: list[ProprietesIncident] = field(default_factory=list)
    incidents_analytiques: list[IncidentAnalytique] = field(default_factory=list)


def _ajouter_agregats(
    feature: ElementIncident,
    agregats: _AgregatsExport,
    incident_analytique: IncidentAnalytique,
) -> None:
    """Ajoute un incident aux totaux, ventilations et listes d'export bornées.

    Args:
        feature: Entité GeoJSON associée à l'incident.
        agregats: Statistiques agrégées à intégrer.
        incident_analytique: Incident enrichi pour les calculs statistiques.
    """
    proprietes = feature.properties
    agregats.incidents_total += 1
    agregats.incidents_localises += int(feature.geometry is not None)
    agregats.par_statut[proprietes.status] += 1
    if proprietes.department:
        agregats.par_departement[proprietes.department] += 1
    agregats.par_mois[proprietes.first_claim_date.strftime("%Y-%m")] += 1
    if proprietes.claimed_by:
        agregats.par_groupe[proprietes.claimed_by] += 1
    secteur = proprietes.sector or proprietes.naf_section
    if secteur:
        agregats.par_secteur[secteur] += 1
    if len(agregats.incidents_flux) < FEED_LIMIT:
        agregats.incidents_flux.append(proprietes)
    agregats.incidents_analytiques.append(incident_analytique)


def _construire_incidents_analytiques(repo: Depot) -> list[IncidentAnalytique]:
    """Projette les incidents du dépôt sans exporter de données organisationnelles privées.

    Args:
        repo: Dépôt SQLite du pipeline.

    Returns:
        Incidents du dépôt préparés pour la synthèse.
    """
    projections: list[IncidentAnalytique] = []
    for incident in repo.iterer_incidents():
        organisation = (
            repo.obtenir_organisation(incident.organization_id)
            if incident.organization_id
            else None
        )
        projections.append(
            IncidentAnalytique(
                id=incident.id,
                department=organisation.department_code if organisation else None,
                threat_type=incident.threat_type,
                group=incident.group_name,
                first_claim_date=date.fromisoformat(incident.first_claim_date),
                verification_status=incident.verification_status,
                sector=(
                    organisation.secteur_macro or incident.claimed_sector or organisation.sector
                    if organisation
                    else incident.claimed_sector
                ),
                critical_sector_match=(
                    organisation.critical_sector_match if organisation else False
                ),
            )
        )
    return projections


def _incident_analytique(
    incident: EnregistrementIncident,
    feature: ElementIncident,
    organisation: EnregistrementOrganisation | None,
) -> IncidentAnalytique:
    """Crée la projection analytique associée à une feature GeoJSON.

    Args:
        incident: Incident à traiter.
        feature: Entité GeoJSON associée à l'incident.
        organisation: Organisation rattachée à l'incident.

    Returns:
        Représentation de l'incident destinée aux agrégations.
    """
    secteur: str | None = incident.claimed_sector
    critical_sector_match = False
    if organisation is not None:
        secteur = organisation.secteur_macro or incident.claimed_sector or organisation.sector
        critical_sector_match = organisation.critical_sector_match
    return IncidentAnalytique(
        id=incident.id,
        department=feature.properties.department,
        threat_type=incident.threat_type,
        group=incident.group_name,
        first_claim_date=date.fromisoformat(incident.first_claim_date),
        verification_status=incident.verification_status,
        sector=secteur,
        critical_sector_match=critical_sector_match,
    )


def _champs_synthese_analytique(
    incidents: list[IncidentAnalytique], generated_at: datetime
) -> dict[str, Any]:
    """Sérialise la synthèse typée pour l'intégrer aux statistiques publiques.

    Args:
        incidents: Incidents pris en compte dans le calcul.
        generated_at: Instant de génération de l'export.

    Returns:
        Champs statistiques à incorporer à l'export.
    """
    synthese = calculer_synthese_analytique(incidents, generated_at)
    return {
        "departments_summary": {
            department: asdict(statistique)
            for department, statistique in synthese.departments_summary.items()
        },
        "top_threat_actors": tuple(asdict(actor) for actor in synthese.top_threat_actors),
        "critical_alerts": tuple(asdict(alert) for alert in synthese.critical_alerts),
    }


def _creer_fichier_temporaire(destination: Path, ecrire: Callable[[TextIO], None]) -> Path:
    """Écrit et synchronise un fichier temporaire, en le supprimant en cas d'erreur.

    Args:
        destination: Chemin final de l'export.
        ecrire: Fonction chargée de remplir le fichier temporaire.

    Returns:
        Chemin du fichier écrit avant publication.
    """
    descripteur, nom_temporaire = tempfile.mkstemp(
        dir=destination.parent, prefix=f".{destination.name}.", suffix=".tmp"
    )
    temporaire = Path(nom_temporaire)
    try:
        with os.fdopen(descripteur, "w", encoding="utf-8", newline="") as fichier:
            ecrire(fichier)
            fichier.write("\n")
            fichier.flush()
            os.fsync(fichier.fileno())
        return temporaire
    except Exception:
        temporaire.unlink(missing_ok=True)
        raise


def _ecrire_geojson_temporaire(
    repo: Depot, destination: Path, generated_at: datetime
) -> tuple[Path, _AgregatsExport]:
    """Écrit un GeoJSON validé dans un fichier temporaire et calcule ses agrégats.

    Args:
        repo: Dépôt SQLite du pipeline.
        destination: Chemin final de l'export.
        generated_at: Instant de génération de l'export.

    Returns:
        Chemin du GeoJSON temporaire et agrégats calculés pendant l'écriture.
    """
    schema_path = SCHEMA_DIR / "incidents.schema.json"
    entete = CollectionIncidents(
        type="FeatureCollection",
        generated_at=generated_at,
        disclaimer=DISCLAIMER,
        attribution=ATTRIBUTION,
        features=(),
    ).model_dump(mode="json")
    valider_donnees(entete, schema_path)
    entete.pop("features")
    prefixe = json.dumps(entete, ensure_ascii=False, separators=(",", ":"))[:-1]
    prefixe += ',"features":['
    agregats = _AgregatsExport()

    def _ecrire(fichier: TextIO) -> None:
        """Sérialise et valide chaque incident pendant l'écriture du GeoJSON.

        Args:
            fichier: Flux de sortie de l'export.
        """
        fichier.write(prefixe)
        premiere_feature = True
        for incident in repo.iterer_incidents():
            organisation = (
                repo.obtenir_organisation(incident.organization_id)
                if incident.organization_id
                else None
            )
            feature = _construire_element(repo, incident, organisation)
            document = json.loads(feature.model_dump_json())
            valider_donnees(
                document,
                schema_path,
                reference="#/$defs/ElementIncident",
            )
            if not premiere_feature:
                fichier.write(",")
            fichier.write(feature.model_dump_json())
            premiere_feature = False
            _ajouter_agregats(
                feature,
                agregats,
                _incident_analytique(incident, feature, organisation),
            )
        fichier.write("]}")

    return _creer_fichier_temporaire(destination, _ecrire), agregats


def ecrire_exports(repo: Depot, out_dir: Path, now: datetime | None = None) -> list[Path]:
    """Génère les exports en parcours paginé puis les publie atomiquement.

    Args:
        repo: Dépôt SQLite source des incidents, vulnérabilités et avis.
        out_dir: Répertoire de publication des fichiers exportés.
        now: Horodatage UTC optionnel à inscrire dans les en-têtes d'export.

    Returns:
        Liste des chemins des fichiers d'export générés dans ``out_dir``.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    generated_at = now or datetime.now(UTC)
    chemins_temporaires: dict[str, Path] = {}
    try:
        chemin_geojson, agregats = _ecrire_geojson_temporaire(
            repo, out_dir / "incidents.geojson", generated_at
        )
        chemins_temporaires["incidents.geojson"] = chemin_geojson
        vulnerabilites = repo.lister_vulnerabilites()
        avis = repo.lister_avis()
        flux = Flux(
            generated_at=generated_at,
            disclaimer=DISCLAIMER,
            attribution=ATTRIBUTION,
            incidents=tuple(agregats.incidents_flux),
            vulnerabilities=tuple(vulnerabilites[:FEED_LIMIT]),
            advisories=tuple(avis[:FEED_LIMIT]),
        )
        stats = Statistiques(
            generated_at=generated_at,
            incidents_total=agregats.incidents_total,
            incidents_located=agregats.incidents_localises,
            by_status=dict(agregats.par_statut),
            by_department=dict(agregats.par_departement),
            by_month=dict(sorted(agregats.par_mois.items())),
            by_group=dict(agregats.par_groupe.most_common()),
            by_sector=dict(agregats.par_secteur),
            **_champs_synthese_analytique(agregats.incidents_analytiques, generated_at),
            vulnerabilities_total=len(vulnerabilites),
            advisories_total=len(avis),
            cert_kev_cves=recouper_avis_kev(avis, vulnerabilites),
            sources=tuple(fraicheur(repo)),
        )
        for name, model in (
            ("feed.json", flux),
            ("departements.geojson", _departements(generated_at)),
            ("stats.json", stats),
        ):
            schema_path = SCHEMA_DIR / f"{name.split('.')[0]}.schema.json"
            document = json.loads(model.model_dump_json(by_alias=True))
            valider_donnees(document, schema_path)

            def _ecrire_modele(
                fichier: TextIO, contenu: str = model.model_dump_json(by_alias=True)
            ) -> None:
                """Écrit le document JSON de modèle dans le flux fourni.

                Args:
                    fichier: Flux de sortie de l'export.
                    contenu: Modèle à sérialiser.
                """
                fichier.write(contenu)

            chemins_temporaires[name] = _creer_fichier_temporaire(out_dir / name, _ecrire_modele)
        for name, temporaire in chemins_temporaires.items():
            os.replace(temporaire, out_dir / name)
        descripteur = os.open(out_dir, os.O_RDONLY)
        try:
            os.fsync(descripteur)
        finally:
            os.close(descripteur)
    finally:
        for temporaire in chemins_temporaires.values():
            temporaire.unlink(missing_ok=True)
    return [out_dir / name for name in EXPORTS]


def valider_exports(out_dir: Path) -> None:
    """Lève une erreur si un fichier manque ou ne respecte pas son contrat.

    Args:
        out_dir: Répertoire contenant les fichiers d'export à contrôler.

    Raises:
        ValueError: Si les exports proviennent de générations différentes.
    """
    # Valide chaque fichier par rapport à son modèle Pydantic
    dates = set()
    for name, model in EXPORTS.items():
        contenu = (out_dir / name).read_text(encoding="utf-8")
        model.model_validate_json(contenu)
        dates.add(json.loads(contenu)["generated_at"])
        valider_donnees(json.loads(contenu), SCHEMA_DIR / f"{name.split('.')[0]}.schema.json")

    if len(dates) != 1:
        raise ValueError("Générations incohérentes dans les exports")


def schemas_export() -> dict[str, str]:
    """Génère les schémas JSON Schema pour chaque contrat d'export.

    Returns:
        Dictionnaire associant chaque nom de fichier schéma à son JSON formaté.
    """
    # Génère les schémas JSON au format texte indenté
    schemas: dict[str, str] = {}
    for name, model in EXPORTS.items():
        schema = model.model_json_schema()
        schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
        schemas[name.split(".")[0] + ".schema.json"] = (
            json.dumps(schema, indent=2, ensure_ascii=False) + "\n"
        )
    return schemas


def ecrire_schemas(directory: Path = SCHEMA_DIR) -> None:
    """Écrit les schémas JSON Schema dans le dossier cible.

    Args:
        directory: Répertoire de sortie des schémas JSON Schema.
    """
    # Crée le dossier de destination
    directory.mkdir(exist_ok=True)
    # Écrit chaque fichier de schéma
    for name, content in schemas_export().items():
        (directory / name).write_text(content, encoding="utf-8")
