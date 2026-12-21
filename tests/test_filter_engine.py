"""Tests du filtrage multicritères validé du tableau de bord."""

from datetime import UTC, date, datetime

from pipeline.filter_engine import (
    FiltresValides,
    construire_options_filtres,
    filtrer_incidents,
    valider_filtres,
)
from pipeline.modeles_export import (
    ElementIncident,
    ProprietesIncident,
    ResumeDepartement,
    SourceExport,
    Statistiques,
)

DATE_REFERENCE = date(2026, 12, 6)


def _incident(
    identifiant: str,
    jour: date,
    department: str,
    sector: str | None,
    naf_section: str | None,
    claimed_by: str | None,
    status: str,
) -> ElementIncident:
    """Construit un incident d'export valide pour les scénarios de filtre.

    Args:
        identifiant: Identifiant de la donnée simulée.
        jour: Date de référence du scénario.
        department: Code départemental de l'incident.
        sector: Secteur d'activité simulé.
        naf_section: Section de la nomenclature NAF.
        claimed_by: Groupe revendiquant l'incident.
        status: Statut de la résolution.

    Returns:
        Entité GeoJSON du scénario de filtrage.
    """
    statut_labels = {
        "claimed": "Revendiqué (non confirmé)",
        "corroborated": "Corroboré",
        "confirmed": "Confirmé",
        "denied": "Démenti",
    }
    proprietes = ProprietesIncident(
        id=identifiant,
        organization=f"Organisation {identifiant}",
        claimed_by=claimed_by,
        claim_label="Revendication publique",
        threat_type="ransomware",
        status=status,  # type: ignore[arg-type]
        status_label=statut_labels[status],
        first_claim_date=jour,
        sector=sector,
        naf_section=naf_section,
        siren=None,
        commune=None,
        department=department,
        location_precision=None,
        sources=(
            SourceExport.model_validate(
                {
                    "name": "Source publique",
                    "type": "official",
                    "url": "https://example.org/source",
                    "published_at": jour,
                }
            ),
        ),
    )
    return ElementIncident(type="Feature", id=identifiant, geometry=None, properties=proprietes)


def _stats() -> Statistiques:
    """Fournit des niveaux Bloc 3 indépendants du statut de vérification.

    Returns:
        Statistiques servant à construire les options du filtre.
    """
    return Statistiques(
        generated_at=datetime(2026, 12, 6, tzinfo=UTC),
        incidents_total=3,
        incidents_located=0,
        by_status={"claimed": 1, "confirmed": 1, "denied": 1},
        by_department={"75": 1, "69": 1, "2A": 1},
        by_month={},
        by_group={},
        by_sector={},
        departments_summary={
            "75": ResumeDepartement(
                index=5.0,
                status="critical",
                active_incidents_count=1,
                trend_percentage=0,
                anomaly_score=0,
                anomaly_detected=False,
            ),
            "69": ResumeDepartement(
                index=1.0,
                status="normal",
                active_incidents_count=1,
                trend_percentage=0,
                anomaly_score=0,
                anomaly_detected=False,
            ),
            "2A": ResumeDepartement(
                index=3.0,
                status="warning",
                active_incidents_count=1,
                trend_percentage=0,
                anomaly_score=0,
                anomaly_detected=False,
            ),
        },
        top_threat_actors=(),
        critical_alerts=(),
        vulnerabilities_total=0,
        advisories_total=0,
        sources=(),
    )


def _incidents() -> tuple[ElementIncident, ...]:
    """Prépare un jeu d’incidents pour tester les combinaisons de filtres.

    Returns:
        Incidents de référence couvrant plusieurs dates et secteurs.
    """
    return (
        _incident(
            "sante-recent",
            DATE_REFERENCE,
            "75",
            "Santé",
            "Q",
            "Groupe A",
            "claimed",
        ),
        _incident(
            "education-week",
            date(2026, 12, 1),
            "69",
            None,
            "P",
            "Groupe B",
            "confirmed",
        ),
        _incident(
            "industry-month",
            date(2026, 11, 8),
            "2A",
            "Industrie",
            "C",
            "Groupe A",
            "denied",
        ),
    )


def _ids(incidents: tuple[ElementIncident, ...]) -> set[str]:
    """Extrait les identifiants pour comparer les résultats indépendamment de leur ordre.

    Args:
        incidents: Incidents pris en compte dans le calcul.

    Returns:
        Ensemble des identifiants présents dans la sélection.
    """
    return {incident.id for incident in incidents}


def test_options_are_derived_from_validated_incidents_and_bloc3_summaries() -> None:
    """Vérifie l'extraction des options de filtres depuis les incidents et statistiques."""
    incidents = _incidents()

    options = construire_options_filtres(incidents, _stats())

    assert [option.value for option in options.departments] == ["2A", "69", "75"]
    assert {option.value for option in options.sectors} == {
        "sante",
        "education",
        "industrie",
    }
    assert {option.value for option in options.groups} == {"Groupe A", "Groupe B"}
    assert {option.value for option in options.statuses} == {
        "claimed",
        "confirmed",
        "denied",
    }
    assert {option.value for option in options.severities} == {
        "critical",
        "normal",
        "warning",
    }


def test_periods_use_inclusive_calendar_dates_and_all_keeps_every_incident() -> None:
    """Vérifie l'inclusion calendaire des fenêtres temporelles de filtrage."""
    incidents = _incidents()
    options = construire_options_filtres(incidents, _stats())

    assert _ids(
        filtrer_incidents(
            incidents,
            valider_filtres(options, period="24h"),
            _stats(),
            DATE_REFERENCE,
        )
    ) == {"sante-recent"}
    assert _ids(
        filtrer_incidents(
            incidents,
            valider_filtres(options, period="7d"),
            _stats(),
            DATE_REFERENCE,
        )
    ) == {"sante-recent", "education-week"}
    assert _ids(
        filtrer_incidents(
            incidents,
            valider_filtres(options, period="30d"),
            _stats(),
            DATE_REFERENCE,
        )
    ) == {"sante-recent", "education-week", "industry-month"}
    assert (
        len(
            filtrer_incidents(
                incidents,
                valider_filtres(options, period="all"),
                _stats(),
                DATE_REFERENCE,
            )
        )
        == 3
    )


def test_multi_values_are_or_within_department_sector_and_group_categories() -> None:
    """Vérifie la logique OU intra-catégorie pour départements, secteurs et groupes."""
    incidents = _incidents()
    options = construire_options_filtres(incidents, _stats())
    filters = valider_filtres(
        options,
        departments=("75", "69"),
        sectors=("sante", "education"),
        groups=("groupe a", "Groupe B"),
    )

    assert _ids(filtrer_incidents(incidents, filters, _stats(), DATE_REFERENCE)) == {
        "sante-recent",
        "education-week",
    }


def test_sector_normalization_uses_declared_sector_or_naf_fallback() -> None:
    """Vérifie la normalisation de secteur avec repli sur la section NAF."""
    incidents = _incidents()
    options = construire_options_filtres(incidents, _stats())

    health = filtrer_incidents(
        incidents,
        valider_filtres(options, sectors=("sante",)),
        _stats(),
        DATE_REFERENCE,
    )
    education = filtrer_incidents(
        incidents,
        valider_filtres(options, sectors=("education",)),
        _stats(),
        DATE_REFERENCE,
    )

    assert _ids(health) == {"sante-recent"}
    assert _ids(education) == {"education-week"}


def test_status_and_departmental_tension_are_separate_and_combine_with_and() -> None:
    """Vérifie la combinaison ET entre statut d'incident et tension départementale."""
    incidents = _incidents()
    options = construire_options_filtres(incidents, _stats())

    claimed = filtrer_incidents(
        incidents,
        valider_filtres(options, statuses=("claimed",)),
        _stats(),
        DATE_REFERENCE,
    )
    critical = filtrer_incidents(
        incidents,
        valider_filtres(options, severities=("critical",)),
        _stats(),
        DATE_REFERENCE,
    )
    combined = filtrer_incidents(
        incidents,
        valider_filtres(options, statuses=("claimed",), severities=("critical",)),
        _stats(),
        DATE_REFERENCE,
    )

    assert _ids(claimed) == {"sante-recent"}
    assert _ids(critical) == {"sante-recent"}
    assert _ids(combined) == {"sante-recent"}
    assert isinstance(valider_filtres(options), FiltresValides)


def test_categories_are_anded_and_unknown_query_values_are_ignored() -> None:
    """Vérifie le filtrage ET inter-catégories et l'ignorance des valeurs inconnues."""
    incidents = _incidents()
    options = construire_options_filtres(incidents, _stats())
    filters = valider_filtres(
        options,
        period="forever",
        departments=("999", "75"),
        sectors=("unknown-sector", "sante"),
        groups=("unknown-group",),
        statuses=("not-a-status", "claimed"),
        severities=("extreme", "critical"),
    )

    assert filters.period == "all"
    assert filters.departments == ("75",)
    assert filters.sectors == ("sante",)
    assert filters.groups == ()
    assert filters.statuses == ("claimed",)
    assert filters.severities == ("critical",)
    assert _ids(filtrer_incidents(incidents, filters, _stats(), DATE_REFERENCE)) == {"sante-recent"}


def test_empty_filters_return_all_incidents() -> None:
    """Vérifie qu'aucun filtre actif ne retourne l'ensemble des incidents."""
    incidents = _incidents()
    options = construire_options_filtres(incidents, _stats())

    assert _ids(
        filtrer_incidents(incidents, valider_filtres(options), _stats(), DATE_REFERENCE)
    ) == {"sante-recent", "education-week", "industry-month"}
