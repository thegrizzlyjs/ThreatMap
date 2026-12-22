"""Tests des agrégats du tableau de bord statique."""

from datetime import UTC, date, datetime

from pipeline.data_engine import construire_tableau_bord, identifiant_page
from pipeline.modeles_export import Flux, Statistiques

DATE_REFERENCE = datetime(2026, 12, 6, 12, tzinfo=UTC)


def test_dashboard_metrics_and_cve_correlations_are_transparent() -> None:
    """Les métriques respectent les fenêtres et ne présentent pas une corrélation comme un fait."""
    features = [
        {
            "properties": {
                "first_claim_date": "2026-12-06",
                "status": "claimed",
                "department": "75",
            }
        },
        {
            "properties": {
                "first_claim_date": "2026-12-02",
                "status": "corroborated",
                "department": "69",
            }
        },
        {
            "properties": {
                "first_claim_date": "2026-12-06",
                "status": "denied",
                "department": "75",
            }
        },
        {
            "properties": {
                "first_claim_date": "2026-11-29",
                "status": "claimed",
                "department": "75",
            }
        },
    ]
    stats = Statistiques.model_validate(
        {
            "generated_at": DATE_REFERENCE,
            "incidents_total": 4,
            "incidents_located": 4,
            "by_status": {"claimed": 2, "corroborated": 1, "denied": 1},
            "by_department": {"75": 3, "69": 1},
            "by_month": {},
            "by_group": {},
            "by_sector": {"Santé": 8, "Énergie": 4, "Transport": 2},
            "departments_summary": {
                "75": {
                    "index": 5.2,
                    "status": "critical",
                    "active_incidents_count": 1,
                    "trend_percentage": 0,
                    "anomaly_score": 0,
                    "anomaly_detected": False,
                },
                "69": {
                    "index": 1.2,
                    "status": "normal",
                    "active_incidents_count": 1,
                    "trend_percentage": 0,
                    "anomaly_score": 0,
                    "anomaly_detected": False,
                },
            },
            "top_threat_actors": [],
            "critical_alerts": [
                {
                    "id": "ALT-20261206-example",
                    "severity": "CRITICAL",
                    "department": "75",
                    "sector": "Santé",
                    "summary": "Signal statistique de démonstration.",
                    "correlated_cve": ["CVE-2026-1234"],
                }
            ],
            "vulnerabilities_total": 1,
            "advisories_total": 1,
            "bulletin_totals": {},
            "sources": [],
        }
    )
    feed = Flux.model_validate(
        {
            "generated_at": DATE_REFERENCE,
            "disclaimer": "Une revendication n'est pas une confirmation.",
            "attribution": [],
            "incidents": [
                {
                    "id": "incident-public-1",
                    "organization": "Organisation publique",
                    "claimed_by": "Groupe public",
                    "claim_label": "Revendication",
                    "threat_type": "ransomware",
                    "status": "claimed",
                    "status_label": "Revendiqué (non confirmé)",
                    "first_claim_date": date(2026, 12, 6),
                    "sector": "Santé",
                    "naf_section": None,
                    "siren": None,
                    "commune": None,
                    "department": "75",
                    "location_precision": None,
                    "sources": [
                        {
                            "name": "Source publique",
                            "type": "official",
                            "url": "https://example.org/incident",
                            "published_at": date(2026, 12, 6),
                        }
                    ],
                }
            ],
            "vulnerabilities": [
                {
                    "cve_id": "CVE-2026-1234",
                    "vendor_project": "Projet public",
                    "product": "Produit",
                    "name": "Faille de démonstration",
                    "short_description": "Description courte.",
                    "required_action": "Appliquer le correctif.",
                    "date_added": date(2026, 12, 6),
                    "due_date": None,
                    "known_ransomware_use": True,
                    "cwes": [],
                    "source_name": "CISA KEV",
                    "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                }
            ],
            "bulletins": [],
            "advisories": [
                {
                    "source_name": "CERT-FR",
                    "kind": "avis",
                    "title": "Avis de démonstration",
                    "url": "https://www.cert.ssi.gouv.fr/avis/TEST/",
                    "published_at": date(2026, 12, 6),
                    "excerpt": "Résumé public court.",
                    "cves": ["CVE-2026-1234"],
                }
            ],
        }
    )

    tableau = construire_tableau_bord(features, stats, feed, DATE_REFERENCE)

    assert tableau.active_incidents == 2
    assert tableau.critical_incidents == 1
    assert tableau.classified_incidents == 2
    assert tableau.critical_share == 50.0
    assert [(sector.label, sector.count) for sector in tableau.top_sectors] == [
        ("Santé", 8),
        ("Énergie", 4),
        ("Transport", 2),
    ]
    assert tableau.alerts_today == 2
    assert {event.kind for event in tableau.events} == {
        "incident",
        "advisory",
        "kev",
        "critical-alert",
    }
    assert any(
        event.href == f"incidents/{identifiant_page('incident-public-1')}.html"
        for event in tableau.events
    )
    assert any(
        event.correlation_note is not None and "ne prouve pas" in event.correlation_note
        for event in tableau.events
    )
    assert any(
        event.kind == "critical-alert"
        and event.correlation_note is not None
        and "pas d'une confirmation" in event.correlation_note
        for event in tableau.events
    )

    incident_non_selectionne = feed.incidents[0].model_copy(
        update={"id": "incident-non-selectionne", "organization": "Non sélectionné"}
    )
    flux_etendu = feed.model_copy(update={"incidents": (*feed.incidents, incident_non_selectionne)})
    tableau_filtre = construire_tableau_bord(
        features[:1],
        stats,
        flux_etendu,
        DATE_REFERENCE,
        incidents_filtres=(feed.incidents[0],),
    )

    assert tableau_filtre.active_incidents == 1
    assert [(sector.label, sector.count) for sector in tableau_filtre.top_sectors] == [("Santé", 1)]
    assert [event.title for event in tableau_filtre.events if event.kind == "incident"] == [
        "Organisation publique"
    ]
    assert "Non sélectionné" not in {event.title for event in tableau_filtre.events}
    assert {event.kind for event in tableau_filtre.events} >= {
        "advisory",
        "kev",
        "critical-alert",
    }
