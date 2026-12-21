from datetime import date, timedelta
from time import perf_counter

from pydantic import HttpUrl, TypeAdapter

from pipeline.correlateur import (
    IncidentAnalytique,
    calculer_synthese_analytique,
    correler_menaces_vulnerabilites,
)
from pipeline.modeles import (
    AvisSecurite,
    Incident,
    SignalTechnique,
    Vulnerabilite,
)


def incident(
    identifiant: str,
    *,
    secteur: str | None = "Santé",
    jour: date = date(2026, 10, 10),
    groupe: str = "Autre",
    cves: tuple[str, ...] = (),
) -> Incident:
    """Construit un incident de test.

    Args:
        identifiant: Identifiant de la donnée simulée.
        secteur: Secteur d'activité de l'organisation.
        jour: Date de référence du scénario.
        groupe: Groupe à l'origine de la revendication.
        cves: Identifiants CVE cités dans l'avis.

    Returns:
        Incident avec les attributs du scénario.
    """
    return Incident(
        id=identifiant,
        organization=f"Organisation {identifiant}",
        sector=secteur,
        threat_type="ransomware",
        group=groupe,
        first_claim_date=jour,
        technical_signals=tuple(
            SignalTechnique(signal_type="cve_reported", detected_at=jour, cve_id=cve)
            for cve in cves
        ),
    )


def avis(
    identifiant: str,
    *,
    jour: date = date(2026, 10, 10),
    titre: str = "Avis CERT-FR",
    cves: tuple[str, ...] = (),
) -> AvisSecurite:
    """Construit un avis de sécurité de test.

    Args:
        identifiant: Identifiant de la donnée simulée.
        jour: Date de référence du scénario.
        titre: Titre de l'avis simulé.
        cves: Identifiants CVE cités dans l'avis.

    Returns:
        Avis de sécurité fictif.
    """
    return AvisSecurite(
        source_name="CERT-FR",
        kind="alerte",
        title=titre,
        url=TypeAdapter(HttpUrl).validate_python(
            f"https://www.cert.ssi.gouv.fr/alerte/{identifiant}/"
        ),
        published_at=jour,
        excerpt="Résumé public court.",
        cves=cves,
    )


def vulnerabilite(cve: str) -> Vulnerabilite:
    """Construit une vulnérabilité de test.

    Args:
        cve: Identifiant de vulnérabilité du scénario.

    Returns:
        Fiche de vulnérabilité du catalogue de test.
    """
    return Vulnerabilite(
        cve_id=cve,
        vendor_project="Citrix",
        product="NetScaler ADC",
        name="Citrix Bleed",
        short_description="Vulnérabilité connue.",
        required_action="Appliquer les correctifs du fournisseur.",
        date_added=date(2023, 10, 1),
        known_ransomware_use=True,
        source_name="CISA KEV",
        source_url=TypeAdapter(HttpUrl).validate_python(
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
        ),
    )


def test_jointure_cve_explicite_est_exacte_et_lie_avis_et_kev() -> None:
    """Vérifie le comportement attendu par le scénario."""
    cve = "CVE-2023-4966"
    resultats = correler_menaces_vulnerabilites(
        [incident("exact", cves=(cve, cve + "0"))],
        [avis("CERTFR-2024-ALE-001", cves=(cve,))],
        [vulnerabilite(cve)],
    )

    assert len(resultats) == 1
    lien = resultats[0]
    assert lien.incident_id == "exact"
    assert lien.correlation_type == "explicit"
    assert lien.correlation_reason == "cve_explicit"
    assert lien.cve_id == cve
    assert lien.advisory_urls == ("https://www.cert.ssi.gouv.fr/alerte/CERTFR-2024-ALE-001/",)
    assert lien.score == 1.0


def test_cve_absente_du_kev_ne_produit_pas_de_lien_explicite() -> None:
    """Vérifie le comportement attendu par le scénario."""
    assert (
        correler_menaces_vulnerabilites(
            [incident("sans-kev", cves=("CVE-2023-4966",))],
            [avis("CERTFR-2024-ALE-001", cves=("CVE-2023-4966",))],
            [],
        )
        == ()
    )


def test_campagne_lockbit_produit_un_cve_inferred_sans_confirmer_l_incident() -> None:
    """Vérifie le comportement attendu par le scénario."""
    cve = "CVE-2023-4966"
    victime = incident("lockbit", secteur=None, jour=date(2023, 10, 15), groupe="LockBit 3.0")
    liens = correler_menaces_vulnerabilites([victime], [], [vulnerabilite(cve)])

    assert len(liens) == 1
    assert liens[0].correlation_type == "inferred"
    assert liens[0].correlation_reason == "cve_inferred"
    assert liens[0].cve_inferred == cve
    assert 0.0 <= liens[0].score <= 1.0
    assert victime.verification_status == "claimed"


def test_exposition_sectorielle_exige_critique_et_hausse_dans_les_14_jours() -> None:
    """Vérifie le comportement attendu par le scénario."""
    target = avis(
        "CERTFR-2026-ALE-001",
        titre="Alerte CERT-FR — criticité : critique — PACS/DICOM",
    )
    incidents = [
        incident("sante-a", jour=date(2026, 10, 10)),
        incident("sante-b", jour=date(2026, 10, 24)),
        incident("hors-fenetre", jour=date(2026, 10, 25)),
    ]

    liens = correler_menaces_vulnerabilites(incidents, [target], [])

    assert {lien.incident_id for lien in liens} == {"sante-a", "sante-b"}
    assert all(lien.correlation_type == "inferred" for lien in liens)
    assert all(lien.correlation_reason == "sector_exposure" for lien in liens)
    assert all(lien.advisory_urls == (str(target.url),) for lien in liens)
    assert all(0.0 <= lien.score <= 1.0 for lien in liens)


def test_exposition_sectorielle_ne_devine_pas_la_severite_critique() -> None:
    """Vérifie le comportement attendu par le scénario."""
    target = avis("CERTFR-2026-ALE-002", titre="Alerte CERT-FR — PACS/DICOM")
    resultats = correler_menaces_vulnerabilites([incident("sante")], [target], [])

    assert resultats == ()


def test_correlateur_supporte_10000_incidents_et_2000_avis() -> None:
    """Vérifie le comportement attendu par le scénario."""
    origine = date(2024, 1, 1)
    incidents = [
        incident(f"i-{index}", jour=origine + timedelta(days=index % 700))
        for index in range(10_000)
    ]
    avis_cert = [
        avis(
            f"CERTFR-2025-ALE-{index:04d}",
            jour=origine + timedelta(days=index % 700),
            titre="Alerte — criticité : critique — PACS/DICOM",
        )
        for index in range(2_000)
    ]

    debut = perf_counter()
    correler_menaces_vulnerabilites(incidents, avis_cert, [])
    duree = perf_counter() - debut

    assert duree < 5.0


def analytique(
    identifiant: str,
    jour: date,
    *,
    department: str | None = "75",
    threat_type: str = "ransomware",
    group: str | None = "LockBit",
    status: str = "confirmed",
    sector: str | None = "Santé",
    critical: bool = False,
) -> IncidentAnalytique:
    """Construit un incident analytique de test.

    Args:
        identifiant: Identifiant de la donnée simulée.
        jour: Date de référence du scénario.
        department: Code départemental de l'incident.
        threat_type: Type de menace simulé.
        group: Groupe à l'origine de la revendication.
        status: Statut de la résolution.
        sector: Secteur d'activité simulé.
        critical: Indique si le secteur est critique.

    Returns:
        Incident utilisable dans les calculs statistiques.
    """
    return IncidentAnalytique(
        id=identifiant,
        department=department,
        threat_type=threat_type,
        group=group,
        first_claim_date=jour,
        verification_status=status,
        sector=sector,
        critical_sector_match=critical,
    )


def test_synthese_applique_les_poids_et_la_demi_vie_sans_indices_negatifs() -> None:
    """Vérifie le comportement attendu par le scénario."""
    reference = date(2026, 11, 1)
    result = calculer_synthese_analytique(
        [
            analytique("health", reference),
            analytique("industry", reference - timedelta(days=14), sector="Industrie"),
            analytique("ddos", reference, threat_type="ddos", sector="Collectivités"),
            analytique("claim", reference, status="claimed"),
            analytique("future", reference + timedelta(days=1)),
            analytique("invalid-department", reference, department="20"),
        ],
        reference,
    )

    department = result.departments_summary["75"]
    assert department.index == 3.1
    assert department.status == "warning"
    assert department.index >= 0
    assert department.active_incidents_count == 3
    assert set(result.departments_summary) == {"75"}


def test_anomalie_exige_deux_evenements_et_respecte_la_garde_historique() -> None:
    """Vérifie le comportement attendu par le scénario."""
    reference = date(2026, 11, 1)
    result = calculer_synthese_analytique(
        [
            analytique("current-a", reference),
            analytique("current-b", reference - timedelta(days=1)),
            analytique("guard-a", reference - timedelta(days=7)),
            analytique("guard-b", reference - timedelta(days=8)),
        ],
        reference,
    )

    department = result.departments_summary["75"]
    assert department.active_incidents_count == 2
    assert department.anomaly_detected
    assert department.anomaly_score >= 2.0
    assert len(result.critical_alerts) == 1
    assert "revendications non confirmées" in result.critical_alerts[0].summary
    assert result.critical_alerts[0].correlated_cve == ()


def test_anomalie_ne_se_declenche_pas_avec_un_seul_evenement_recent() -> None:
    """Vérifie le comportement attendu par le scénario."""
    reference = date(2026, 11, 1)
    result = calculer_synthese_analytique([analytique("single", reference)], reference)

    assert not result.departments_summary["75"].anomaly_detected
    assert result.critical_alerts == ()


def test_top_acteurs_compare_volumes_et_rangs_avec_attribution_explicitement_prudente() -> None:
    """Vérifie le comportement attendu par le scénario."""
    reference = date(2026, 11, 1)
    incidents = [
        *(analytique(f"lockbit-now-{index}", reference, group="LockBit") for index in range(2)),
        *(
            analytique(
                f"lockbit-before-{index}",
                reference - timedelta(days=8),
                group="LockBit",
            )
            for index in range(3)
        ),
        *(analytique(f"alpha-now-{index}", reference, group="Alpha") for index in range(4)),
        analytique("alpha-before", reference - timedelta(days=8), group="Alpha"),
    ]

    result = calculer_synthese_analytique(incidents, reference)
    lockbit = next(actor for actor in result.top_threat_actors if "LockBit" in actor.actor)
    alpha = next(actor for actor in result.top_threat_actors if "Alpha" in actor.actor)

    assert lockbit.actor == "claimed by LockBit [status: claimed]"
    assert (lockbit.attacks_7d, lockbit.attacks_30d) == (2, 5)
    assert lockbit.rank_change_7d == -1
    assert lockbit.volume_change_7d_percentage == -33.33
    assert lockbit.trend == "decreasing"
    assert alpha.volume_change_7d_percentage == 300.0
    assert alpha.trend == "increasing"
