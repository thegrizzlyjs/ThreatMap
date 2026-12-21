"""Tests unitaires approfondis pour le moteur de corrélation et de scoring."""

import math
from datetime import date, timedelta

import pytest
from pydantic import HttpUrl, TypeAdapter

from pipeline.correlateur import (
    CampagneCve,
    IncidentAnalytique,
    LienCorrelation,
    calculer_score_corroboration,
    calculer_synthese_analytique,
    correler_menaces_vulnerabilites,
    dedupliquer_indicateurs,
    normaliser_indicateur,
)
from pipeline.modeles import (
    AvisSecurite,
    DeclarationVictime,
    Incident,
    RevendicationAttaquant,
    SignalTechnique,
    SourceIncident,
    Vulnerabilite,
)


def _url(chemin: str) -> HttpUrl:
    """Valide une URL HTTPS de test sans accès réseau.

    Args:
        chemin: Chemin du fichier à lire.

    Returns:
        URL validée pour le scénario.
    """
    return TypeAdapter(HttpUrl).validate_python(chemin)


def test_correlation_models_enforce_invariants() -> None:
    """Vérifie la validation stricte des invariants de LienCorrelation et CampagneCve."""
    with pytest.raises(ValueError, match="entre 0 et 1"):
        LienCorrelation("inc-1", "inferred", "sector_exposure", math.nan)
    with pytest.raises(ValueError, match="entre 0 et 1"):
        LienCorrelation("inc-1", "inferred", "sector_exposure", 1.2)
    with pytest.raises(ValueError, match="score de 1.0"):
        LienCorrelation("inc-1", "explicit", "cve_explicit", 0.9, cve_id="CVE-2024-1000")
    with pytest.raises(ValueError, match="ne peut pas être inférée"):
        LienCorrelation("inc-1", "inferred", "cve_explicit", 0.8, cve_id="CVE-2024-1000")

    with pytest.raises(ValueError, match="précède"):
        CampagneCve(("LockBit",), "CVE-2023-4966", date(2024, 2, 1), date(2024, 1, 1))
    with pytest.raises(ValueError, match="entre 0 et 1"):
        CampagneCve(("LockBit",), "CVE-2023-4966", date(2024, 1, 1), date(2024, 2, 1), score=1.5)
    with pytest.raises(ValueError, match="CVE valide"):
        CampagneCve(("LockBit",), "INVALID", date(2024, 1, 1), date(2024, 2, 1))


def test_correlator_rejects_invalid_window_and_top_n() -> None:
    """Vérifie le rejet des paramètres négatifs ou nuls sur les fonctions principales."""
    with pytest.raises(ValueError, match="négative"):
        correler_menaces_vulnerabilites([], [], [], fenetre_jours=-1)
    with pytest.raises(ValueError, match="strictement positif"):
        calculer_synthese_analytique([], date(2026, 11, 1), top_n=0)


def test_correlator_handles_naf_divisions_severities_and_non_increasing_baselines() -> None:
    """Vérifie l'exposition sectorielle multi-divisions, sévérités fournies et tie-breaking."""
    ref = date(2026, 10, 15)
    incidents = [
        Incident(
            id="inc-energie",
            organization="Centrale Nord",
            sector="35.11Z",
            threat_type="ransomware",
            first_claim_date=ref,
        ),
        Incident(
            id="inc-admin",
            organization="Mairie Sud",
            sector="84.11Z",
            threat_type="ransomware",
            first_claim_date=ref,
        ),
        Incident(
            id="inc-telecom",
            organization="Opérateur Est",
            sector="62.01Z",
            threat_type="ransomware",
            first_claim_date=ref,
        ),
        Incident(
            id="inc-non-critique",
            organization="Commerce Ouest",
            sector="47.11D",
            threat_type="ransomware",
            first_claim_date=ref,
        ),
        Incident(
            id="inc-ddos",
            organization="Portail DDoS",
            sector="62.01Z",
            threat_type="ddos",
            first_claim_date=ref,
        ),
        # Crée une baseline élevée pour vérifier l'absence de corrélation hors hausse.
        *(
            Incident(
                id=f"inc-base-{idx}",
                organization=f"Hôpital {idx}",
                sector="86.10Z",
                threat_type="ransomware",
                first_claim_date=ref - timedelta(days=20 + idx),
            )
            for idx in range(3)
        ),
        Incident(
            id="inc-sante-faible",
            organization="Clinique Isolée",
            sector="86.10Z",
            threat_type="ransomware",
            first_claim_date=ref,
        ),
    ]
    avis_a = AvisSecurite(
        source_name="CERT-FR",
        kind="alerte",
        title="Alerte système de contrôle industriel et réseau de télécommunication",
        url=_url("https://www.cert.ssi.gouv.fr/alerte/CERTFR-2026-ALE-010/"),
        published_at=ref,
        excerpt="Citrix, SCADA et Microsoft Exchange.",
    )
    avis_b = AvisSecurite(
        source_name="CERT-FR",
        kind="alerte",
        title="Alerte complémentaire Citrix et SCADA",
        url=_url("https://www.cert.ssi.gouv.fr/alerte/CERTFR-2026-ALE-011/"),
        published_at=ref,
        excerpt="VPN SSL et PACS DICOM.",
    )
    avis_non_cert = AvisSecurite(
        source_name="CISA",
        kind="alerte",
        title="Alerte externe criticité : critique — SCADA",
        url=_url("https://www.cisa.gov/advisory-1"),
        published_at=ref,
        excerpt="SCADA",
    )
    severites = {
        str(avis_a.url): "critical",
        str(avis_b.url): "critique",
    }

    liens = correler_menaces_vulnerabilites(
        incidents,
        [avis_b, avis_a, avis_non_cert],
        [],
        severites_avis=severites,
    )

    ids_correl = {lien.incident_id for lien in liens}
    assert ids_correl == {"inc-energie", "inc-admin", "inc-telecom"}
    assert all(lien.advisory_urls == (str(avis_a.url),) for lien in liens)
    assert "inc-non-critique" not in ids_correl
    assert "inc-ddos" not in ids_correl
    assert "inc-sante-faible" not in ids_correl


def test_correlator_merges_duplicate_input_incidents_and_cve_case() -> None:
    """Vérifie la fusion déterministe des doublons d'incidents en entrée et la casse CVE."""
    ref = date(2023, 10, 15)
    kev = Vulnerabilite(
        cve_id="CVE-2023-4966",
        vendor_project="Citrix",
        product="NetScaler",
        name="Citrix Bleed",
        short_description="Faille critique.",
        required_action="Correctif requis.",
        date_added=date(2023, 10, 1),
        known_ransomware_use=True,
        source_name="CISA KEV",
        source_url=_url("https://www.cisa.gov/kev"),
    )
    inc_1 = Incident(
        id="inc-merge",
        organization="Clinique",
        threat_type="ransomware",
        group="",
        first_claim_date=ref,
        technical_signals=(
            SignalTechnique(signal_type="cve", detected_at=ref, cve_id="cve-2023-4966"),
        ),
    )
    inc_2 = Incident(
        id="inc-merge",
        organization="Clinique",
        threat_type="ransomware",
        group="LockBit 3.0",
        first_claim_date=ref - timedelta(days=1),
        sector="Santé",
    )

    liens = correler_menaces_vulnerabilites([inc_1, inc_2], [], [kev])
    assert len(liens) == 1
    assert liens[0].correlation_type == "explicit"
    assert liens[0].cve_id == "CVE-2023-4966"


def test_synthese_analytique_deduplication_priority_and_corroboration_edges() -> None:
    """Vérifie la priorité des statuts lors de la déduplication analytique et le scoring borné."""
    ref = date(2026, 11, 1)
    analytiques = [
        IncidentAnalytique("inc-1", None, "ransomware", "Alpha", ref, "claimed", None, False),
        IncidentAnalytique("inc-1", "75", "ransomware", "Alpha", ref, "confirmed", "Santé", True),
        IncidentAnalytique("inc-1", "75", "ransomware", "Alpha", ref, "denied", "Santé", False),
        IncidentAnalytique("inc-2", "2A", "ransomware", "Beta", ref, "confirmed", "Énergie", False),
        IncidentAnalytique(
            "inc-3",
            "69",
            "ransomware",
            "Beta",
            ref - timedelta(days=35),
            "confirmed",
            "Industrie Critique",
            False,
        ),
        IncidentAnalytique("inc-4", "13", "autre", "Gamma", ref, "confirmed", "Autre", False),
    ]
    synthese = calculer_synthese_analytique(analytiques, ref)
    assert "75" in synthese.departments_summary
    assert synthese.departments_summary["75"].active_incidents_count == 0
    assert synthese.departments_summary["2A"].index == 2.0
    assert synthese.departments_summary["2A"].trend_percentage == 100.0
    assert synthese.departments_summary["13"].index == 0.0

    # Score de corroboration : confirmation + démenti + plafonnement à 100.
    inc_max = Incident(
        id="inc-max",
        organization="Hôpital Public",
        domain="hopital-public.fr",
        siren="123456789",
        threat_type="ransomware",
        first_claim_date=ref,
        attacker_claims=(RevendicationAttaquant(group_name="LockBit", claim_date=ref),),
        technical_signals=(
            SignalTechnique(signal_type="cve", detected_at=ref, cve_id="CVE-2026-1000"),
            SignalTechnique(signal_type="bgp", detected_at=ref, source_feed="bgp-stream"),
            SignalTechnique(signal_type="infostealer", detected_at=ref),
        ),
        sources=(
            SourceIncident(url=_url("https://presse.example.fr/1"), type="media", date=ref),
            SourceIncident(
                url=_url("https://www.cert.ssi.gouv.fr/alerte/1"),
                type="official_authority",
                date=ref,
            ),
        ),
        victim_statements=(
            DeclarationVictime(published_at=ref, impact_acknowledged=False),
            DeclarationVictime(published_at=ref, impact_acknowledged=True),
        ),
    )
    score, justification, statut = calculer_score_corroboration(inc_max)
    assert score == 100
    assert statut == "confirmed"
    assert "Confirmation officielle" in justification

    # Aucun signal ni revendication -> claimed avec score 0.
    inc_vide = Incident(
        id="inc-vide",
        organization="Inconnue",
        threat_type="ransomware",
        first_claim_date=ref,
    )
    assert calculer_score_corroboration(inc_vide) == (0, "Aucun signal supplémentaire", "claimed")


def test_indicator_normalization_covers_ipv6_hashes_and_rejects_private_ranges() -> None:
    """Vérifie la normalisation stricte des IPv4/IPv6 publiques, hachages, CVE et domaines."""
    sha512 = "A" * 128
    assert normaliser_indicateur(sha512) == "a" * 128
    assert normaliser_indicateur("[2606:4700:4700::1111]") == "2606:4700:4700::1111"
    assert normaliser_indicateur("::1") is None
    assert normaliser_indicateur("169.254.169.254") is None
    assert normaliser_indicateur("fe80::1%eth0") is None
    assert normaliser_indicateur("pas un indicateur") is None
    assert normaliser_indicateur("localhost") is None
    assert dedupliquer_indicateurs(["", "null", "8.8.4.4", "https://8.8.4.4/"]) == ("8.8.4.4",)
