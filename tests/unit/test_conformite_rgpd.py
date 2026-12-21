"""Tests unitaires de conformité OSINT, RGPD, minimisation et moteur d'exclusion."""

import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path

import httpx

from pipeline.__main__ import construire_collecteurs
from pipeline.collecteurs.base import Collecteur, ElementCollecte
from pipeline.collecteurs.http import ClientHttpAsync
from pipeline.collecteurs.lanceur import executer_collecteur
from pipeline.configuration import Parametres
from pipeline.conformite import (
    CHEMIN_ALLOWLIST_DEFAUT,
    ExclusionEngine,
    auditer_conformite_sources,
    contient_pii,
    minimiser_charge_utile,
    purger_pii_texte,
)
from pipeline.securite import SecuriteDonnees
from pipeline.stockage import ouvrir_depot
from pipeline.stockage.exclusions import GestionExclusions

RACINE = Path(__file__).resolve().parents[2]


def test_sources_md_audit_passes_for_all_registered_collectors(tmp_path: Path) -> None:
    """Vérifie la validation croisée de SOURCES.md et la détection de fiches incomplètes.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
    """
    noms_collecteurs = [
        collecteur.nom_source for collecteur in construire_collecteurs(Parametres())
    ]
    assert auditer_conformite_sources(RACINE / "SOURCES.md", noms_collecteurs) == []

    incomplet = tmp_path / "SOURCES_INCOMPLET.md"
    incomplet.write_text(
        """# SOURCES
| name | URL | type | license or terms of use | reuse allowed | attribution | status | check date |
|---|---|---|---|---|---|---|---|
| Source Invalide | https://example.test | flux |  | non | aucune | pending | date-bad |
""",
        encoding="utf-8",
    )
    anomalies = auditer_conformite_sources(incomplet, ["Source Absente"])
    assert any("Licence" in msg for msg in anomalies)
    assert any("Statut invalide" in msg for msg in anomalies)
    assert any("Date de vérification invalide" in msg for msg in anomalies)
    assert any("Source Absente" in msg for msg in anomalies)


def test_exclusion_engine_blocks_allowlist_private_ranges_and_right_of_reply(
    tmp_path: Path,
) -> None:
    """Vérifie le blocage allowlist, plages privées/IPv6 et droit de suppression HMAC.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
    """
    moteur = ExclusionEngine(CHEMIN_ALLOWLIST_DEFAUT)
    assert moteur.is_excluded(None) is False
    assert moteur.is_excluded("   ") is False
    assert moteur.is_excluded("localhost") is True
    assert moteur.is_excluded("127.0.0.1") is True
    assert moteur.is_excluded("::1") is True
    assert moteur.is_excluded("safelist.invalid") is True
    assert moteur.is_excluded("sous.safelist.invalid") is True
    assert moteur.is_excluded("https://retrait-valide.invalid/fiche") is True
    assert moteur.is_excluded("192.168.1.42") is True
    assert moteur.is_excluded("10.0.0.5") is True
    assert moteur.is_excluded("::ffff:10.1.2.3") is True
    assert moteur.is_excluded("fe80::1") is True
    assert moteur.is_excluded("organisation-retiree-demo") is True
    assert moteur.is_excluded("exemple-industrie.fr") is False
    assert moteur.is_excluded("8.8.8.8") is False

    # Fichier absent / JSON invalide -> dégradation sûre sans exception.
    assert ExclusionEngine(tmp_path / "absent.json").is_excluded("8.8.8.8") is False
    corrompu = tmp_path / "corrompu.json"
    corrompu.write_text("{invalide", encoding="utf-8")
    assert ExclusionEngine(corrompu).is_excluded("8.8.8.8") is False

    # Droit de retrait persistant via HMAC + révocation.
    securite = SecuriteDonnees(b"cle-conformite-rgpd-test-32-octets")
    depot = ouvrir_depot(":memory:", securite=securite)
    try:
        moteur_persistant = ExclusionEngine(CHEMIN_ALLOWLIST_DEFAUT, depot=depot, securite=securite)
        assert moteur_persistant.is_excluded("victime-retiree.fr") is False
        exclusion_id = moteur_persistant.enregistrer_droit_retrait(
            "victime-retiree.fr",
            motif="Demande de retrait RGPD validée",
            identifiant_operateur="dpo-operateur",
        )
        assert exclusion_id is not None
        assert moteur_persistant.is_excluded("victime-retiree.fr") is True
        assert depot.conn.execute("SELECT count(*) FROM audit_log").fetchone()[0] == 1

        # Une nouvelle instance connectée au dépôt retrouve l'exclusion sans stocker le nom clair.
        moteur_recharge = ExclusionEngine(tmp_path / "absent.json", depot=depot, securite=securite)
        assert moteur_recharge.is_excluded("victime-retiree.fr") is True

        GestionExclusions(depot, securite).revoquer(
            exclusion_id, identifiant_operateur="dpo-operateur"
        )
        assert moteur_recharge.is_excluded("victime-retiree.fr") is False
    finally:
        depot.conn.close()


def test_rgpd_filter_purges_accidental_pii_and_preserves_public_metadata() -> None:
    """Démontre la détection et purge immédiate des PII tout en conservant les métadonnées."""
    payload_brut = {
        "victim": "Hôpital Régional",
        "siren": "267500452",
        "siret": "26750045200014",
        "cve": "CVE-2026-1234",
        "email": "jean.dupont@hopital.fr",
        "dirigeant": "Jean Dupont",
        "details": {
            "telephone": "06 12 34 56 78",
            "resume": (
                "Contact alice@exemple.org ou +33 1 42 68 55 00 depuis 192.168.1.50 "
                "et [2001:db8::1], IBAN FR7630006000011234567890189, "
                "Bearer abcdefghijklmnopqrstuvwx, NIR 1 85 02 75 123 456 78."
            ),
        },
        "tags": ["10.20.30.40", "ransomware"],
    }

    assert contient_pii(payload_brut) is True
    minimise = minimiser_charge_utile(payload_brut)

    assert "email" not in minimise
    assert "dirigeant" not in minimise
    assert "telephone" not in minimise["details"]
    assert minimise["victim"] == "Hôpital Régional"
    assert minimise["siren"] == "267500452"
    assert minimise["siret"] == "26750045200014"
    assert minimise["cve"] == "CVE-2026-1234"
    assert contient_pii(minimise) is False
    assert purger_pii_texte(None) == ""
    assert purger_pii_texte("Publication à 12:34:56 UTC pour SIRET 26750045200014") == (
        "Publication à 12:34:56 UTC pour SIRET 26750045200014"
    )


def test_collector_runner_applies_exclusion_engine_and_pii_purge(tmp_path: Path) -> None:
    """Vérifie le blocage allowlist et la purge PII avant enregistrement en base.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
    """
    sources_md = tmp_path / "SOURCES.md"
    sources_md.write_text(
        """# SOURCES

| name | URL | status (to verify / validated / rejected) | check date |
|---|---|---|---|
| CISA KEV | https://www.cisa.gov | validated | 2026-12-06 |
""",
        encoding="utf-8",
    )
    parametres = Parametres(
        fichier_sources=sources_md,
        delai_requete=0.0,
    )

    class CollecteurTestConformite(Collecteur):
        """Émet un élément allowlisté, une IP privée et un élément légitime pollué de PII."""

        nom_source = "CISA KEV"

        async def collecter(self, client_http: ClientHttpAsync) -> AsyncIterator[ElementCollecte]:
            """Émet des éléments mixtes sans appel réseau.

            Args:
                client_http: Client HTTP du collecteur.

            Yields:
                Éléments produits à partir de la réponse simulée.
            """
            yield ElementCollecte(
                external_id="https://safelist.invalid/incident",
                payload={"victim": "Organisation Safelist", "domain": "safelist.invalid"},
            )
            yield ElementCollecte(
                external_id="ioc-private",
                payload={"indicator": "192.168.0.10", "victim": "Réseau interne"},
            )
            yield ElementCollecte(
                external_id="legit-1",
                payload={
                    "victim": "Clinique Publique",
                    "domain": "clinique-publique.fr",
                    "email": "fuite@clinique-publique.fr",
                    "excerpt": "Alerte 06 11 22 33 44 et 8.8.8.8",
                },
            )

    depot = ouvrir_depot(":memory:")
    try:
        client = ClientHttpAsync(
            "ThreatMap-test",
            delai=0.0,
            transport=httpx.MockTransport(lambda req: httpx.Response(200, json={})),
        )
        resultat = asyncio.run(
            executer_collecteur(CollecteurTestConformite(parametres), depot, client_http=client)
        )
        assert resultat.status == "success"
        assert (resultat.items_seen, resultat.items_new) == (1, 1)

        enregistres = depot.lister_elements_bruts_non_traites("CISA KEV")
        assert len(enregistres) == 1
        assert enregistres[0].external_id == "legit-1"
        payload_stocke = json.loads(enregistres[0].payload)
        assert "email" not in payload_stocke
        assert contient_pii(payload_stocke) is False
        assert payload_stocke["victim"] == "Clinique Publique"
    finally:
        depot.conn.close()
