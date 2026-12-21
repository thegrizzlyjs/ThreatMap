"""Contrats du registre privé et du filtrage hors ligne."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from jsonschema.exceptions import ValidationError

from pipeline.conformite.exclusion_engine import ExclusionEngine
from pipeline.registre import ajouter, ecrire, revoquer
from pipeline.securite import SecuriteDonnees
from pipeline.stockage import ouvrir_depot
from pipeline.stockage.registre import SCHEMA, Registre, importer, lire, signer


def test_signature_schema_et_cle(tmp_path: Path) -> None:
    """Refuse le registre tronqué, une clé différente, une altération ou un champ libre."""
    assert json.loads(SCHEMA.read_text()) == Registre.model_json_schema()
    cle = SecuriteDonnees(uuid4().bytes)
    fichier = tmp_path / "registre.json"
    registre = signer((), cle)
    ecrire(fichier, registre, cle)
    assert lire(fichier, cle) == registre
    with pytest.raises(ValueError):
        lire(fichier, SecuriteDonnees(uuid4().bytes))
    registre = ajouter(registre, cle, "organization", "Exemple Industrie", "privacy", None)
    ecrire(fichier, registre, cle)
    assert "Exemple Industrie" not in fichier.read_text()
    texte = fichier.read_text()
    for invalide in (
        texte[:-4],
        texte.replace('"active"', '"revoked"'),
        texte.replace('"version":', '"extra": true, "version":'),
    ):
        fichier.write_text(invalide)
        with pytest.raises((ValueError, ValidationError)):
            lire(fichier, cle)
    with pytest.raises(ValueError):
        signer(registre.rules * 2, cle)
    with pytest.raises(ValueError):
        ajouter(registre, cle, "siren", "invalid", "privacy", None)


def test_filtrage_domaine_et_revocation(tmp_path: Path) -> None:
    """Applique les sous-domaines, la révocation, la réactivation et l'expiration."""
    cle = SecuriteDonnees(uuid4().bytes)
    registre = ajouter(signer((), cle), cle, "domain", "WWW.Exemple.fr", "privacy", None)
    regle = registre.rules[0]
    fichier = tmp_path / "registre.json"

    def verifier(document: Registre, exclu: bool) -> None:
        ecrire(fichier, document, cle)
        depot = ouvrir_depot(securite=cle)
        try:
            importer(fichier, depot)
            moteur = ExclusionEngine(depot=depot)
            assert moteur.est_element_exclu("id", {"website": "https://a.exemple.fr/"}) is exclu
            assert not moteur.est_element_exclu("id", {"domain": "autreexemple.fr"})
            with pytest.raises(ValueError):
                importer(fichier, depot)
        finally:
            depot.conn.close()

    verifier(registre, True)
    revoque = revoquer(registre, cle, regle.id)
    verifier(revoque, False)
    reactive = ajouter(revoque, cle, "domain", "exemple.fr", "privacy", None)
    assert reactive.rules[0].id == regle.id
    verifier(reactive, True)
    hier = datetime.now(UTC) - timedelta(days=1)
    expire = regle.model_copy(update={"created_at": hier - timedelta(days=1), "expires_at": hier})
    verifier(signer((expire,), cle), False)


def test_commande_privee(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Vérifie le cycle de retrait privé sans recopier la cible ni dans Git ni dans les logs."""
    import io
    import sys

    from pipeline.registre import principal

    fichier = tmp_path / "registre.json"
    cle = uuid4().hex
    monkeypatch.setenv("THREATMAP_HMAC_KEY", cle)
    commande = ["registre", "--file", str(fichier)]
    monkeypatch.setattr(sys, "argv", [*commande, "init"])
    assert principal() == 0
    assert principal() == 1
    cible = "Exemple Industrie"
    monkeypatch.setattr(sys, "stdin", io.StringIO(cible + "\n"))
    monkeypatch.setattr(
        sys, "argv", [*commande, "exclude", "--type", "organization", "--reason", "privacy"]
    )
    assert principal() == 0
    identifiant = lire(fichier, SecuriteDonnees(cle.encode())).rules[0].id
    monkeypatch.setattr(sys, "argv", [*commande, "revoke", str(identifiant)])
    assert principal() == 0
    assert lire(fichier, SecuriteDonnees(cle.encode())).rules[0].status == "revoked"
    sorties = capsys.readouterr()
    for texte in [sorties.out, sorties.err, fichier.read_text()]:
        assert cible not in texte
        assert cle not in texte
