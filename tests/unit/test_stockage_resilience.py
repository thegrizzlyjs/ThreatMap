"""Tests unitaires complémentaires pour le stockage SQLite et la gestion des migrations."""

import sqlite3
from pathlib import Path

import pytest

from pipeline.stockage import (
    Depot,
    MoteurMigration,
    connecter,
    executer_avec_reprise_verrou,
    migrations_disponibles,
    ouvrir_depot,
)


def test_migrations_disponibles_validates_filenames_duplicates_and_sequence(
    tmp_path: Path,
) -> None:
    """Vérifie le rejet des scripts de migration mal nommés, dupliqués ou non contigus.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
    """
    mauvais_nom = tmp_path / "mauvais_nom"
    mauvais_nom.mkdir()
    (mauvais_nom / "bad_migration.sql").write_text("SELECT 1;", encoding="utf-8")
    with pytest.raises(RuntimeError, match="Nom de migration invalide"):
        migrations_disponibles(mauvais_nom)

    doublon = tmp_path / "doublon"
    doublon.mkdir()
    (doublon / "0001_a.sql").write_text("SELECT 1;", encoding="utf-8")
    (doublon / "0001_b.sql").write_text("SELECT 1;", encoding="utf-8")
    with pytest.raises(RuntimeError, match="même numéro"):
        migrations_disponibles(doublon)

    trou = tmp_path / "trou"
    trou.mkdir()
    (trou / "0002_skip.sql").write_text("SELECT 1;", encoding="utf-8")
    with pytest.raises(RuntimeError, match="continue à partir de 0001"):
        migrations_disponibles(trou)


def test_migration_engine_guards_and_sql_rollback(tmp_path: Path) -> None:
    """Vérifie la détection d'instructions incomplètes et les gardes transactionnelles.

    Args:
        tmp_path: Répertoire temporaire isolé du test.
    """
    dossier = tmp_path / "migrations"
    dossier.mkdir()
    (dossier / "0001_incomplete.sql").write_text("CREATE TABLE demo (id INTEGER", encoding="utf-8")

    conn = connecter(tmp_path / "incomplete.sqlite3")
    try:
        moteur = MoteurMigration(conn, dossier)
        with pytest.raises(ValueError, match="Instruction SQL incomplète"):
            moteur.migrer()
        assert not conn.in_transaction

        # Une transaction déjà ouverte bloque migrer().
        conn.execute("BEGIN IMMEDIATE")
        with pytest.raises(RuntimeError, match="transaction courante"):
            moteur.migrer()
        conn.rollback()
    finally:
        conn.close()

    # Migration historique manquante dans le répertoire courant -> RuntimeError.
    dossier_ok = tmp_path / "migrations_ok"
    dossier_ok.mkdir()
    (dossier_ok / "0001_init.sql").write_text("CREATE TABLE t1 (id INTEGER);", encoding="utf-8")
    (dossier_ok / "0002_step.sql").write_text("CREATE TABLE t2 (id INTEGER);", encoding="utf-8")
    conn_ok = connecter(tmp_path / "ok.sqlite3")
    try:
        assert MoteurMigration(conn_ok, dossier_ok).migrer() == 2
        (dossier_ok / "0002_step.sql").unlink()
        with pytest.raises(RuntimeError, match="Migration appliquée inconnue"):
            MoteurMigration(conn_ok, dossier_ok).migrer()
    finally:
        conn_ok.close()


def _echouer(message: str) -> None:
    """Lève une erreur simulée pour vérifier le rollback des savepoints.

    Args:
        message: Message attendu dans le scénario.

    Raises:
        RuntimeError: Systématiquement, afin de vérifier le retour arrière.
    """
    raise RuntimeError(message)


def test_depot_nested_savepoints_cache_ttl_and_lock_retry_errors(depot_isole: Depot) -> None:
    """Vérifie savepoints imbriqués, expiration TTL cache et validation d'arguments.

    Args:
        depot_isole: Dépôt SQLite en mémoire propre au test.
    """
    with depot_isole.transaction():
        depot_isole.inserer_element_brut(source="s", external_id="outer", payload="{}")
        with pytest.raises(RuntimeError, match="rollback interne"):
            with depot_isole.transaction():
                depot_isole.inserer_element_brut(source="s", external_id="inner", payload="{}")
                _echouer("rollback interne")
        with depot_isole.transaction():
            depot_isole.inserer_element_brut(source="s", external_id="inner-ok", payload="{}")

    restants = [item.external_id for item in depot_isole.lister_elements_bruts_non_traites("s")]
    assert restants == ["outer", "inner-ok"]

    assert depot_isole.rechercher_incidents() == []
    with pytest.raises(ValueError, match="taille de page"):
        list(depot_isole.iterer_incidents(taille_page=0))

    # Cache TTL expiré vs valide.
    depot_isole.enregistrer_cache("ns", "cle-expiree", "v1")
    depot_isole.conn.execute(
        "UPDATE lookup_cache SET fetched_at = '2020-01-01T00:00:00Z' "
        "WHERE cache_key = 'cle-expiree'"
    )
    assert depot_isole.obtenir_cache("ns", "cle-expiree", max_age_days=1) is None

    depot_isole.enregistrer_cache("ns", "cle-fraiche", "v2")
    assert depot_isole.obtenir_cache("ns", "cle-fraiche", max_age_days=30) == "v2"

    # Reprise de verrou : tentatives négatives et propagation immédiate d'erreurs non-verrou.
    with pytest.raises(ValueError, match="tentatives_max"):
        executer_avec_reprise_verrou(lambda: None, tentatives_max=-1)
    with pytest.raises(sqlite3.OperationalError, match="no such table"):
        executer_avec_reprise_verrou(
            lambda: (_ for _ in ()).throw(sqlite3.OperationalError("no such table: missing")),
            tentatives_max=3,
        )

    # Ouverture d'un dépôt avec sécurité HMAC.
    assert ouvrir_depot(":memory:").inserer_elements_bruts([]) == (0, 0)
