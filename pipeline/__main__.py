"""Point d'entrée en ligne de commande : ``python -m pipeline <commande>``."""

import argparse
import logging
import sys

from pipeline.collectors.base import Collector
from pipeline.collectors.ransomware_live import RansomwareLiveCollector
from pipeline.collectors.runner import run_collector
from pipeline.config import Settings
from pipeline.storage import Repository, connect, migrate


def build_collectors(settings: Settings) -> list[Collector]:
    return [RansomwareLiveCollector(settings)]


def open_repo(settings: Settings) -> Repository:
    conn = connect(settings.db_path)
    migrate(conn)
    return Repository(conn)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m pipeline")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("migrate", help="Crée ou met à jour le schéma de la base")
    collect = commands.add_parser("collect", help="Exécute les collecteurs validés")
    collect.add_argument("sources", nargs="*", help="Noms de sources (par défaut : toutes)")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    settings = Settings.from_env()

    if args.command == "migrate":
        applied = migrate(connect(settings.db_path))
        print(f"Migrations appliquées : {applied or 'aucune'}")
        return 0

    if args.command == "collect":
        repo = open_repo(settings)
        wanted = {name.lower() for name in args.sources}
        for collector in build_collectors(settings):
            if wanted and collector.source_name.lower() not in wanted:
                continue
            result = run_collector(collector, repo)
            summary = f"{result.source}: {result.status}, {result.items_new} nouveaux"
            print(summary + (f" — {result.reason}" if result.reason else ""))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
