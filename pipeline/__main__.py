"""Point d'entrée en ligne de commande : ``python -m pipeline <commande>``."""

import argparse
import os
import sys

from pipeline.storage import connect, migrate

DEFAULT_DB_PATH = "data/cybercarte.sqlite3"


def db_path() -> str:
    return os.environ.get("CYBERCARTE_DB_PATH", DEFAULT_DB_PATH)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m pipeline")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("migrate", help="Crée ou met à jour le schéma de la base")
    args = parser.parse_args(argv)

    if args.command == "migrate":
        applied = migrate(connect(db_path()))
        print(f"Migrations appliquées : {applied or 'aucune'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
