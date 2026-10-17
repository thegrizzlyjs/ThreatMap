"""Point d'entrée en ligne de commande : ``python -m pipeline <commande>``."""

import argparse
import logging
import sys

from pipeline.advisories import build_advisories
from pipeline.collectors.base import Collector
from pipeline.collectors.cert_fr import CertFrCollector
from pipeline.collectors.cisa_kev import CisaKevCollector
from pipeline.collectors.http import Fetcher
from pipeline.collectors.ransomware_live import RansomwareLiveCollector
from pipeline.collectors.runner import run_collector
from pipeline.config import Settings
from pipeline.demo import write_demo
from pipeline.enrichment.companies import CompanyDirectory
from pipeline.enrichment.geocoding import CommuneGeocoder
from pipeline.enrichment.resolver import OrganizationResolver
from pipeline.export import validate_exports, write_exports, write_schemas
from pipeline.incidents import build_incidents
from pipeline.storage import Repository, connect, migrate
from pipeline.vulnerabilities import build_vulnerabilities


def build_collectors(settings: Settings) -> list[Collector]:
    return [
        RansomwareLiveCollector(settings),
        CisaKevCollector(settings),
        CertFrCollector(settings),
    ]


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
    build = commands.add_parser("build-incidents", help="Crée les incidents à partir du brut")
    build.add_argument("--no-resolve", action="store_true", help="Sans rattachement Sirene")
    export = commands.add_parser("export", help="Écrit et valide les exports statiques")
    export.add_argument("--schemas", action="store_true", help="Régénère aussi schemas/")
    commands.add_parser("validate-export", help="Valide les exports existants")
    demo = commands.add_parser("demo-export", help="Exports fictifs pour le développement")
    demo.add_argument("--count", type=int, default=1000)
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

    if args.command == "build-incidents":
        repo = open_repo(settings)
        fetcher = Fetcher(user_agent=settings.user_agent, max_retries=settings.max_retries,
                          timeout=settings.timeout, delay=settings.request_delay)
        resolver = None
        if not args.no_resolve:
            resolver = OrganizationResolver(
                CompanyDirectory(fetcher, repo), CommuneGeocoder(fetcher, repo)
            )
        with fetcher:
            report = build_incidents(repo, resolver)
        print(f"Incidents : {report}")
        print(f"Vulnérabilités KEV mises à jour : {build_vulnerabilities(repo)}")
        print(f"Publications CERT-FR mises à jour : {build_advisories(repo)}")
        return 0

    if args.command == "export":
        if args.schemas:
            write_schemas()
        for path in write_exports(open_repo(settings), settings.export_dir):
            print(f"Écrit : {path}")
        return 0

    if args.command == "demo-export":
        write_demo(settings.export_dir, args.count)
        print(f"Données fictives écrites dans {settings.export_dir} (à ne jamais publier)")
        return 0

    if args.command == "validate-export":
        validate_exports(settings.export_dir)
        print("Exports valides")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
