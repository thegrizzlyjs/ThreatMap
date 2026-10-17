"""Point d'entrée en ligne de commande : ``python -m pipeline <commande>``."""

# Module pour analyser les arguments de la ligne de commande
import argparse

# Module de journalisation des événements
import logging

# Module système pour interagir avec l'interpréteur
import sys

# Fonction de construction des avis de sécurité
from pipeline.advisories import build_advisories

# Classe de base abstraite pour les collecteurs
from pipeline.collectors.base import Collector

# Collecteur pour le flux CERT-FR
from pipeline.collectors.cert_fr import CertFrCollector

# Collecteur pour le flux CISA KEV
from pipeline.collectors.cisa_kev import CisaKevCollector

# Client HTTP robuste avec gestion du cache et des retries
from pipeline.collectors.http import Fetcher

# Collecteur pour l'API Ransomware.live
from pipeline.collectors.ransomware_live import RansomwareLiveCollector

# Fonction d'exécution orchestrée d'un collecteur
from pipeline.collectors.runner import run_collector

# Modèle de configuration par variables d'environnement
from pipeline.config import Settings

# Générateur de fausses données pour les démonstrations
from pipeline.demo import write_demo

# Répertoire d'entreprises pour la réconciliation Sirene
from pipeline.enrichment.companies import CompanyDirectory

# Géocodeur de communes françaises
from pipeline.enrichment.geocoding import CommuneGeocoder

# Résolveur consolidant l'enrichissement des organisations
from pipeline.enrichment.resolver import OrganizationResolver

# Fonctions d'exportation et de validation des schémas JSON
from pipeline.export import validate_exports, write_exports, write_schemas

# Fonction de consolidation des incidents depuis les données brutes
from pipeline.incidents import build_incidents

# Accès à la base de données et gestionnaire de migrations
from pipeline.storage import Repository, connect, migrate

# Fonction de mise à jour du catalogue de vulnérabilités
from pipeline.vulnerabilities import build_vulnerabilities


def build_collectors(settings: Settings) -> list[Collector]:
    """Construit et retourne la liste de tous les collecteurs configurés."""
    # Instancie et retourne les collecteurs disponibles
    return [
        # Collecteur des revendications de rançongiciels
        RansomwareLiveCollector(settings),
        # Collecteur des vulnérabilités CISA KEV
        CisaKevCollector(settings),
        # Collecteur des avis et alertes du CERT-FR
        CertFrCollector(settings),
    ]


def open_repo(settings: Settings) -> Repository:
    """Ouvre la base de données SQLite, applique les migrations et retourne le repository."""
    # Ouvre ou initialise la connexion SQLite
    conn = connect(settings.db_path)
    # Exécute les migrations de schéma manquantes
    migrate(conn)
    # Retourne l'instance du repository
    return Repository(conn)


def main(argv: list[str] | None = None) -> int:
    """Point d'entrée principal analysant la CLI et dispatchant les commandes."""
    # Instancie le parseur d'arguments CLI
    parser = argparse.ArgumentParser(prog="python -m pipeline")
    # Définit le conteneur de sous-commandes obligatoires
    commands = parser.add_subparsers(dest="command", required=True)
    # Commande pour migrer la base de données
    commands.add_parser("migrate", help="Crée ou met à jour le schéma de la base")
    # Commande pour exécuter les collecteurs
    collect = commands.add_parser("collect", help="Exécute les collecteurs validés")
    # Argument optionnel pour restreindre aux sources spécifiées
    collect.add_argument("sources", nargs="*", help="Noms de sources (par défaut : toutes)")
    # Commande pour compiler les incidents
    build = commands.add_parser("build-incidents", help="Crée les incidents à partir du brut")
    # Option pour désactiver la résolution Sirene
    build.add_argument("--no-resolve", action="store_true", help="Sans rattachement Sirene")
    # Commande pour exporter les fichiers GeoJSON/JSON
    export = commands.add_parser("export", help="Écrit et valide les exports statiques")
    # Option pour exporter également les schémas JSON
    export.add_argument("--schemas", action="store_true", help="Régénère aussi schemas/")
    # Commande pour valider la conformité des exports
    commands.add_parser("validate-export", help="Valide les exports existants")
    # Commande pour générer un jeu de données de test
    demo = commands.add_parser("demo-export", help="Exports fictifs pour le développement")
    # Nombre d'incidents fictifs à générer
    demo.add_argument("--count", type=int, default=1000)
    # Analyse les arguments reçus
    args = parser.parse_args(argv)

    # Configure le format et le niveau de log
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    # Charge la configuration depuis les variables d'environnement
    settings = Settings.from_env()

    # Traitement de la sous-commande 'migrate'
    if args.command == "migrate":
        # Applique les migrations et récupère la liste des scripts appliqués
        applied = migrate(connect(settings.db_path))
        # Affiche le résumé des migrations appliquées
        print(f"Migrations appliquées : {applied or 'aucune'}")
        # Termine avec succès
        return 0

    # Traitement de la sous-commande 'collect'
    if args.command == "collect":
        # Ouvre le repository
        repo = open_repo(settings)
        # Normalise les noms des sources demandées
        wanted = {name.lower() for name in args.sources}
        # Parcourt l'ensemble des collecteurs
        for collector in build_collectors(settings):
            # Ignore le collecteur s'il ne fait pas partie du filtre
            if wanted and collector.source_name.lower() not in wanted:
                continue
            # Exécute le collecteur
            result = run_collector(collector, repo)
            # Prépare le message récapitulatif
            summary = f"{result.source}: {result.status}, {result.items_new} nouveaux"
            # Affiche le résultat avec la raison éventuelle
            print(summary + (f" — {result.reason}" if result.reason else ""))
        # Termine avec succès
        return 0

    # Traitement de la sous-commande 'build-incidents'
    if args.command == "build-incidents":
        # Ouvre le repository
        repo = open_repo(settings)
        # Instancie le client HTTP pour l'enrichissement
        fetcher = Fetcher(user_agent=settings.user_agent, max_retries=settings.max_retries,
                          timeout=settings.timeout, delay=settings.request_delay)
        # Initialise le résolveur à None
        resolver = None
        # Configure le résolveur d'organisation si l'option no-resolve n'est pas passée
        if not args.no_resolve:
            # Construit le résolveur avec les annuaires d'entreprises et de géocodage
            resolver = OrganizationResolver(
                CompanyDirectory(fetcher, repo), CommuneGeocoder(fetcher, repo)
            )
        # Exécute la construction dans le contexte du fetcher HTTP
        with fetcher:
            # Agrège et construit les incidents consolidés
            report = build_incidents(repo, resolver)
        # Affiche le bilan des incidents
        print(f"Incidents : {report}")
        # Met à jour les vulnérabilités KEV et affiche le bilan
        print(f"Vulnérabilités KEV mises à jour : {build_vulnerabilities(repo)}")
        # Met à jour les avis CERT-FR et affiche le bilan
        print(f"Publications CERT-FR mises à jour : {build_advisories(repo)}")
        # Termine avec succès
        return 0

    # Traitement de la sous-commande 'export'
    if args.command == "export":
        # Écrit les schémas JSON si demandé
        if args.schemas:
            write_schemas()
        # Génère tous les fichiers d'exportation statiques
        for path in write_exports(open_repo(settings), settings.export_dir):
            # Affiche chaque fichier produit
            print(f"Écrit : {path}")
        # Termine avec succès
        return 0

    # Traitement de la sous-commande 'demo-export'
    if args.command == "demo-export":
        # Génère des données de démonstration fictives
        write_demo(settings.export_dir, args.count)
        # Avertit l'utilisateur que ces données ne doivent pas être diffusées
        print(f"Données fictives écrites dans {settings.export_dir} (à ne jamais publier)")
        # Termine avec succès
        return 0

    # Traitement de la sous-commande 'validate-export'
    if args.command == "validate-export":
        # Valide la conformité JSON Schema des exports
        validate_exports(settings.export_dir)
        # Confirme la validité des exports
        print("Exports valides")
        # Termine avec succès
        return 0
    # Commande non reconnue
    return 1


# Point d'entrée direct lors de l'exécution du script
if __name__ == "__main__":
    # Exécute main et quitte avec le code de retour approprié
    sys.exit(main())
