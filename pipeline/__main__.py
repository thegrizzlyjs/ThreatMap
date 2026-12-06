"""Point d'entrée en ligne de commande : ``python -m pipeline <commande>``."""

# Module pour analyser les arguments de la ligne de commande
import argparse

# Exécution du pipeline de collecte asynchrone
import asyncio
import logging

# Module système pour interagir avec l'interpréteur
import sys

# Fonction de construction des avis de sécurité
from pipeline.avis import construire_avis
from pipeline.collecteurs.anssi_enisa import CollecteurCertEu, CollecteurEuvd

# Classe de base abstraite pour les collecteurs
from pipeline.collecteurs.base import Collecteur

# Collecteur pour le flux CERT-FR
from pipeline.collecteurs.cert_fr import CollecteurCertFr

# Collecteur pour le flux CISA KEV
from pipeline.collecteurs.cisa_kev import CollecteurCisaKev

# Client HTTP robuste avec gestion du cache et des retries
from pipeline.collecteurs.http import ClientHttp

# Résultat des exécutions concurrentes
from pipeline.collecteurs.lanceur import ResultatExecution
from pipeline.collecteurs.misp_feed import CollecteurMispCertFr, CollecteurMispCircl
from pipeline.collecteurs.nvd_cve import CollecteurNvdCve

# Collecteur pour l'API Ransomware.live
from pipeline.collecteurs.ransomware_live import CollecteurRansomwareLive

# Modèle de configuration par variables d'environnement
from pipeline.configuration import Parametres

# Générateur de fausses données pour les démonstrations
from pipeline.demonstration import ecrire_demonstration

# Répertoire d'entreprises pour la réconciliation Sirene
from pipeline.enrichissement.entreprises import RepertoireEntreprises

# Géocodeur de communes françaises
from pipeline.enrichissement.geocodage import GeocodeurCommunes

# Résolveur consolidant l'enrichissement des organisations
from pipeline.enrichissement.resoluteur import ResouteurOrganisations

# Fonctions d'exportation et de validation des schémas JSON
from pipeline.exportation import ecrire_exports, ecrire_schemas, valider_exports

# Fonction de consolidation des incidents depuis les données brutes
from pipeline.incidents import construire_incidents
from pipeline.lanceur import executer_collecteurs
from pipeline.observabilite.logger import configurer_journalisation
from pipeline.observabilite.metrics import METRIQUES, servir_metrics
from pipeline.rendu_web import ecrire_site
from pipeline.securite import SecuriteDonnees
from pipeline.sources import est_source_validee

# Accès à la base de données et gestionnaire de migrations
from pipeline.stockage import Depot, connecter, migrer

# Fonction de mise à jour du catalogue de vulnérabilités
from pipeline.vulnerabilites import construire_vulnerabilites

logger = logging.getLogger(__name__)


def construire_collecteurs(parametres: Parametres) -> list[Collecteur]:
    """Construit la liste de tous les collecteurs configurés.

    Args:
        parametres: Configuration globale injectée dans chaque collecteur.

    Returns:
        Liste ordonnée des collecteurs prêts à être filtrés et exécutés.
    """
    # Instancie et retourne les collecteurs disponibles
    return [
        # Collecteur des revendications de rançongiciels
        CollecteurRansomwareLive(parametres),
        # Collecteur des vulnérabilités CISA KEV
        CollecteurCisaKev(parametres),
        # Collecteur des avis et alertes du CERT-FR
        CollecteurCertFr(parametres),
        # Connecteurs additionnels, conservés inactifs jusqu'à validation des sources
        CollecteurNvdCve(parametres),
        CollecteurMispCircl(parametres),
        CollecteurMispCertFr(parametres),
        CollecteurEuvd(parametres),
        CollecteurCertEu(parametres),
    ]


def ouvrir_depot(parametres: Parametres) -> Depot:
    """Ouvre la base SQLite, applique les migrations et retourne le dépôt.

    Args:
        parametres: Paramètres fournissant le chemin de base et la clé HMAC.

    Returns:
        Instance de dépôt initialisée sur la base migrée.
    """
    # Ouvre ou initialise la connexion SQLite
    conn = connecter(parametres.chemin_bd)
    # Exécute les migrations de schéma manquantes
    migrer(conn)
    # Retourne l'instance du repository
    securite = (
        SecuriteDonnees(parametres.cle_hmac.encode("utf-8"))
        if parametres.cle_hmac is not None
        else None
    )
    return Depot(conn, securite)


def principal(argv: list[str] | None = None) -> int:
    """Analyse les arguments CLI et exécute la sous-commande demandée.

    Args:
        argv: Liste optionnelle d'arguments de ligne de commande.

    Returns:
        Code de sortie du processus (``0`` en cas de succès).
    """
    # Instancie le parseur d'arguments CLI
    parser = argparse.ArgumentParser(prog="python -m pipeline")
    # Définit le conteneur de sous-commandes obligatoires
    commands = parser.add_subparsers(dest="command", required=True)
    # Commande pour migrer la base de données
    commands.add_parser("migrer", help="Crée ou met à jour le schéma de la base")
    # Commande pour exécuter les collecteurs
    collect = commands.add_parser("collecter", help="Exécute les collecteurs validés")
    # Argument optionnel pour restreindre aux sources spécifiées
    collect.add_argument("sources", nargs="*", help="Noms de sources (par défaut : toutes)")
    collect.add_argument(
        "--concurrency", type=int, default=4, help="Nombre maximal de collecteurs simultanés"
    )
    collect.add_argument(
        "--metrics-port", type=int, help="Expose /metrics pendant l'exécution des collecteurs"
    )
    # Commande pour compiler les incidents
    build = commands.add_parser("construire-incidents", help="Crée les incidents à partir du brut")
    # Option pour désactiver la résolution Sirene
    build.add_argument("--no-resoudre", action="store_true", help="Sans rattachement Sirene")
    # Commande pour exporter les fichiers GeoJSON/JSON
    export = commands.add_parser("exporter", help="Écrit et valide les exports statiques")
    # Option pour exporter également les schémas JSON
    export.add_argument("--schemas", action="store_true", help="Régénère aussi les schémas/")
    # Commande pour valider la conformité des exports
    commands.add_parser("valider-exportations", help="Valide les exports existants")
    # Commande pour générer un jeu de données de test
    demo = commands.add_parser(
        "exporter-demonstration", help="Exports fictifs pour le développement"
    )
    # Nombre d'incidents fictifs à générer
    demo.add_argument("--count", type=int, default=1000)
    # Analyse les arguments reçus
    args = parser.parse_args(argv)

    # Configure le format structuré des journaux
    configurer_journalisation()
    # Charge la configuration depuis les variables d'environnement
    parametres = Parametres.depuis_env()

    # Traitement de la sous-commande 'migrer'
    if args.command == "migrer":
        # Applique les migrations et récupère la liste des scripts appliqués
        applied = migrer(connecter(parametres.chemin_bd))
        # Affiche le résumé des migrations appliquées
        print(f"Migrations appliquées : {applied or 'aucune'}")
        # Termine avec succès
        return 0

    # Traitement de la sous-commande 'collect'
    if args.command == "collecter":
        # Ouvre le repository
        repo = ouvrir_depot(parametres)
        # Normalise les noms des sources demandées
        wanted = {name.lower() for name in args.sources}

        if args.concurrency < 1:
            parser.error("--concurrency doit être supérieur à zéro")
        collecteurs = [
            collector
            for collector in construire_collecteurs(parametres)
            if not wanted or collector.nom_source.lower() in wanted
        ]
        if args.metrics_port is not None and not 1 <= args.metrics_port <= 65535:
            parser.error("--metrics-port doit être compris entre 1 et 65535")

        def _executer() -> list[ResultatExecution]:
            """Lance les collecteurs sélectionnés avec la concurrence configurée."""
            return asyncio.run(
                executer_collecteurs(collecteurs, repo, limite_concurrence=args.concurrency)
            )

        if args.metrics_port is None:
            results = _executer()
        else:
            with servir_metrics(METRIQUES, port=args.metrics_port):
                results = _executer()
        for result in results:
            logger.info(
                "%s : %d nouveaux%s",
                result.status,
                result.items_new,
                f" — {result.reason}" if result.reason else "",
                extra={"collector": result.source, "run_id": "-"},
            )
        # Termine avec succès
        return 0

    # Traitement de la sous-commande 'build-incidents'
    if args.command == "construire-incidents":
        # Ouvre le repository
        repo = ouvrir_depot(parametres)
        # Instancie le client HTTP pour l'enrichissement
        fetcher = ClientHttp(
            agent_utilisateur=parametres.agent_utilisateur,
            tentatives_max=parametres.tentatives_max,
            delai_attente=parametres.delai_attente,
            delai=parametres.delai_requete,
        )
        # Initialise le résolveur à None
        resoluteur = None
        # Configure le résolveur d'organisation si l'option no-resoudre n'est pas passée
        if not args.no_resoudre and est_source_validee(
            "API Recherche d’entreprises", parametres.fichier_sources
        ):
            # Construit le résolveur avec les annuaires d'entreprises et de géocodage
            resoluteur = ResouteurOrganisations(
                RepertoireEntreprises(fetcher, repo), GeocodeurCommunes(fetcher, repo)
            )
        elif not args.no_resoudre:
            logger.warning(
                "Résolution légale désactivée : l’API Recherche d’entreprises n’est pas validée "
                "dans SOURCES.md"
            )
        # Exécute la construction dans le contexte du fetcher HTTP
        with fetcher:
            # Agrège et construit les incidents consolidés
            report = construire_incidents(repo, resoluteur)
        # Affiche le bilan des incidents
        print(f"Incidents : {report}")
        # Met à jour les vulnérabilités KEV et affiche le bilan
        print(f"Vulnérabilités KEV mises à jour : {construire_vulnerabilites(repo)}")
        # Met à jour les avis CERT-FR et affiche le bilan
        print(f"Publications CERT-FR mises à jour : {construire_avis(repo)}")
        # Termine avec succès
        return 0

    # Traitement de la sous-commande 'export'
    if args.command == "exporter":
        # Écrit les schémas JSON si demandé
        if args.schemas:
            ecrire_schemas()
        # Génère tous les fichiers d'exportation statiques
        for path in ecrire_exports(ouvrir_depot(parametres), parametres.dossier_export):
            # Affiche chaque fichier produit
            print(f"Écrit : {path}")
        for path in ecrire_site(parametres.dossier_export):
            print(f"Site généré : {path}")
        # Termine avec succès
        return 0

    # Traitement de la sous-commande 'demo-export'
    if args.command == "exporter-demonstration":
        # Génère des données de démonstration fictives
        ecrire_demonstration(parametres.dossier_export, args.count)
        for path in ecrire_site(parametres.dossier_export):
            print(f"Site de démonstration généré : {path}")
        # Avertit l'utilisateur que ces données ne doivent pas être diffusées
        print(f"Données fictives écrites dans {parametres.dossier_export} (à ne jamais publier)")
        # Termine avec succès
        return 0

    # Traitement de la sous-commande 'validate-export'
    if args.command == "valider-exportations":
        # Valide la conformité JSON Schema des exports
        valider_exports(parametres.dossier_export)
        # Confirme la validité des exports
        print("Exports valides")
        # Termine avec succès
        return 0
    # Commande non reconnue
    return 1


# Point d'entrée direct lors de l'exécution du script
if __name__ == "__main__":
    # Exécute principal et quitte avec le code de retour approprié
    sys.exit(principal())
