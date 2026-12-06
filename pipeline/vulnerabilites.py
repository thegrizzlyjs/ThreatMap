"""Éléments bruts CISA KEV → table ``vulnerabilities`` (sans géolocalisation)."""

# Décodage JSON
import json

# Journalisation des étapes
import logging

# Constante de nom de source et parseur de vulnérabilités KEV
from pipeline.collecteurs.cisa_kev import NOM_SOURCE, vers_vulnerabilite

# Modèle de données pour les vulnérabilités
from pipeline.modeles import Vulnerabilite

# Couche d'accès aux données persistées
from pipeline.stockage import Depot

# Logger du module vulnerabilities
logger: logging.Logger = logging.getLogger(__name__)


def construire_vulnerabilites(repo: Depot) -> int:
    """Transforme les éléments bruts de la CISA en vulnérabilités cataloguées.

    Args:
        repo: Dépôt SQLite contenant les entrées brutes CISA KEV.

    Returns:
        Nombre de vulnérabilités validées et enregistrées lors de cette passe.
    """
    # Compteur de vulnérabilités insérées ou mises à jour
    count: int = 0
    # Parcourt les éléments bruts non traités du flux CISA KEV
    for item in repo.lister_elements_bruts_non_traites(NOM_SOURCE):
        # Valide et convertit la charge utile brute en modèle Vulnerabilite
        vulnerability: Vulnerabilite | None = vers_vulnerabilite(json.loads(item.payload))
        # Ignore l'élément en cas de format invalide
        if vulnerability is None:
            logger.warning("Entrée KEV %s ignorée : format inattendu", item.external_id)
        else:
            # Insère ou met à jour la vulnérabilité dans la base
            repo.enregistrer_vulnerabilite(vulnerability)
            # Incrémente le compteur
            count += 1
        # Marque l'élément brut comme traité
        repo.marquer_element_brut_traite(item.id)
    # Valide la transaction
    repo.valider()
    # Retourne le nombre de vulnérabilités traitées
    return count
