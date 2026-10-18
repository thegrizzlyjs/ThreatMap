"""Éléments bruts CERT-FR → table ``advisories``."""

# Décodage JSON
import json

# Journalisation des événements
import logging

# Constante de nom de source et convertisseur d'avis CERT-FR
from pipeline.collecteurs.cert_fr import SOURCE_NAME, vers_avis_securite

# Modèle de données pour les avis
from pipeline.modeles import AvisSecurite

# Couche d'accès aux données persistées
from pipeline.stockage import Depot

# Logger du module advisories
logger: logging.Logger = logging.getLogger(__name__)


def construire_avis(repo: Depot) -> int:
    """Transforme les éléments bruts du CERT-FR en avis validés et persistés."""
    # Compteur d'avis insérés ou mis à jour
    count: int = 0
    # Parcourt les éléments bruts non traités de la source CERT-FR
    for item in repo.lister_elements_bruts_non_traites(SOURCE_NAME):
        # Valide et convertit la charge utile brute en modèle AvisSecurite
        advisory: AvisSecurite | None = vers_avis_securite(json.loads(item.payload))
        # Ignore l'élément s'il ne respecte pas le format attendu
        if advisory is None:
            logger.warning("Publication CERT-FR %s ignorée : format inattendu", item.external_id)
        else:
            # Insère ou met à jour l'avis dans la base
            repo.enregistrer_avis(advisory)
            # Incrémente le compteur
            count += 1
        # Marque l'élément brut comme traité
        repo.marquer_element_brut_traite(item.id)
    # Valide la transaction
    repo.valider()
    # Retourne le nombre d'avis traités
    return count
