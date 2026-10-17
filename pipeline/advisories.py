"""Éléments bruts CERT-FR → table ``advisories``."""

# Décodage JSON
import json

# Journalisation des événements
import logging

# Constante de nom de source et convertisseur d'avis CERT-FR
from pipeline.collectors.cert_fr import SOURCE_NAME, to_advisory

# Modèle de données pour les avis
from pipeline.models import Advisory

# Couche d'accès aux données persistées
from pipeline.storage import Repository

# Logger du module advisories
logger: logging.Logger = logging.getLogger(__name__)


def build_advisories(repo: Repository) -> int:
    """Transforme les éléments bruts du CERT-FR en avis validés et persistés."""
    # Compteur d'avis insérés ou mis à jour
    count: int = 0
    # Parcourt les éléments bruts non traités de la source CERT-FR
    for item in repo.list_unprocessed_raw_items(SOURCE_NAME):
        # Valide et convertit la charge utile brute en modèle Advisory
        advisory: Advisory | None = to_advisory(json.loads(item.payload))
        # Ignore l'élément s'il ne respecte pas le format attendu
        if advisory is None:
            logger.warning("Publication CERT-FR %s ignorée : format inattendu", item.external_id)
        else:
            # Insère ou met à jour l'avis dans la base
            repo.upsert_advisory(advisory)
            # Incrémente le compteur
            count += 1
        # Marque l'élément brut comme traité
        repo.mark_raw_item_processed(item.id)
    # Valide la transaction
    repo.commit()
    # Retourne le nombre d'avis traités
    return count
