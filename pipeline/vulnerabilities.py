"""Éléments bruts CISA KEV → table ``vulnerabilities`` (sans géolocalisation)."""

# Décodage JSON
import json

# Journalisation des étapes
import logging

# Constante de nom de source et parseur de vulnérabilités KEV
from pipeline.collectors.cisa_kev import SOURCE_NAME, to_vulnerability

# Modèle de données pour les vulnérabilités
from pipeline.models import Vulnerability

# Couche d'accès aux données persistées
from pipeline.storage import Repository

# Logger du module vulnerabilities
logger: logging.Logger = logging.getLogger(__name__)


def build_vulnerabilities(repo: Repository) -> int:
    """Transforme les éléments bruts de la CISA en vulnérabilités cataloguées."""
    # Compteur de vulnérabilités insérées ou mises à jour
    count: int = 0
    # Parcourt les éléments bruts non traités du flux CISA KEV
    for item in repo.list_unprocessed_raw_items(SOURCE_NAME):
        # Valide et convertit la charge utile brute en modèle Vulnerability
        vulnerability: Vulnerability | None = to_vulnerability(json.loads(item.payload))
        # Ignore l'élément en cas de format invalide
        if vulnerability is None:
            logger.warning("Entrée KEV %s ignorée : format inattendu", item.external_id)
        else:
            # Insère ou met à jour la vulnérabilité dans la base
            repo.upsert_vulnerability(vulnerability)
            # Incrémente le compteur
            count += 1
        # Marque l'élément brut comme traité
        repo.mark_raw_item_processed(item.id)
    # Valide la transaction
    repo.commit()
    # Retourne le nombre de vulnérabilités traitées
    return count
