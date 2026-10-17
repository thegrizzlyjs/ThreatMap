"""Éléments bruts CISA KEV → table ``vulnerabilities`` (sans géolocalisation)."""

import json
import logging

from pipeline.collectors.cisa_kev import SOURCE_NAME, to_vulnerability
from pipeline.storage import Repository

logger = logging.getLogger(__name__)


def build_vulnerabilities(repo: Repository) -> int:
    count = 0
    for item in repo.list_unprocessed_raw_items(SOURCE_NAME):
        vulnerability = to_vulnerability(json.loads(item.payload))
        if vulnerability is None:
            logger.warning("Entrée KEV %s ignorée : format inattendu", item.external_id)
        else:
            repo.upsert_vulnerability(vulnerability)
            count += 1
        repo.mark_raw_item_processed(item.id)
    repo.commit()
    return count
