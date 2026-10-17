"""Éléments bruts CERT-FR → table ``advisories``."""

import json
import logging

from pipeline.collectors.cert_fr import SOURCE_NAME, to_advisory
from pipeline.storage import Repository

logger = logging.getLogger(__name__)


def build_advisories(repo: Repository) -> int:
    count = 0
    for item in repo.list_unprocessed_raw_items(SOURCE_NAME):
        advisory = to_advisory(json.loads(item.payload))
        if advisory is None:
            logger.warning("Publication CERT-FR %s ignorée : format inattendu", item.external_id)
        else:
            repo.upsert_advisory(advisory)
            count += 1
        repo.mark_raw_item_processed(item.id)
    repo.commit()
    return count
