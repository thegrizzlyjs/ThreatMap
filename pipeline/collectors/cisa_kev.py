"""Collecteur CISA Known Exploited Vulnerabilities (domaine public, CC0 1.0).

Flux officiel : https://www.cisa.gov/known-exploited-vulnerabilities-catalog (JSON). Le dépôt
officiel ``cisagov/kev-data`` sur GitHub publie le même fichier et sert de repli.
"""

# Type Iterable pour les générateurs d'éléments
from collections.abc import Iterable

# Type Any pour les données JSON structurées
from typing import Any

# Erreur de validation de données Pydantic
from pydantic import ValidationError

# Classes de base pour les collecteurs
from pipeline.collectors.base import CollectedItem, Collector

# Client HTTP de collecte
from pipeline.collectors.http import Fetcher

# Modèle de données pour les vulnérabilités
from pipeline.models import Vulnerability

# URLs primaire et miroir de secours du catalogue CISA KEV
FEED_URLS: tuple[str, ...] = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
)
# URL de la page de référence officielle du catalogue
CATALOG_URL: str = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
# Nom de la source dans SOURCES.md
SOURCE_NAME: str = "CISA KEV"
# Liste des champs conservés depuis le flux JSON
KEPT_FIELDS: tuple[str, ...] = (
    "cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "shortDescription",
    "requiredAction", "dueDate", "knownRansomwareCampaignUse", "cwes",
)


class CisaKevCollector(Collector):
    """Collecteur téléchargeant le catalogue des vulnérabilités exploitées de la CISA."""

    # Identifiant officiel de la source
    source_name: str = SOURCE_NAME

    def collect(self, fetcher: Fetcher) -> Iterable[CollectedItem]:
        """Télécharge le catalogue KEV et émet chaque vulnérabilité."""
        # Télécharge le contenu JSON du catalogue
        catalog: dict[str, Any] = self._download(fetcher)
        # Extrait la liste des entrées de vulnérabilités
        entries = catalog.get("vulnerabilities")
        # Vérifie que la clé contient bien une liste
        if not isinstance(entries, list):
            raise ValueError("Catalogue KEV inattendu : champ « vulnerabilities » absent")
        # Parcourt chaque vulnérabilité du catalogue
        for entry in entries:
            # Vérifie la conformité de l'entrée
            if isinstance(entry, dict) and isinstance(entry.get("cveID"), str):
                # Filtre pour ne conserver que les champs autorisés
                payload: dict[str, Any] = {key: entry[key] for key in KEPT_FIELDS if key in entry}
                # Émet l'élément avec l'identifiant CVE en clé unique
                yield CollectedItem(external_id=entry["cveID"], payload=payload)

    def _download(self, fetcher: Fetcher) -> dict[str, Any]:
        """Tente de télécharger le catalogue sur l'URL principale puis sur le miroir."""
        # Variable pour mémoriser la dernière exception rencontrée
        error: Exception | None = None
        # Parcourt les URLs disponibles dans l'ordre de priorité
        for url in FEED_URLS:
            try:
                # Télécharge et décode la réponse JSON
                data = fetcher.get(url, headers={"Accept": "application/json"}).json()
            except Exception as exc:  # noqa: BLE001 - on tente le miroir officiel
                # Conserve l'erreur et tente l'URL suivante
                error = exc
                continue
            # Vérifie que la réponse est un dictionnaire
            if isinstance(data, dict):
                return data
        # Lève une exception si toutes les tentatives ont échoué
        raise RuntimeError(f"Catalogue KEV indisponible : {error}")


def to_vulnerability(payload: dict[str, Any]) -> Vulnerability | None:
    """Valide et convertit un dictionnaire brut en instance de Vulnerability."""
    try:
        # Valide et instancie le modèle de vulnérabilité
        return Vulnerability.model_validate(
            {
                # Identifiant CVE
                "cve_id": payload["cveID"],
                # Éditeur ou projet
                "vendor_project": payload["vendorProject"],
                # Produit ciblé
                "product": payload["product"],
                # Nom de la vulnérabilité
                "name": payload["vulnerabilityName"],
                # Description concise
                "short_description": payload["shortDescription"],
                # Action corrective recommandée
                "required_action": payload["requiredAction"],
                # Date d'ajout au catalogue KEV
                "date_added": payload["dateAdded"],
                # Date d'échéance d'application
                "due_date": payload.get("dueDate") or None,
                # Exploitation avérée dans des rançongiciels
                "known_ransomware_use": payload.get("knownRansomwareCampaignUse") == "Known",
                # Faiblesses CWE sous-jacentes
                "cwes": [c for c in payload.get("cwes", []) if isinstance(c, str)],
                # Nom de la source
                "source_name": SOURCE_NAME,
                # Lien vers le catalogue
                "source_url": CATALOG_URL,
            }
        )
    except (KeyError, ValueError, ValidationError):
        # Retourne None si la validation échoue
        return None
