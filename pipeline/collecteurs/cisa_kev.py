"""Collecteur CISA Known Exploited Vulnerabilities (domaine public, CC0 1.0).

Flux officiel : https://www.cisa.gov/known-exploited-vulnerabilities-catalog (JSON). Le dépôt
officiel ``cisagov/kev-data`` sur GitHub publie le même fichier et sert de repli.
"""

# Type Iterable pour les générateurs d'éléments
from collections.abc import AsyncIterator

# Type Any pour les données JSON structurées
from typing import Any

# Erreur de validation de données Pydantic
from pydantic import ValidationError

# Classes de base pour les collecteurs
from pipeline.collecteurs.base import Collecteur, ElementCollecte
from pipeline.collecteurs.http import ClientHttpAsync

# Modèle de données pour les vulnérabilités
from pipeline.modeles import Vulnerabilite

# URLs primaire et miroir de secours du catalogue CISA KEV
URLS_FLUX: tuple[str, ...] = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
)

# URL de la page de référence officielle du catalogue
URL_CATALOGUE: str = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"

# Nom de la source dans SOURCES.md
NOM_SOURCE: str = "CISA KEV"

# Liste des champs conservés depuis le flux JSON
CHAMPS_CONSERVES: tuple[str, ...] = (
    "cveID",
    "vendorProject",
    "product",
    "vulnerabilityName",
    "dateAdded",
    "shortDescription",
    "requiredAction",
    "dueDate",
    "knownRansomwareCampaignUse",
    "cwes",
)


class CollecteurCisaKev(Collecteur):
    """Collecteur téléchargeant le catalogue des vulnérabilités exploitées de la CISA."""

    nom_source: str = NOM_SOURCE

    async def collecter(self, client_http: ClientHttpAsync) -> AsyncIterator[ElementCollecte]:
        """Télécharge le catalogue KEV et émet chaque vulnérabilité.

        Args:
            client_http: Client HTTP asynchrone utilisé pour interroger le catalogue.

        Yields:
            Éléments collectés pour chaque vulnérabilité identifiée par son CVE.

        Raises:
            ValueError: Si le document JSON ne contient pas la liste ``vulnerabilities``.
        """
        catalogue: dict[str, Any] = await self._telecharger(client_http)
        entrees = catalogue.get("vulnerabilities")
        if not isinstance(entrees, list):
            raise ValueError("Catalogue KEV inattendu : champ « vulnerabilities » absent")
        for entree in entrees:
            if isinstance(entree, dict) and isinstance(entree.get("cveID"), str):
                charge_utile: dict[str, Any] = {
                    cle: entree[cle] for cle in CHAMPS_CONSERVES if cle in entree
                }
                yield ElementCollecte(external_id=entree["cveID"], payload=charge_utile)

    async def _telecharger(self, client_http: ClientHttpAsync) -> dict[str, Any]:
        """Tente de télécharger le catalogue sur l'URL principale puis sur le miroir.

        Args:
            client_http: Client HTTP du collecteur.

        Returns:
            Catalogue JSON ou liste de vulnérabilités vide en cas de réponse 304.

        Raises:
            RuntimeError: Si ni la source principale ni le miroir ne fournissent le catalogue.
        """
        erreur: Exception | None = None
        for url in URLS_FLUX:
            try:
                response = await client_http.recuperer(url, headers={"Accept": "application/json"})
                if response.status_code == 304:
                    return {"vulnerabilities": []}
                data = response.json()
            except Exception as exc:  # noqa: BLE001 - on tente le miroir officiel
                erreur = exc
                continue
            if isinstance(data, dict):
                return data
        raise RuntimeError(f"Catalogue KEV indisponible : {erreur}")


def vers_vulnerabilite(charge_utile: dict[str, Any]) -> Vulnerabilite | None:
    """Valide et convertit un dictionnaire brut en instance de Vulnerabilite.

    Args:
        charge_utile: Entrée JSON filtrée provenant du catalogue CISA KEV.

    Returns:
        Modèle ``Vulnerabilite`` validé, ou ``None`` si un champ requis manque.
    """
    try:
        return Vulnerabilite.model_validate(
            {
                "cve_id": charge_utile["cveID"],
                "vendor_project": charge_utile["vendorProject"],
                "product": charge_utile["product"],
                "name": charge_utile["vulnerabilityName"],
                "short_description": charge_utile["shortDescription"],
                "required_action": charge_utile["requiredAction"],
                "date_added": charge_utile["dateAdded"],
                "due_date": charge_utile.get("dueDate") or None,
                "known_ransomware_use": charge_utile.get("knownRansomwareCampaignUse") == "Known",
                "cwes": [c for c in charge_utile.get("cwes", []) if isinstance(c, str)],
                "source_name": NOM_SOURCE,
                "source_url": URL_CATALOGUE,
            }
        )
    except (KeyError, ValueError, ValidationError):
        return None
