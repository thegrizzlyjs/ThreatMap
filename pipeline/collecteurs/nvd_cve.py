"""Connecteur NVD 2.0 limité aux identifiants, dates et liens publics."""

from __future__ import annotations

import asyncio
import os
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime, timedelta

from pipeline.collecteurs._metadata import metadonnees_publiques, objet_mapping
from pipeline.collecteurs.base import Collecteur, ElementCollecte
from pipeline.collecteurs.http import ClientHttpAsync
from pipeline.configuration import Parametres

URL_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NOM_SOURCE = "NVD CVE API"
_CVE_ID = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
_PAGE_SIZE = 2000


class CollecteurNvdCve(Collecteur):
    """Lit le catalogue paginé NVD sans conserver descriptions ou données techniques."""

    nom_source = NOM_SOURCE
    cadence_minimale_secondes = 7200

    def __init__(
        self,
        parametres: Parametres,
        *,
        api_key: str | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        maintenant: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        """Configure la clé API facultative et les dépendances temporelles injectables.

        Args:
            parametres: Configuration du pipeline.
            api_key: Clé d'accès à l'API.
            sleep: Fonction d'attente injectable pour les reprises.
            maintenant: Horloge utilisée pour dater les requêtes.
        """
        super().__init__(parametres)
        self._api_key = api_key if api_key is not None else os.environ.get("NVD_API_KEY")
        self._sleep = sleep
        self._maintenant = maintenant

    async def collecter(self, client_http: ClientHttpAsync) -> AsyncIterator[ElementCollecte]:
        """Récupère une fenêtre glissante de 120 jours avec pagination NVD.

        Args:
            client_http: Client HTTP asynchrone utilisé pour interroger l'API NVD 2.0.

        Yields:
            Éléments collectés pour chaque identifiant CVE valide de la fenêtre.

        Raises:
            ValueError: Si la réponse JSON NVD ne respecte pas la structure attendue.
        """
        fin = self._maintenant().astimezone(UTC)
        debut = fin - timedelta(days=120)
        params_base: dict[str, str | int] = {
            "pubStartDate": debut.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "pubEndDate": fin.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "resultsPerPage": _PAGE_SIZE,
        }
        headers = {"Accept": "application/json", "Cache-Control": "no-store"}
        if self._api_key:
            headers["apiKey"] = self._api_key

        start_index = 0
        while True:
            if start_index and not self._api_key:
                await self._sleep(6.0)
            params: dict[str, str | int] = {**params_base, "startIndex": start_index}
            response = await client_http.recuperer(URL_API, params=params, headers=headers)
            document = objet_mapping(response.json())
            if document is None:
                raise ValueError("Réponse NVD invalide")
            vulnerabilities = document.get("vulnerabilities")
            if not isinstance(vulnerabilities, list):
                raise ValueError("Réponse NVD sans liste vulnerabilities")

            for entry in vulnerabilities:
                wrapper = objet_mapping(entry)
                cve = objet_mapping(wrapper.get("cve")) if wrapper is not None else None
                if cve is None:
                    continue
                identifiant = cve.get("id")
                if not isinstance(identifiant, str) or _CVE_ID.fullmatch(identifiant) is None:
                    continue
                link = f"https://nvd.nist.gov/vuln/detail/{identifiant}"
                yield ElementCollecte(
                    external_id=identifiant,
                    payload=metadonnees_publiques(identifiant, cve.get("published"), "NVD", link),
                )

            total = document.get("totalResults")
            if not isinstance(total, int) or start_index + len(vulnerabilities) >= total:
                break
            if not vulnerabilities:
                break
            start_index += len(vulnerabilities)
