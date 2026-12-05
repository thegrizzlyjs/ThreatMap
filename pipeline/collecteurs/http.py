"""Client HTTP poli : délai entre requêtes, reprises bornées, empreinte des réponses."""

# Algorithmes de hachage cryptographique
# Boucles et primitives de synchronisation asynchrones
import asyncio
import hashlib

# Journalisation des requêtes et avertissements
import logging

# Mesure du temps et délais d'attente
import time

# Types pour les fonctions d'attente/horloge et dictionnaires
from collections.abc import Awaitable, Callable, Mapping

# Structure de données pour instancier des classes typées
from dataclasses import dataclass, field

# Type Any pour les retours JSON polymorphes
from typing import Any

# Client HTTP moderne pour Python
import httpx

# Logger spécifique au module HTTP
logger: logging.Logger = logging.getLogger(__name__)

# Codes de statut HTTP éligibles aux nouvelles tentatives automatiques
STATUTS_REESSAYABLES: set[int] = {429, 500, 502, 503, 504}
RETRYABLE_STATUS: set[int] = STATUTS_REESSAYABLES


@dataclass(frozen=True)
class ReponseHttp:
    """Réponse HTTP brute stockée avec métadonnées et empreinte SHA-256."""

    # URL finale après éventuelles redirections
    url: str
    # Code de statut HTTP de la réponse
    status_code: int
    # Contenu binaire brut reçu
    content: bytes
    # Empreinte SHA-256 hexadécimale du contenu brut
    sha256: str
    # En-tête Content-Type retourné par le serveur
    content_type: str

    def json(self) -> Any:
        """Décode et retourne le contenu de la réponse au format JSON."""
        return httpx.Response(200, content=self.content).json()

    @property
    def texte(self) -> str:
        """Décode le contenu de la réponse en UTF-8."""
        return self.content.decode("utf-8", errors="replace")


@dataclass
class ClientHttp:
    """Toutes les requêtes d'un collecteur passent par ici.

    - au moins ``delai`` secondes entre deux requêtes ;
    - au plus ``tentatives_max`` reprises (réseau, 429, 5xx), ``Retry-After`` respecté ;
    - chaque réponse est conservée avec son empreinte SHA-256 pour être archivée.
    """

    # En-tête User-Agent envoyé aux serveurs distants
    agent_utilisateur: str
    # Délai minimal en secondes entre deux requêtes consécutives
    delai: float = 1.0
    # Nombre maximal de tentatives en cas d'erreur transitoire
    tentatives_max: int = 3
    # Délai maximal d'attente pour chaque requête en secondes
    delai_attente: float = 30.0
    # Transport réseau personnalisé optionnel (ex: bouchon de test)
    transport: httpx.BaseTransport | None = None
    # Fonction utilisée pour suspendre l'exécution
    sleep: Callable[[float], None] = time.sleep
    # Horloge monotone pour mesurer les délais
    clock: Callable[[], float] = time.monotonic
    # Historique de toutes les réponses collectées
    responses: list[ReponseHttp] = field(default_factory=list)
    # Horodatage monotone de la dernière requête effectuée
    _last_request: float | None = None
    # Instance sous-jacente du client HTTP
    _client: httpx.Client | None = None

    def __enter__(self) -> "ClientHttp":
        """Entre dans le gestionnaire de contexte."""
        return self

    def __exit__(self, *_: object) -> None:
        """Ferme les ressources à la sortie du gestionnaire de contexte."""
        self.fermer()

    def fermer(self) -> None:
        """Ferme la session et libère les connexions HTTP ouvertes."""
        if self._client is not None:
            self._client.close()
            self._client = None

    @property
    def client(self) -> httpx.Client:
        """Retourne ou instancie le client HTTP httpx réutilisable."""
        if self._client is None:
            self._client = httpx.Client(
                headers={"User-Agent": self.agent_utilisateur},
                timeout=self.delai_attente,
                follow_redirects=True,
                transport=self.transport,
            )
        return self._client

    def recuperer(
        self,
        url: str,
        *,
        params: Mapping[str, str | int] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> ReponseHttp:
        """Exécute une requête HTTP GET avec temporisation, réessais et enregistrement."""
        tentative: int = 0
        while True:
            self._attendre_tour()
            try:
                reponse: httpx.Response = self.client.get(url, params=params, headers=headers)
            except httpx.TransportError as erreur:
                if tentative >= self.tentatives_max:
                    raise
                tentative += 1
                attente: float = self._temporisation(tentative)
                logger.warning(
                    "Erreur réseau sur %s (%s), reprise %d dans %.1fs",
                    url,
                    type(erreur).__name__,
                    tentative,
                    attente,
                )
                self.sleep(attente)
                continue
            if (
                reponse.status_code in STATUTS_REESSAYABLES
                and tentative < self.tentatives_max
            ):
                tentative += 1
                attente = _attendre_apres(reponse) or self._temporisation(tentative)
                logger.warning(
                    "HTTP %d sur %s, reprise %d dans %.1fs",
                    reponse.status_code,
                    url,
                    tentative,
                    attente,
                )
                self.sleep(attente)
                continue
            reponse.raise_for_status()
            reponse_recuperee = ReponseHttp(
                url=str(reponse.url),
                status_code=reponse.status_code,
                content=reponse.content,
                sha256=hashlib.sha256(reponse.content).hexdigest(),
                content_type=reponse.headers.get("content-type", ""),
            )
            self.responses.append(reponse_recuperee)
            return reponse_recuperee

    def _attendre_tour(self) -> None:
        """Pause l'exécution pour respecter le délai configuré entre les requêtes."""
        maintenant: float = self.clock()
        if self._last_request is not None:
            restant: float = self.delai - (maintenant - self._last_request)
            if restant > 0:
                self.sleep(restant)
        self._last_request = self.clock()

    def _temporisation(self, tentative: int) -> float:
        """Calcule le délai d'attente exponentiel selon le rang de la tentative."""
        return float(min(60.0, max(self.delai, 1.0) * 2 ** (tentative - 1)))


@dataclass
class ClientHttpAsync:
    """Client asynchrone réutilisable avec délai, reprises et archivage des réponses."""

    agent_utilisateur: str
    delai: float = 1.0
    tentatives_max: int = 3
    delai_attente: float = 30.0
    transport: httpx.AsyncBaseTransport | None = None
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep
    clock: Callable[[], float] = time.monotonic
    responses: list[ReponseHttp] = field(default_factory=list)
    _last_request: float | None = None
    _client: httpx.AsyncClient | None = None
    _request_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def __aenter__(self) -> "ClientHttpAsync":
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.fermer()

    async def fermer(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    @property
    def client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                headers={"User-Agent": self.agent_utilisateur},
                timeout=self.delai_attente,
                follow_redirects=True,
                transport=self.transport,
            )
        return self._client

    async def recuperer(
        self,
        url: str,
        *,
        params: Mapping[str, str | int] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> ReponseHttp:
        tentative = 0
        while True:
            await self._attendre_tour()
            try:
                reponse = await self.client.get(url, params=params, headers=headers)
            except httpx.TransportError as erreur:
                if tentative >= self.tentatives_max:
                    raise
                tentative += 1
                attente = self._temporisation(tentative)
                logger.warning(
                    "Erreur réseau sur %s (%s), reprise %d dans %.1fs",
                    url,
                    type(erreur).__name__,
                    tentative,
                    attente,
                )
                await self.sleep(attente)
                continue
            if reponse.status_code in STATUTS_REESSAYABLES and tentative < self.tentatives_max:
                tentative += 1
                attente = _attendre_apres(reponse) or self._temporisation(tentative)
                logger.warning(
                    "HTTP %d sur %s, reprise %d dans %.1fs",
                    reponse.status_code,
                    url,
                    tentative,
                    attente,
                )
                await self.sleep(attente)
                continue
            reponse.raise_for_status()
            recue = ReponseHttp(
                url=str(reponse.url),
                status_code=reponse.status_code,
                content=reponse.content,
                sha256=hashlib.sha256(reponse.content).hexdigest(),
                content_type=reponse.headers.get("content-type", ""),
            )
            self.responses.append(recue)
            return recue

    async def _attendre_tour(self) -> None:
        async with self._request_lock:
            maintenant = self.clock()
            if self._last_request is not None:
                restant = self.delai - (maintenant - self._last_request)
                if restant > 0:
                    await self.sleep(restant)
            self._last_request = self.clock()

    def _temporisation(self, tentative: int) -> float:
        return float(min(60.0, max(self.delai, 1.0) * 2 ** (tentative - 1)))


def _attendre_apres(reponse: httpx.Response) -> float | None:
    """Extrait et valide la valeur de l'en-tête Retry-After d'une réponse."""
    valeur: str | None = reponse.headers.get("retry-after")
    if valeur is None:
        return None
    try:
        return min(300.0, max(0.0, float(valeur)))
    except ValueError:
        return None
