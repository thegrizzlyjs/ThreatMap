"""Client HTTP poli : délai entre requêtes, reprises bornées, empreinte des réponses."""

import asyncio
import hashlib
import logging
import os
import random
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

import httpx

from pipeline.collecteurs.cache import CacheHttp
from pipeline.exceptions import (
    CircuitBreakerOpenException,
    MaxRetriesException,
    RateLimitExceededException,
)

# Logger spécifique au module HTTP
logger: logging.Logger = logging.getLogger(__name__)

# Codes de statut HTTP éligibles aux nouvelles tentatives automatiques
STATUTS_REESSAYABLES: set[int] = {429, 500, 502, 503, 504}
RETRYABLE_STATUS: set[int] = STATUTS_REESSAYABLES


@dataclass
class _Disjoncteur:
    """État isolé par hôte pour le circuit-breaker asynchrone."""

    etat: str = "CLOSED"
    echecs: int = 0
    ouvert_jusqua: float = 0.0
    sonde_en_cours: bool = False
    verrou: asyncio.Lock = field(default_factory=asyncio.Lock)


@dataclass
class _SeauJetons:
    """État mutable du limiteur de débit associé à un hôte."""

    jetons: float = 1.0
    dernier_remplissage: float | None = None
    verrou: asyncio.Lock = field(default_factory=asyncio.Lock)


class PolitiqueHttp:
    """Coordonne le circuit-breaker et le débit pour un groupe de clients async."""

    def __init__(self, seuil_echecs: int = 5, ouverture: float = 60.0) -> None:
        """Initialise les seuils du disjoncteur et les états par hôte."""
        self.seuil_echecs = seuil_echecs
        self.ouverture = ouverture
        self._disjoncteurs: dict[str, _Disjoncteur] = {}
        self._seaux: dict[str, _SeauJetons] = {}

    async def autoriser(self, hote: str, maintenant: float) -> tuple[_Disjoncteur, bool]:
        """Autorise une requête ou signale un circuit ouvert ou une sonde déjà active."""
        disjoncteur = self._disjoncteurs.setdefault(hote, _Disjoncteur())
        async with disjoncteur.verrou:
            if disjoncteur.etat == "OPEN":
                if maintenant < disjoncteur.ouvert_jusqua:
                    raise CircuitBreakerOpenException(f"Circuit ouvert pour {hote}")
                disjoncteur.etat = "HALF_OPEN"
            if disjoncteur.etat == "HALF_OPEN":
                if disjoncteur.sonde_en_cours:
                    raise CircuitBreakerOpenException(f"Sonde HALF_OPEN déjà en cours pour {hote}")
                disjoncteur.sonde_en_cours = True
                return disjoncteur, True
            return disjoncteur, False

    async def succes(self, disjoncteur: _Disjoncteur, sonde: bool) -> None:
        """Réinitialise le disjoncteur après une réponse réussie."""
        async with disjoncteur.verrou:
            if sonde or disjoncteur.etat == "CLOSED":
                disjoncteur.etat = "CLOSED"
                disjoncteur.echecs = 0
                disjoncteur.sonde_en_cours = False

    async def echec(self, disjoncteur: _Disjoncteur, sonde: bool, maintenant: float) -> None:
        """Compte un échec et ouvre le circuit lorsque le seuil est atteint."""
        async with disjoncteur.verrou:
            if sonde or disjoncteur.etat == "HALF_OPEN":
                disjoncteur.etat = "OPEN"
                disjoncteur.ouvert_jusqua = maintenant + self.ouverture * 2
                disjoncteur.sonde_en_cours = False
                disjoncteur.echecs = self.seuil_echecs
                return
            if disjoncteur.etat == "CLOSED":
                disjoncteur.echecs += 1
                if disjoncteur.echecs >= self.seuil_echecs:
                    disjoncteur.etat = "OPEN"
                    disjoncteur.ouvert_jusqua = maintenant + self.ouverture

    def etats_circuit(self) -> dict[str, str]:
        """Retourne un instantané des états de disjoncteur par hôte."""
        return {hote: disjoncteur.etat for hote, disjoncteur in self._disjoncteurs.items()}

    async def attendre_tour(
        self,
        hote: str,
        intervalle: float,
        clock: Callable[[], float],
        sleep: Callable[[float], Awaitable[None]],
    ) -> None:
        """Applique un seau de jetons à capacité un pour chaque hôte."""
        if intervalle <= 0:
            return
        seau = self._seaux.setdefault(hote, _SeauJetons())
        async with seau.verrou:
            maintenant = clock()
            if seau.dernier_remplissage is None:
                seau.dernier_remplissage = maintenant
            else:
                ecoule = max(0.0, maintenant - seau.dernier_remplissage)
                seau.jetons = min(1.0, seau.jetons + ecoule / intervalle)
                seau.dernier_remplissage = maintenant
            if seau.jetons >= 1.0:
                seau.jetons -= 1.0
                return
            attente = (1.0 - seau.jetons) * intervalle
            await sleep(attente)
            seau.jetons = 0.0
            seau.dernier_remplissage = clock()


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
        conserver_reponse: bool = True,
    ) -> ReponseHttp:
        """Exécute une requête GET avec temporisation, reprises et archivage facultatif."""
        _verifier_mode_hors_ligne()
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
            if conserver_reponse:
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
    jitter: float = 0.5
    cache: CacheHttp | None = None
    politique: PolitiqueHttp = field(default_factory=PolitiqueHttp)
    responses: list[ReponseHttp] = field(default_factory=list)
    statuts_http: list[int] = field(default_factory=list)
    _client: httpx.AsyncClient | None = None

    async def __aenter__(self) -> "ClientHttpAsync":
        """Entre dans le gestionnaire de contexte asynchrone."""
        return self

    async def __aexit__(self, *_: object) -> None:
        """Ferme le client à la sortie du gestionnaire de contexte asynchrone."""
        await self.fermer()

    async def fermer(self) -> None:
        """Ferme la session HTTP asynchrone si elle a été créée."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    @property
    def client(self) -> httpx.AsyncClient:
        """Retourne ou crée le client HTTP asynchrone réutilisable."""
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
        """Exécute un GET avec cache conditionnel, contrôle de débit et reprises bornées."""
        _verifier_mode_hors_ligne()
        url_requete = str(httpx.Request("GET", url, params=params).url)
        hote = httpx.URL(url_requete).host or ""
        sans_cache = any(
            nom.casefold() == "cache-control" and "no-store" in valeur.casefold()
            for nom, valeur in (headers or {}).items()
        )
        entree_cache = (
            self.cache.obtenir(url_requete)
            if self.cache is not None and not sans_cache
            else None
        )
        entetes = dict(headers or {})
        if entree_cache is not None:
            if entree_cache.etag is not None:
                entetes.setdefault("If-None-Match", entree_cache.etag)
            if entree_cache.last_modified is not None:
                entetes.setdefault("If-Modified-Since", entree_cache.last_modified)

        for tentative in range(max(0, self.tentatives_max) + 1):
            disjoncteur, sonde = await self.politique.autoriser(hote, self.clock())
            await self.politique.attendre_tour(hote, self.delai, self.clock, self.sleep)
            try:
                reponse = await self.client.get(url_requete, headers=entetes)
            except httpx.TransportError as erreur:
                await self.politique.echec(disjoncteur, sonde, self.clock())
                if tentative >= max(0, self.tentatives_max):
                    raise
                attente = self._temporisation(tentative + 1)
                logger.warning(
                    "Erreur réseau sur %s (%s), reprise %d dans %.1fs",
                    url,
                    type(erreur).__name__,
                    tentative,
                    attente,
                )
                await self.sleep(attente)
                continue

            self.statuts_http.append(reponse.status_code)
            if reponse.status_code == 304:
                await self.politique.succes(disjoncteur, sonde)
                if entree_cache is None:
                    reponse.raise_for_status()
                    raise RuntimeError("Réponse 304 reçue sans corps correspondant dans le cache")
                recue = ReponseHttp(
                    url=str(reponse.url),
                    status_code=304,
                    content=entree_cache.content,
                    sha256=hashlib.sha256(entree_cache.content).hexdigest(),
                    content_type=entree_cache.content_type,
                )
                self.responses.append(recue)
                return recue

            if reponse.status_code in STATUTS_REESSAYABLES:
                if reponse.status_code >= 500:
                    await self.politique.echec(disjoncteur, sonde, self.clock())
                else:
                    await self.politique.succes(disjoncteur, sonde)
                if tentative < max(0, self.tentatives_max):
                    attente_backoff = self._temporisation(tentative + 1)
                    attente_retry = _attendre_apres(reponse) or 0.0
                    attente = max(attente_backoff, attente_retry)
                    logger.warning(
                        "HTTP %d sur %s, reprise %d dans %.1fs",
                        reponse.status_code,
                        url,
                        tentative + 1,
                        attente,
                    )
                    await self.sleep(attente)
                    continue
                if reponse.status_code == 429:
                    raise RateLimitExceededException(
                        "Limite de débit HTTP 429 après épuisement des reprises",
                        request=reponse.request,
                        response=reponse,
                    )
                raise MaxRetriesException(
                    f"HTTP {reponse.status_code} après épuisement des reprises",
                    request=reponse.request,
                    response=reponse,
                )

            await self.politique.succes(disjoncteur, sonde)
            reponse.raise_for_status()
            recue = ReponseHttp(
                url=str(reponse.url),
                status_code=reponse.status_code,
                content=reponse.content,
                sha256=hashlib.sha256(reponse.content).hexdigest(),
                content_type=reponse.headers.get("content-type", ""),
            )
            self.responses.append(recue)
            cache_reponse_autorise = "no-store" not in reponse.headers.get(
                "cache-control", ""
            ).casefold()
            if (
                self.cache is not None
                and not sans_cache
                and cache_reponse_autorise
                and reponse.status_code == 200
            ):
                self.cache.enregistrer(
                    url_requete,
                    reponse.content,
                    etag=reponse.headers.get("etag"),
                    last_modified=reponse.headers.get("last-modified"),
                    content_type=reponse.headers.get("content-type", ""),
                )
            return recue

        raise RuntimeError("La boucle de reprise HTTP s'est terminée de façon inattendue")

    def _temporisation(self, tentative: int) -> float:
        """Calcule le délai exponentiel de reprise avec une variation aléatoire."""
        base: float = min(60.0, max(self.delai, 1.0) * 2.0 ** (tentative - 1))
        bruit: float = random.uniform(-self.jitter, self.jitter)
        return max(0.0, base + bruit)


def _attendre_apres(reponse: httpx.Response) -> float | None:
    """Extrait et valide la valeur de l'en-tête Retry-After d'une réponse."""
    valeur: str | None = reponse.headers.get("retry-after")
    if valeur is None:
        return None
    try:
        return max(0.0, float(valeur))
    except ValueError:
        try:
            date_attente = parsedate_to_datetime(valeur)
            if date_attente.tzinfo is None:
                date_attente = date_attente.replace(tzinfo=UTC)
            return max(0.0, (date_attente - datetime.now(UTC)).total_seconds())
        except (TypeError, ValueError, OverflowError):
            return None


def _verifier_mode_hors_ligne() -> None:
    """Empêche tout accès réseau lorsque le mode de démonstration est actif."""
    if os.environ.get("THREATMAP_DEMO_MODE", "").lower() == "true":
        raise RuntimeError("Les requêtes réseau sont désactivées en mode démonstration")
