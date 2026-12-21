"""Client HTTP poli : délai entre requêtes, reprises bornées, empreinte des réponses."""

import asyncio
import hashlib
import ipaddress
import logging
import random
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, TypeVar

import httpx

from pipeline.collecteurs.cache import CacheHttp
from pipeline.exceptions import (
    CircuitBreakerOpenException,
    MaxRetriesException,
    NetworkTransientError,
    RateLimitExceededException,
)

_T = TypeVar("_T")

# Logger spécifique au module HTTP
logger: logging.Logger = logging.getLogger(__name__)

# Codes de statut HTTP éligibles aux nouvelles tentatives automatiques
STATUTS_REESSAYABLES: set[int] = {408, 429, 500, 502, 503, 504}

# Exceptions transitoires réseau éligibles au backoff exponentiel
ERREURS_RESEAU_TRANSITOIRES: tuple[type[BaseException], ...] = (
    NetworkTransientError,
    httpx.TransportError,
    httpx.StreamError,
    TimeoutError,
    OSError,
)

# Hôtes locaux interdits comme cible de redirection (protection SSRF)
HOTES_LOCAUX_INTERDITS: frozenset[str] = frozenset({"localhost", "localhost.localdomain"})


class RedirectionRefuseeError(httpx.HTTPError):
    """Redirection vers une cible non sûre (schéma, rétrogradation ou hôte interne)."""


def verifier_redirection(reponse: httpx.Response) -> None:
    """Refuse les redirections vers un hôte interne ou un schéma non sûr.

    Args:
        reponse: Réponse reçue ; seules les redirections sont contrôlées.

    Raises:
        RedirectionRefuseeError: Si la cible n'est pas en HTTP(S), rétrograde
            HTTPS vers HTTP, vise ``localhost`` ou une adresse IP non publique.
    """
    if not reponse.has_redirect_location:
        return
    origine = reponse.request.url
    cible = origine.join(reponse.headers["location"])
    if "X-API-KEY" in reponse.request.headers and (origine.host, origine.port) != (
        cible.host,
        cible.port,
    ):
        raise RedirectionRefuseeError("Changement d’origine avec clé API")
    hote = (cible.host or "").rstrip(".").casefold()
    if cible.scheme not in {"http", "https"}:
        raise RedirectionRefuseeError(f"Redirection refusée : schéma {cible.scheme!r} interdit")
    if origine.scheme == "https" and cible.scheme != "https":
        raise RedirectionRefuseeError("Redirection refusée : rétrogradation HTTPS vers HTTP")
    if not hote or hote in HOTES_LOCAUX_INTERDITS or hote.endswith(".localhost"):
        raise RedirectionRefuseeError(f"Redirection refusée vers l'hôte local {hote!r}")
    try:
        adresse = ipaddress.ip_address(hote.strip("[]"))
    except ValueError:
        return
    if not adresse.is_global:
        raise RedirectionRefuseeError(f"Redirection refusée vers l'adresse non publique {hote!r}")


async def _verifier_redirection_async(reponse: httpx.Response) -> None:
    """Adaptateur asynchrone de :func:`verifier_redirection` pour ``httpx.AsyncClient``.

    Args:
        reponse: Réponse HTTP reçue du serveur.
    """
    verifier_redirection(reponse)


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
        """Initialise les seuils du disjoncteur et les états par hôte.

        Args:
            seuil_echecs: Nombre d'échecs déclenchant l'ouverture du circuit.
            ouverture: Durée d'ouverture du circuit en secondes.
        """
        self.seuil_echecs = seuil_echecs
        self.ouverture = ouverture
        self._disjoncteurs: dict[str, _Disjoncteur] = {}
        self._seaux: dict[str, _SeauJetons] = {}

    async def autoriser(self, hote: str, maintenant: float) -> tuple[_Disjoncteur, bool]:
        """Autorise une requête ou signale un circuit ouvert ou une sonde déjà active.

        Args:
            hote: Nom d'hôte cible de la requête.
            maintenant: Horodatage monotone courant en secondes.

        Returns:
            Couple ``(disjoncteur, est_sonde_half_open)`` pour suivre le résultat.

        Raises:
            CircuitBreakerOpenException: Si le disjoncteur est ouvert ou déjà en sonde.
        """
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
        """Réinitialise le disjoncteur après une réponse réussie.

        Args:
            disjoncteur: État du disjoncteur associé à l'hôte.
            sonde: Indique si la requête représentait une sonde ``HALF_OPEN``.
        """
        async with disjoncteur.verrou:
            if sonde or disjoncteur.etat == "CLOSED":
                disjoncteur.etat = "CLOSED"
                disjoncteur.echecs = 0
                disjoncteur.sonde_en_cours = False

    async def echec(self, disjoncteur: _Disjoncteur, sonde: bool, maintenant: float) -> None:
        """Compte un échec et ouvre le circuit lorsque le seuil est atteint.

        Args:
            disjoncteur: État du disjoncteur associé à l'hôte.
            sonde: Indique si la requête représentait une sonde ``HALF_OPEN``.
            maintenant: Horodatage monotone courant en secondes.
        """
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

    async def liberer_sonde(self, disjoncteur: _Disjoncteur, sonde: bool) -> None:
        """Libère une sonde ``HALF_OPEN`` interrompue sans résultat exploitable.

        Args:
            disjoncteur: État du disjoncteur associé à l'hôte.
            sonde: Indique si l'appelant détenait le jeton de sonde ``HALF_OPEN``.
        """
        if not sonde:
            return
        async with disjoncteur.verrou:
            disjoncteur.sonde_en_cours = False

    def etats_circuit(self) -> dict[str, str]:
        """Retourne un instantané des états de disjoncteur par hôte.

        Returns:
            Dictionnaire ``{hote: etat}`` (``CLOSED``, ``HALF_OPEN`` ou ``OPEN``).
        """
        return {hote: disjoncteur.etat for hote, disjoncteur in self._disjoncteurs.items()}

    async def attendre_tour(
        self,
        hote: str,
        intervalle: float,
        clock: Callable[[], float],
        sleep: Callable[[float], Awaitable[None]],
    ) -> None:
        """Applique un seau de jetons à capacité un pour chaque hôte.

        Args:
            hote: Nom d'hôte pour lequel réguler le débit.
            intervalle: Délai minimal en secondes entre deux requêtes vers cet hôte.
            clock: Horloge monotone injectable retournant des secondes.
            sleep: Coroutine d'attente injectable.
        """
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
        """Décode et retourne le contenu de la réponse au format JSON.

        Returns:
            Structure Python désérialisée depuis le corps JSON.
        """
        return httpx.Response(200, content=self.content).json()

    @property
    def texte(self) -> str:
        """Décode le contenu de la réponse en UTF-8.

        Returns:
            Contenu textuel décodé en remplaçant les séquences invalides.
        """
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
        """Entre dans le gestionnaire de contexte.

        Returns:
            Client synchrone utilisable dans le bloc de contexte.
        """
        return self

    def __exit__(self, *_: object) -> None:
        """Ferme les ressources à la sortie du gestionnaire de contexte.

        Args:
            *_: Informations d'exception transmises à la sortie du contexte.
        """
        self.fermer()

    def fermer(self) -> None:
        """Ferme la session et libère les connexions HTTP ouvertes."""
        if self._client is not None:
            self._client.close()
            self._client = None

    @property
    def client(self) -> httpx.Client:
        """Retourne ou instancie le client HTTP httpx réutilisable.

        Returns:
            Session ``httpx.Client`` configurée avec contrôle des redirections.
        """
        if self._client is None:
            self._client = httpx.Client(
                headers={"User-Agent": self.agent_utilisateur},
                timeout=self.delai_attente,
                follow_redirects=True,
                transport=self.transport,
                event_hooks={"response": [verifier_redirection]},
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
        """Exécute une requête GET avec temporisation, reprises et archivage facultatif.

        Args:
            url: URL cible de la requête HTTP.
            params: Paramètres de requête URL optionnels.
            headers: En-têtes HTTP supplémentaires optionnels.
            conserver_reponse: Conserve la réponse dans ``self.responses`` si vrai.

        Returns:
            Objet ``ReponseHttp`` contenant le statut, le corps et son empreinte SHA-256.

        Raises:
            NetworkTransientError: Si une erreur réseau transitoire persiste.
            httpx.HTTPStatusError: Si le serveur retourne un code d'erreur HTTP final.
        """
        tentative: int = 0
        while True:
            self._attendre_tour()
            try:
                reponse: httpx.Response = self.client.get(url, params=params, headers=headers)
            except ERREURS_RESEAU_TRANSITOIRES as erreur:
                if isinstance(erreur, RedirectionRefuseeError):
                    raise
                if tentative >= self.tentatives_max:
                    raise NetworkTransientError(
                        f"Erreur réseau persistante sur {url} : {erreur}"
                    ) from erreur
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
        """Calcule le délai d'attente exponentiel selon le rang de la tentative.

        Args:
            tentative: Numéro de la tentative de requête.

        Returns:
            Durée d'attente en secondes avant la tentative suivante.
        """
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
        """Entre dans le gestionnaire de contexte asynchrone.

        Returns:
            Client asynchrone utilisable dans le bloc de contexte.
        """
        return self

    async def __aexit__(self, *_: object) -> None:
        """Ferme le client à la sortie du gestionnaire de contexte asynchrone.

        Args:
            *_: Informations d'exception transmises à la sortie du contexte.
        """
        await self.fermer()

    async def fermer(self) -> None:
        """Ferme la session HTTP asynchrone si elle a été créée."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    @property
    def client(self) -> httpx.AsyncClient:
        """Retourne ou crée le client HTTP asynchrone réutilisable.

        Returns:
            Session ``httpx.AsyncClient`` configurée avec contrôle des redirections.
        """
        if self._client is None:
            self._client = httpx.AsyncClient(
                headers={"User-Agent": self.agent_utilisateur},
                timeout=self.delai_attente,
                follow_redirects=True,
                transport=self.transport,
                event_hooks={"response": [_verifier_redirection_async]},
            )
        return self._client

    async def recuperer(
        self,
        url: str,
        *,
        params: Mapping[str, str | int] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> ReponseHttp:
        """Exécute un GET avec cache conditionnel, contrôle de débit et reprises bornées.

        Args:
            url: URL cible de la requête HTTP.
            params: Paramètres de requête URL optionnels.
            headers: En-têtes HTTP supplémentaires optionnels.

        Returns:
            Objet ``ReponseHttp`` issu du réseau ou du cache conditionnel (``304``).

        Raises:
            CircuitBreakerOpenException: Si le disjoncteur de l'hôte est ouvert.
            RateLimitExceededException: Si un code 429 persiste après les reprises.
            MaxRetriesException: Si une erreur 408 ou 5xx persiste après les reprises.
            NetworkTransientError: Si l'erreur réseau persiste après toutes les reprises.
            httpx.HTTPStatusError: Pour tout autre statut HTTP d'erreur non réessayable.
            RuntimeError: Si la boucle s'interrompt anormalement ou sans corps pour 304.
            RedirectionRefuseeError: Si la redirection enfreint la politique HTTP.
        """
        url_requete = str(httpx.Request("GET", url, params=params).url)
        hote = httpx.URL(url_requete).host or ""
        sans_cache = any(
            nom.casefold() == "cache-control" and "no-store" in valeur.casefold()
            for nom, valeur in (headers or {}).items()
        )
        entree_cache = (
            self.cache.obtenir(url_requete) if self.cache is not None and not sans_cache else None
        )
        entetes = dict(headers or {})
        if entree_cache is not None:
            if entree_cache.etag is not None:
                entetes.setdefault("If-None-Match", entree_cache.etag)
            if entree_cache.last_modified is not None:
                entetes.setdefault("If-Modified-Since", entree_cache.last_modified)

        for tentative in range(max(0, self.tentatives_max) + 1):
            disjoncteur, sonde = await self.politique.autoriser(hote, self.clock())
            sonde_resolue = False
            try:
                await self.politique.attendre_tour(hote, self.delai, self.clock, self.sleep)
                try:
                    reponse = await self.client.get(url_requete, headers=entetes)
                except RedirectionRefuseeError:
                    await self.politique.echec(disjoncteur, sonde, self.clock())
                    sonde_resolue = True
                    raise
                except ERREURS_RESEAU_TRANSITOIRES as erreur:
                    await self.politique.echec(disjoncteur, sonde, self.clock())
                    sonde_resolue = True
                    if tentative >= max(0, self.tentatives_max):
                        raise NetworkTransientError(
                            f"Erreur réseau persistante sur {url} : {erreur}"
                        ) from erreur
                    attente = self._temporisation(tentative + 1)
                    logger.warning(
                        "Erreur réseau sur %s (%s), reprise %d dans %.1fs",
                        url,
                        type(erreur).__name__,
                        tentative + 1,
                        attente,
                    )
                    await self.sleep(attente)
                    continue

                self.statuts_http.append(reponse.status_code)
                if reponse.status_code == 304:
                    await self.politique.succes(disjoncteur, sonde)
                    sonde_resolue = True
                    if entree_cache is None:
                        reponse.raise_for_status()
                        raise RuntimeError(
                            "Réponse 304 reçue sans corps correspondant dans le cache"
                        )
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
                    sonde_resolue = True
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
                sonde_resolue = True
                reponse.raise_for_status()
            finally:
                if not sonde_resolue:
                    await self.politique.liberer_sonde(disjoncteur, sonde)
            recue = ReponseHttp(
                url=str(reponse.url),
                status_code=reponse.status_code,
                content=reponse.content,
                sha256=hashlib.sha256(reponse.content).hexdigest(),
                content_type=reponse.headers.get("content-type", ""),
            )
            self.responses.append(recue)
            cache_reponse_autorise = (
                "no-store" not in reponse.headers.get("cache-control", "").casefold()
            )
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
        """Calcule le délai exponentiel de reprise avec une variation aléatoire.

        Args:
            tentative: Numéro de la tentative de requête.

        Returns:
            Durée d'attente en secondes avant la tentative suivante.
        """
        base: float = min(60.0, max(self.delai, 1.0) * 2.0 ** (tentative - 1))
        bruit: float = random.uniform(-self.jitter, self.jitter)
        return max(0.0, base + bruit)


async def executer_avec_reprise_reseau(
    operation: Callable[[], Awaitable[_T]],
    *,
    tentatives_max: int = 3,
    delai_min: float = 2.0,
    delai_max: float = 10.0,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> _T:
    """Exécute une coroutine réseau avec backoff exponentiel sur erreur transitoire.

    Args:
        operation: Fonction asynchrone sans argument déclenchant l'appel réseau.
        tentatives_max: Nombre maximal d'essais (minimum un).
        delai_min: Délai plancher en secondes avant la première reprise.
        delai_max: Délai plafond en secondes du backoff exponentiel.
        sleep: Coroutine d'attente injectable (``asyncio.sleep`` par défaut).

    Returns:
        Résultat retourné par ``operation`` en cas de succès.

    Raises:
        ValueError: Si ``tentatives_max`` est strictement inférieur à un.
        NetworkTransientError: Si une erreur réseau transitoire persiste après essais.
    """
    if tentatives_max < 1:
        raise ValueError("tentatives_max doit être supérieur ou égal à un.")
    for tentative in range(tentatives_max):
        try:
            return await operation()
        except ERREURS_RESEAU_TRANSITOIRES as erreur:
            if isinstance(erreur, RedirectionRefuseeError):
                raise
            if tentative >= tentatives_max - 1:
                if isinstance(erreur, NetworkTransientError):
                    raise
                raise NetworkTransientError(str(erreur)) from erreur
            attente = min(delai_max, max(delai_min, 2.0**tentative))
            if attente > 0:
                await sleep(attente)
    raise NetworkTransientError("Échec réseau après épuisement des tentatives.")


def _attendre_apres(reponse: httpx.Response) -> float | None:
    """Extrait et valide la valeur de l'en-tête Retry-After d'une réponse.

    Args:
        reponse: Réponse HTTP reçue du serveur.

    Returns:
        Délai de reprise en secondes, ou None en l'absence de délai exploitable.
    """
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
