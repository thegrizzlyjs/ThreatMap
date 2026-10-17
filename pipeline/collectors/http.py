"""Client HTTP poli : délai entre requêtes, reprises bornées, empreinte des réponses."""

# Algorithmes de hachage cryptographique
import hashlib

# Journalisation des requêtes et avertissements
import logging

# Mesure du temps et délais d'attente
import time

# Types pour les fonctions d'attente/horloge et dictionnaires
from collections.abc import Callable, Mapping

# Structure de données pour instancier des classes typées
from dataclasses import dataclass, field

# Type Any pour les retours JSON polymorphes
from typing import Any

# Client HTTP moderne pour Python
import httpx

# Logger spécifique au module HTTP
logger: logging.Logger = logging.getLogger(__name__)

# Codes de statut HTTP éligibles aux nouvelles tentatives automatiques
RETRYABLE_STATUS: set[int] = {429, 500, 502, 503, 504}


@dataclass(frozen=True)
class FetchedResponse:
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
        # Décode le binaire en JSON via un objet Response temporaire
        return httpx.Response(200, content=self.content).json()

    @property
    def text(self) -> str:
        """Décode et retourne le contenu de la réponse en chaîne de caractères UTF-8."""
        # Décode les octets en UTF-8 en remplaçant les caractères invalides
        return self.content.decode("utf-8", errors="replace")


@dataclass
class Fetcher:
    """Toutes les requêtes d'un collecteur passent par ici.

    - au moins ``delay`` secondes entre deux requêtes ;
    - au plus ``max_retries`` reprises (réseau, 429, 5xx), ``Retry-After`` respecté ;
    - chaque réponse est conservée avec son empreinte SHA-256 pour être archivée.
    """

    # En-tête User-Agent envoyé aux serveurs distants
    user_agent: str
    # Délai minimal en secondes entre deux requêtes consécutives
    delay: float = 1.0
    # Nombre maximal de tentatives en cas d'erreur transitoire
    max_retries: int = 3
    # Délai maximal d'attente pour chaque requête en secondes
    timeout: float = 30.0
    # Transport réseau personnalisé optionnel (ex: bouchon de test)
    transport: httpx.BaseTransport | None = None
    # Fonction utilisée pour suspendre l'exécution
    sleep: Callable[[float], None] = time.sleep
    # Horloge monotone pour mesurer les délais
    clock: Callable[[], float] = time.monotonic
    # Historique de toutes les réponses collectées
    responses: list[FetchedResponse] = field(default_factory=list)
    # Horodatage monotone de la dernière requête effectuée
    _last_request: float | None = None
    # Instance sous-jacente du client HTTP
    _client: httpx.Client | None = None

    def __enter__(self) -> "Fetcher":
        """Entre dans le gestionnaire de contexte."""
        # Retourne l'instance courante du Fetcher
        return self

    def __exit__(self, *_: object) -> None:
        """Ferme les ressources à la sortie du gestionnaire de contexte."""
        # Ferme la session HTTP
        self.close()

    def close(self) -> None:
        """Ferme la session et libère les connexions HTTP ouvertes."""
        # Vérifie si le client HTTP est instancié
        if self._client is not None:
            # Ferme le client HTTP
            self._client.close()
            # Réinitialise la référence à None
            self._client = None

    @property
    def client(self) -> httpx.Client:
        """Retourne ou instancie le client HTTP httpx réutilisable."""
        # Instancie le client httpx s'il n'existe pas encore
        if self._client is None:
            # Crée le client avec User-Agent, timeout et transport configurés
            self._client = httpx.Client(
                headers={"User-Agent": self.user_agent},
                timeout=self.timeout,
                follow_redirects=True,
                transport=self.transport,
            )
        # Retourne l'instance active du client
        return self._client

    def get(
        self,
        url: str,
        *,
        params: Mapping[str, str | int] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> FetchedResponse:
        """Exécute une requête HTTP GET avec temporisation, réessais et enregistrement."""
        # Compteur du nombre de tentatives effectuées
        attempt: int = 0
        # Boucle de réessai tant que les limites ne sont pas atteintes
        while True:
            # Respecte le délai de politesse entre requêtes
            self._wait_turn()
            try:
                # Effectue la requête GET via httpx
                response: httpx.Response = self.client.get(url, params=params, headers=headers)
            except httpx.TransportError as error:
                # Relance l'erreur si le nombre maximal d'essais est atteint
                if attempt >= self.max_retries:
                    raise
                # Incrémente le compteur de tentatives
                attempt += 1
                # Calcule le délai de temporisation exponentielle
                wait: float = self._backoff(attempt)
                # Enregistre un avertissement de reprise réseau
                logger.warning("Erreur réseau sur %s (%s), reprise %d dans %.1fs",
                               url, type(error).__name__, attempt, wait)
                # Attend avant la tentative suivante
                self.sleep(wait)
                continue
            # Gère les erreurs serveur ou de limitation de débit
            if response.status_code in RETRYABLE_STATUS and attempt < self.max_retries:
                # Incrémente le compteur de tentatives
                attempt += 1
                # Utilise Retry-After ou le calcul de backoff
                wait = _retry_after(response) or self._backoff(attempt)
                # Enregistre un avertissement HTTP
                logger.warning("HTTP %d sur %s, reprise %d dans %.1fs",
                               response.status_code, url, attempt, wait)
                # Attend le temps indiqué
                self.sleep(wait)
                continue
            # Lève une exception si le statut HTTP est en erreur 4xx/5xx
            response.raise_for_status()
            # Construit l'objet FetchedResponse avec empreinte SHA-256
            fetched = FetchedResponse(
                url=str(response.url),
                status_code=response.status_code,
                content=response.content,
                sha256=hashlib.sha256(response.content).hexdigest(),
                content_type=response.headers.get("content-type", ""),
            )
            # Enregistre la réponse dans la liste des réponses du fetcher
            self.responses.append(fetched)
            # Retourne la réponse collectée
            return fetched

    def _wait_turn(self) -> None:
        """Pause l'exécution pour respecter le délai configuré entre les requêtes."""
        # Récupère le temps courant
        now: float = self.clock()
        # Calcule le temps écoulé depuis la dernière requête
        if self._last_request is not None:
            # Calcule le temps restant à attendre
            remaining: float = self.delay - (now - self._last_request)
            # Met en pause si nécessaire
            if remaining > 0:
                self.sleep(remaining)
        # Met à jour l'horodatage de la dernière requête
        self._last_request = self.clock()

    def _backoff(self, attempt: int) -> float:
        """Calcule le délai d'attente exponentiel selon le rang de la tentative."""
        # Calcule une durée bornée à 60 secondes
        return float(min(60.0, max(self.delay, 1.0) * 2 ** (attempt - 1)))


def _retry_after(response: httpx.Response) -> float | None:
    """Extrait et valide la valeur de l'en-tête Retry-After d'une réponse."""
    # Récupère l'en-tête Retry-After
    value: str | None = response.headers.get("retry-after")
    # Retourne None si l'en-tête est absent
    if value is None:
        return None
    try:
        # Convertit en secondes et borne entre 0 et 300 secondes
        return min(300.0, max(0.0, float(value)))
    except ValueError:
        # Retourne None si la valeur n'est pas un nombre flottant
        return None
