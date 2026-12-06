"""Exceptions documentées du transport HTTP des collecteurs."""

import httpx


class CircuitBreakerOpenException(RuntimeError):
    """Levée lorsqu'un hôte est isolé par son circuit-breaker."""


class MaxRetriesException(httpx.HTTPStatusError):
    """Échec HTTP transitoire après épuisement du nombre de reprises."""


class RateLimitExceededException(MaxRetriesException):
    """Réponse HTTP 429 persistante après respect des délais Retry-After."""


class NetworkTransientError(httpx.TransportError):
    """Erreur réseau transitoire (latence, saturation de flux, fermeture de socket)."""
