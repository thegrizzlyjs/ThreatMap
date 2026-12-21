"""Métriques Prometheus légères, sans dépendance d'exécution externe."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from threading import Thread
from wsgiref.simple_server import WSGIServer, make_server
from wsgiref.types import StartResponse, WSGIEnvironment

_BUCKETS: tuple[float, ...] = (0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0)
_ETATS_CIRCUIT: dict[str, int] = {"CLOSED": 0, "HALF_OPEN": 1, "OPEN": 2}
_DESCRIPTIONS: tuple[tuple[str, str, str], ...] = (
    (
        "threatmap_collector_runs_total",
        "Nombre d'exécutions de collecteurs par source et statut.",
        "counter",
    ),
    (
        "threatmap_collector_duration_seconds",
        "Durée des exécutions de collecteurs en secondes.",
        "histogram",
    ),
    (
        "threatmap_items_ingested_total",
        "Nombre d'éléments nouveaux enregistrés par source et type.",
        "counter",
    ),
    (
        "threatmap_circuit_breaker_state",
        "État du circuit breaker : 0 fermé, 1 semi-ouvert, 2 ouvert.",
        "gauge",
    ),
    (
        "threatmap_http_requests_total",
        "Nombre de réponses HTTP par collecteur et code de statut.",
        "counter",
    ),
)

Labels = tuple[tuple[str, str], ...]
WSGIApplication = Callable[[WSGIEnvironment, StartResponse], Iterable[bytes]]


class RegistrePrometheus:
    """Registre thread-safe des métriques d'ingestion ThreatMap."""

    def __init__(self) -> None:
        """Initialise les structures protégées par verrou pour les métriques."""
        self._lock = threading.Lock()
        self._counters: dict[str, dict[Labels, float]] = {}
        self._gauges: dict[str, dict[Labels, float]] = {}
        self._histograms: dict[Labels, tuple[list[int], float, int]] = {}

    def enregistrer_run(self, collector: str, status: str, duration: float) -> None:
        """Compte une exécution et ajoute sa durée à l'histogramme.

        Args:
            collector: Nom du collecteur exécuté.
            status: Statut final de l'exécution (``success``, ``skipped``, ``failed``).
            duration: Durée mesurée en secondes.
        """
        self._incrementer(
            "threatmap_collector_runs_total", (("collector", collector), ("status", status))
        )
        labels: Labels = (("collector", collector),)
        with self._lock:
            counts, total, observations = self._histograms.get(
                labels, ([0] * len(_BUCKETS), 0.0, 0)
            )
            for index, bucket in enumerate(_BUCKETS):
                if duration <= bucket:
                    counts[index] += 1
            self._histograms[labels] = (counts, total + duration, observations + 1)

    def enregistrer_items(self, collector: str, source_type: str, amount: int = 1) -> None:
        """Ajoute les nouveaux éléments ingérés pour une source et un type.

        Args:
            collector: Nom du collecteur ayant ingéré les éléments.
            source_type: Catégorie de données ingérées.
            amount: Nombre d'éléments nouveaux à comptabiliser.
        """
        if amount > 0:
            self._incrementer(
                "threatmap_items_ingested_total",
                (("collector", collector), ("source_type", source_type)),
                amount,
            )

    def enregistrer_http(self, collector: str, code: int) -> None:
        """Compte une réponse HTTP par collecteur et code de statut.

        Args:
            collector: Nom du collecteur à l'origine de la requête.
            code: Code de statut HTTP retourné par le serveur distant.
        """
        self._incrementer(
            "threatmap_http_requests_total", (("collector", collector), ("code", str(code)))
        )

    def definir_circuit(self, collector: str, target_host: str, state: str) -> None:
        """Enregistre l'état du disjoncteur associé à un hôte.

        Args:
            collector: Nom du collecteur associé au disjoncteur.
            target_host: Nom d'hôte cible protégé par le disjoncteur.
            state: État courant (``CLOSED``, ``HALF_OPEN`` ou ``OPEN``).

        Raises:
            ValueError: Si ``state`` ne correspond à aucun état connu.
        """
        if state not in _ETATS_CIRCUIT:
            raise ValueError(f"État de circuit inconnu : {state}")
        labels: Labels = (("collector", collector), ("target_host", target_host))
        with self._lock:
            self._gauges.setdefault("threatmap_circuit_breaker_state", {})[labels] = float(
                _ETATS_CIRCUIT[state]
            )

    def exposition(self) -> str:
        """Sérialise les métriques au format texte Prometheus 0.0.4.

        Returns:
            Contenu texte complet prêt à être servi sur ``/metrics``.
        """
        with self._lock:
            counters = {name: dict(values) for name, values in self._counters.items()}
            gauges = {name: dict(values) for name, values in self._gauges.items()}
            histograms = {
                labels: (counts.copy(), total, observations)
                for labels, (counts, total, observations) in self._histograms.items()
            }

        lines: list[str] = []
        for name, help_text, metric_type in _DESCRIPTIONS:
            lines.extend((f"# HELP {name} {help_text}", f"# TYPE {name} {metric_type}"))
            if metric_type == "counter":
                values = counters.get(name, {})
                lines.extend(
                    f"{name}{_formater_labels(labels)} {_formater_nombre(value)}"
                    for labels, value in sorted(values.items())
                )
            elif metric_type == "gauge":
                values = gauges.get(name, {})
                lines.extend(
                    f"{name}{_formater_labels(labels)} {_formater_nombre(value)}"
                    for labels, value in sorted(values.items())
                )
            else:
                for labels, (counts, total, observations) in sorted(histograms.items()):
                    for bucket, count in zip(_BUCKETS, counts, strict=True):
                        bucket_labels = (*labels, ("le", _formater_nombre(bucket)))
                        lines.append(f"{name}_bucket{_formater_labels(bucket_labels)} {count}")
                    lines.append(
                        f"{name}_bucket{_formater_labels((*labels, ('le', '+Inf')))} {observations}"
                    )
                    lines.append(f"{name}_sum{_formater_labels(labels)} {_formater_nombre(total)}")
                    lines.append(f"{name}_count{_formater_labels(labels)} {observations}")
        return "\n".join(lines) + "\n"

    def _incrementer(self, name: str, labels: Labels, amount: int = 1) -> None:
        """Incrémente un compteur sous le verrou du registre.

        Args:
            name: Nom de la métrique.
            labels: Étiquettes associées à la métrique.
            amount: Quantité à ajouter au compteur.
        """
        with self._lock:
            values = self._counters.setdefault(name, {})
            values[labels] = values.get(labels, 0.0) + amount


def creer_application_metrics(registre: RegistrePrometheus) -> WSGIApplication:
    """Crée une application WSGI qui expose le point de terminaison ``/metrics``.

    Args:
        registre: Registre Prometheus à exposer sur ``/metrics``.

    Returns:
        Fonction WSGI conforme répondant aux requêtes ``GET`` et ``HEAD``.
    """

    def _application(
        environ: WSGIEnvironment,
        start_response: StartResponse,
    ) -> Iterable[bytes]:
        """Répond au point /metrics et rejette les chemins ou méthodes non pris en charge.

        Args:
            environ: Variables de la requête WSGI.
            start_response: Fonction WSGI recevant le statut et les en-têtes.

        Returns:
            Corps de la réponse WSGI.
        """
        if environ.get("PATH_INFO") != "/metrics":
            body = b"Not Found\n"
            start_response(
                "404 Not Found",
                [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(body)))],
            )
            return [body]
        if environ.get("REQUEST_METHOD") not in {"GET", "HEAD"}:
            body = b"Method Not Allowed\n"
            start_response(
                "405 Method Not Allowed",
                [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(body)))],
            )
            return [body]
        body = registre.exposition().encode("utf-8")
        start_response(
            "200 OK",
            [
                ("Content-Type", "text/plain; version=0.0.4; charset=utf-8"),
                ("Content-Length", str(len(body))),
            ],
        )
        return [b""] if environ.get("REQUEST_METHOD") == "HEAD" else [body]

    return _application


@contextmanager
def servir_metrics(
    registre: RegistrePrometheus, host: str = "127.0.0.1", port: int = 8000
) -> Iterator[WSGIServer]:
    """Sert ``/metrics`` dans un thread pendant la durée du contexte.

    Args:
        registre: Registre Prometheus exposé par le serveur HTTP local.
        host: Adresse d'écoute locale du serveur WSGI.
        port: Port d'écoute TCP du serveur de métriques.

    Yields:
        Instance ``WSGIServer`` active pendant la durée du bloc ``with``.
    """
    server = make_server(host, port, creer_application_metrics(registre))
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def _formater_labels(labels: Labels) -> str:
    """Sérialise les étiquettes Prometheus avec échappement JSON des valeurs.

    Args:
        labels: Étiquettes associées à la métrique.

    Returns:
        Étiquettes encodées pour Prometheus.
    """
    if not labels:
        return ""
    return "{" + ",".join(f"{name}={json.dumps(value)}" for name, value in labels) + "}"


def _formater_nombre(value: float) -> str:
    """Formate un nombre en évitant les décimales inutiles.

    Args:
        value: Valeur brute à examiner.

    Returns:
        Représentation numérique au format Prometheus.
    """
    return str(int(value)) if value.is_integer() else repr(value)


METRIQUES = RegistrePrometheus()
