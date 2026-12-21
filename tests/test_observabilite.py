import json
import logging
from typing import Any, cast
from wsgiref.types import StartResponse, WSGIEnvironment

from pipeline.observabilite.logger import FormateurJson
from pipeline.observabilite.metrics import RegistrePrometheus, creer_application_metrics


def test_registry_exports_prometheus_metrics() -> None:
    """Vérifie le comportement attendu par le test registry exports prometheus metrics."""
    registry = RegistrePrometheus()
    registry.enregistrer_run("cisa_kev", "success", 1.25)
    registry.enregistrer_items("cisa_kev", "vulnerability", 3)
    registry.enregistrer_http("cisa_kev", 200)
    registry.definir_circuit("cisa_kev", "example.test", "OPEN")

    exposition = registry.exposition()

    assert 'threatmap_collector_runs_total{collector="cisa_kev",status="success"} 1' in exposition
    assert 'threatmap_collector_duration_seconds_count{collector="cisa_kev"} 1' in exposition
    assert (
        'threatmap_items_ingested_total{collector="cisa_kev",source_type="vulnerability"} 3'
        in exposition
    )
    assert 'threatmap_http_requests_total{collector="cisa_kev",code="200"} 1' in exposition
    assert (
        'threatmap_circuit_breaker_state{collector="cisa_kev",target_host="example.test"} 2'
        in exposition
    )


def test_metrics_wsgi_endpoint_serves_metrics_and_rejects_other_paths() -> None:
    """Vérifie le comportement attendu par le scénario."""
    registry = RegistrePrometheus()
    registry.enregistrer_http("cert_fr", 304)
    application = creer_application_metrics(registry)

    def request(path: str) -> tuple[str, dict[str, str], bytes]:
        """Construit une requête WSGI factice pour le test.

        Args:
            path: Chemin de la ressource de test.

        Returns:
            Statut, en-têtes et corps de la réponse WSGI.
        """
        status = ""
        headers: dict[str, str] = {}

        def start_response(value: str, response_headers: list[tuple[str, str]]) -> None:
            """Capture le statut et les en-têtes de la réponse WSGI.

            Args:
                value: Valeur brute à examiner.
                response_headers: En-têtes de réponse simulés.
            """
            nonlocal status, headers
            status = value
            headers = dict(response_headers)

        body = b"".join(
            application(
                cast(WSGIEnvironment, {"PATH_INFO": path, "REQUEST_METHOD": "GET"}),
                cast(StartResponse, start_response),
            )
        )
        return status, headers, body

    status, headers, body = request("/metrics")
    assert status == "200 OK"
    assert headers["Content-Type"].startswith("text/plain; version=0.0.4")
    assert b'threatmap_http_requests_total{collector="cert_fr",code="304"} 1' in body

    not_found, _, _ = request("/other")
    assert not_found == "404 Not Found"


def test_json_formatter_includes_required_fields() -> None:
    """Vérifie le comportement attendu par le test json formatter includes required fields."""
    record = logging.LogRecord(
        name="pipeline.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="collecte terminée",
        args=(),
        exc_info=None,
    )
    record.collector = "cert_fr"
    record.run_id = "42"

    encoded = FormateurJson().format(record)
    entry: dict[str, Any] = json.loads(encoded)

    assert entry["level"] == "INFO"
    assert entry["collector"] == "cert_fr"
    assert entry["run_id"] == "42"
    assert entry["message"] == "collecte terminée"
    assert "timestamp" in entry
