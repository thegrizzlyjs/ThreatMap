from datetime import date

import pytest
from pydantic import ValidationError

from pipeline.modeles import Incident, SourceIncident


# Test that the Incident model accepts a valid payload
def test_incident_model_accepts_valid_payload() -> None:
    """Vérifie le comportement attendu par le test incident model accepts valid payload."""
    incident = Incident(
        id="inc-001",
        organization="Exemple SA",
        domain="example.fr",
        siren=None,
        sector="transport",
        threat_type="ransomware",
        group="example-group",
        first_claim_date=date(2026, 10, 1),
        verification_status="claimed",
        sources=(
            SourceIncident.model_validate(
                {
                    "url": "https://example.org/claim",
                    "type": "leak_site",
                    "date": date(2026, 10, 1),
                }
            ),
        ),
        corroboration_score=40,
    )

    assert incident.verification_status == "claimed"
    assert incident.sources[0].type == "leak_site"
    assert isinstance(incident.sources, tuple)
    with pytest.raises(ValidationError):
        incident.organization = "Autre organisation"
