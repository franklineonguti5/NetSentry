from datetime import UTC, datetime

import pytest

from netsentry.correlation.models import CorrelationGroup, RiskAssessment, RiskLevel
from netsentry.detection.models import DetectionFinding, DetectionSeverity
from netsentry.incidents.models import (
    Incident,
    IncidentAuditEntry,
    IncidentPriority,
    IncidentStatus,
)
from netsentry.ingestion.models import TelemetrySource
from netsentry.normalization.models import EventCategory, NormalizedEvent


@pytest.fixture
def correlation_group() -> CorrelationGroup:
    event = NormalizedEvent(
        source=TelemetrySource.ZEEK,
        category=EventCategory.CONNECTION,
        observed_at=datetime(2026, 12, 24, 10, 0, tzinfo=UTC),
        source_ip="192.168.1.10",
        destination_ip="203.0.113.10",
        source_port=50000,
        destination_port=443,
        protocol="TCP",
        provider_event_type="connection",
        provider_uid="C123",
        raw_payload={},
    )
    finding = DetectionFinding(
        rule_id="NET-001",
        title="Suspicious connection",
        description="Suspicious network connection detected",
        severity=DetectionSeverity.HIGH,
        event=event,
        evidence={"destination": "203.0.113.10"},
    )
    return CorrelationGroup(
        correlation_id="corr-001",
        source_ip="192.168.1.10",
        findings=(finding, finding),
        risk=RiskAssessment(
            score=70,
            level=RiskLevel.HIGH,
            reasons=("High severity detection",),
        ),
    )


@pytest.fixture
def incident(correlation_group: CorrelationGroup) -> Incident:
    timestamp = datetime(2026, 12, 24, 10, 0, tzinfo=UTC)
    return Incident(
        incident_id="INC-001",
        fingerprint="fingerprint-001",
        title="Suspicious outbound activity",
        description="Multiple suspicious outbound network events",
        priority=IncidentPriority.HIGH,
        evidence=(correlation_group,),
        created_at=timestamp,
        updated_at=timestamp,
    )


def test_valid_incident_is_created(incident: Incident) -> None:
    assert incident.incident_id == "INC-001"
    assert incident.status == IncidentStatus.OPEN
    assert incident.priority == IncidentPriority.HIGH
    assert len(incident.evidence) == 1


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("incident_id", ""),
        ("fingerprint", ""),
        ("title", ""),
        ("description", ""),
    ],
)
def test_incident_rejects_empty_required_fields(
    incident: Incident,
    field: str,
    value: str,
) -> None:
    from dataclasses import replace

    with pytest.raises(ValueError):
        replace(incident, **{field: value})


def test_incident_rejects_invalid_priority(incident: Incident) -> None:
    from dataclasses import replace

    with pytest.raises(ValueError):
        replace(incident, priority="urgent")  # type: ignore[arg-type]


def test_incident_rejects_invalid_status(incident: Incident) -> None:
    from dataclasses import replace

    with pytest.raises(ValueError):
        replace(incident, status="pending")  # type: ignore[arg-type]


def test_incident_requires_evidence() -> None:
    with pytest.raises(ValueError, match="at least one evidence"):
        Incident(
            incident_id="INC-002",
            fingerprint="fingerprint-002",
            title="Test incident",
            description="Test description",
            priority=IncidentPriority.LOW,
            evidence=(),
        )


def test_incident_rejects_duplicate_evidence(
    correlation_group: CorrelationGroup,
) -> None:
    with pytest.raises(ValueError, match="duplicate evidence"):
        Incident(
            incident_id="INC-003",
            fingerprint="fingerprint-003",
            title="test incident",
            description="Test description",
            priority=IncidentPriority.LOW,
            evidence=(correlation_group, correlation_group),
        )


def test_incident_rejects_naive_timestamps(incident: Incident) -> None:
    from dataclasses import replace

    with pytest.raises(ValueError, match="timezone-aware"):
        replace(incident, created_at=datetime(2026, 12, 24, 10, 0))


def test_incident_rejects_updated_at_before_created_at(
    incident: Incident,
) -> None:
    from dataclasses import replace

    with pytest.raises(ValueError, match="updated_at"):
        replace(
            incident,
            updated_at=datetime(2026, 12, 23, 10, 0, tzinfo=UTC),
        )


def test_closed_incident_requires_resolution_timestamp(
    incident: Incident,
) -> None:
    from dataclasses import replace

    with pytest.raises(ValueError, match="resolution timestamp"):
        replace(incident, status=IncidentStatus.CLOSED)


def test_valid_audit_entry() -> None:
    entry = IncidentAuditEntry(
        actor="analyst@example.com",
        action="incident_created",
        reason="Multiple correlated detection",
    )

    assert entry.actor == "analyst@example.com"
    assert entry.action == "incident_created"
    assert entry.timestamp.tzinfo is not None


def test_audit_entry_rejects_empty_actor() -> None:
    with pytest.raises(ValueError, match="actor"):
        IncidentAuditEntry(actor="", action="incident_created")


def test_audit_entry_rejects_empty_action() -> None:
    with pytest.raises(ValueError, match="action"):
        IncidentAuditEntry(actor="analyst", action="")


def test_audit_entry_rejects_naive_timestamp() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        IncidentAuditEntry(
            actor="analyst",
            action="incident_create",
            timestamp=datetime(2026, 12, 24, 10, 0),
        )
