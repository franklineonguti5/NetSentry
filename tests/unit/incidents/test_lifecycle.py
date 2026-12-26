from datetime import UTC, datetime

import pytest

from netsentry.correlation.models import CorrelationGroup, RiskAssessment, RiskLevel
from netsentry.detection.models import DetectionFinding, DetectionSeverity
from netsentry.incidents.lifecycle import transition_incident
from netsentry.incidents.models import (
    Incident,
    IncidentPriority,
    IncidentStatus,
)
from netsentry.ingestion.models import TelemetrySource
from netsentry.normalization.models import EventCategory, NormalizedEvent


@pytest.fixture
def incident() -> Incident:
    timestamp = datetime(2026, 12, 25, 10, 0, tzinfo=UTC)
    event = NormalizedEvent(
        source=TelemetrySource.ZEEK,
        category=EventCategory.CONNECTION,
        observed_at=timestamp,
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
    group = CorrelationGroup(
        correlation_id="corr-001",
        source_ip="192.168.1.10",
        findings=(finding, finding),
        risk=RiskAssessment(
            score=70,
            level=RiskLevel.HIGH,
            reasons=("High severity detection",),
        ),
    )
    return Incident(
        incident_id="INC-001",
        fingerprint="fingerprint-001",
        title="Suspicious outbound activity",
        description="Multiple suspicious outbound network events",
        priority=IncidentPriority.HIGH,
        evidence=(group,),
        created_at=timestamp,
        updated_at=timestamp,
    )


def test_open_incident_can_be_investigated(incident: Incident) -> None:
    updated = transition_incident(
        incident,
        IncidentStatus.INVESTIGATING,
        "analyst",
        "Investigation started",
    )

    assert updated.status == IncidentStatus.INVESTIGATING
    assert updated.updated_at >= incident.updated_at
    assert len(updated.audit_log) == 1
    assert updated.audit_log[0].previous_status == IncidentStatus.OPEN
    assert updated.audit_log[0].new_status == IncidentStatus.INVESTIGATING


@pytest.mark.parametrize(
    ("current", "target"),
    [
        (IncidentStatus.OPEN, IncidentStatus.INVESTIGATING),
        (IncidentStatus.INVESTIGATING, IncidentStatus.CONTAINED),
        (IncidentStatus.INVESTIGATING, IncidentStatus.RESOLVED),
        (IncidentStatus.CONTAINED, IncidentStatus.INVESTIGATING),
        (IncidentStatus.CONTAINED, IncidentStatus.RESOLVED),
        (IncidentStatus.RESOLVED, IncidentStatus.INVESTIGATING),
        (IncidentStatus.RESOLVED, IncidentStatus.CLOSED),
    ],
)
def test_allowed_transitions(
    incident: Incident,
    current: IncidentStatus,
    target: IncidentStatus,
) -> None:
    from dataclasses import replace

    changes = {"status": current}
    if current == IncidentStatus.RESOLVED:
        changes["resolved_at"] = incident.updated_at
    current_incident = replace(incident, **changes)
    updated = transition_incident(
        current_incident,
        target,
        "analyst",
        "valid transition",
    )

    assert updated.status == target


@pytest.mark.parametrize(
    ("current", "target"),
    [
        (IncidentStatus.OPEN, IncidentStatus.CONTAINED),
        (IncidentStatus.OPEN, IncidentStatus.RESOLVED),
        (IncidentStatus.INVESTIGATING, IncidentStatus.OPEN),
        (IncidentStatus.CONTAINED, IncidentStatus.OPEN),
        (IncidentStatus.CLOSED, IncidentStatus.INVESTIGATING),
    ],
)
def test_rejects_invalid_transitions(
    incident: Incident,
    current: IncidentStatus,
    target: IncidentStatus,
) -> None:
    from dataclasses import replace

    changes = {"status": current}
    if current == IncidentStatus.CLOSED:
        changes["resolved_at"] = incident.updated_at
        changes["closed_at"] = incident.updated_at
    current_incident = replace(incident, **changes)

    with pytest.raises(ValueError, match="not allowed"):
        transition_incident(
            current_incident,
            target,
            "analyst",
            "Invalid transition",
        )


def test_resolving_incident_sets_resolution_timestamp(
    incident: Incident,
) -> None:
    investigating = transition_incident(
        incident,
        IncidentStatus.INVESTIGATING,
        "analyst",
        "Investigation started",
    )
    resolved = transition_incident(
        investigating, IncidentStatus.RESOLVED, "analyst", "Threat removed"
    )

    assert resolved.resolved_at == resolved.updated_at
    assert resolved.closed_at is None


def test_reopening_resolved_incident_clears_resolution_timestamp(
    incident: Incident,
) -> None:
    investigating = transition_incident(
        incident,
        IncidentStatus.INVESTIGATING,
        "analyst",
        "Investigation started",
    )
    resolved = transition_incident(
        investigating,
        IncidentStatus.RESOLVED,
        "analyst",
        "Threat removed",
    )
    reopened = transition_incident(
        resolved,
        IncidentStatus.INVESTIGATING,
        "analyst",
        "New suspicious activity discovered",
    )

    assert reopened.status == IncidentStatus.INVESTIGATING
    assert reopened.resolved_at is None
    assert len(reopened.audit_log) == 3


def test_closing_resolved_incident_sets_closed_timestamp(
    incident: Incident,
) -> None:
    investigating = transition_incident(
        incident,
        IncidentStatus.INVESTIGATING,
        "analyst",
        "Investigation started",
    )
    resolved = transition_incident(
        investigating,
        IncidentStatus.RESOLVED,
        "analyst",
        "Threat removed",
    )
    closed = transition_incident(
        resolved,
        IncidentStatus.CLOSED,
        "analyst",
        "Investigation completed",
    )

    assert closed.status == IncidentStatus.CLOSED
    assert closed.closed_at == closed.updated_at
    assert closed.resolved_at is not None


@pytest.mark.parametrize(
    ("actor", "reason"),
    [
        ("", "Valid reason"),
        ("analyst", ""),
    ],
)
def test_rejects_empty_actor_or_reason(
    incident: Incident,
    actor: str,
    reason: str,
) -> None:
    with pytest.raises(ValueError):
        transition_incident(
            incident,
            IncidentStatus.INVESTIGATING,
            actor,
            reason,
        )


def test_rejects_naive_transition_timestamp(incident: Incident) -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        transition_incident(
            incident,
            IncidentStatus.INVESTIGATING,
            "analyst",
            "Investigation started",
            datetime(2026, 12, 25, 11, 0),
        )


def test_rejects_timestamp_before_last_update(incident: Incident) -> None:
    with pytest.raises(ValueError, match="precede updated_at"):
        transition_incident(
            incident,
            IncidentStatus.INVESTIGATING,
            "analyst",
            "Investigation started",
            datetime(2026, 12, 25, 9, 0, tzinfo=UTC),
        )


def test_transaction_does_not_mutate_original_incident(
    incident: Incident,
) -> None:
    updated = transition_incident(
        incident,
        IncidentStatus.INVESTIGATING,
        "analyst",
        "Investigation started",
    )

    assert incident.status == IncidentStatus.OPEN
    assert incident.audit_log == ()
    assert updated is not incident
