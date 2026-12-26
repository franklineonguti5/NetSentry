from datetime import UTC, datetime, timedelta

import pytest

from netsentry.correlation.models import (
    CorrelationGroup,
    RiskAssessment,
    RiskLevel,
)
from netsentry.detection.models import DetectionFinding, DetectionSeverity
from netsentry.incidents.manager import IncidentManager
from netsentry.incidents.models import IncidentPriority, IncidentStatus
from netsentry.ingestion.models import TelemetrySource
from netsentry.normalization.models import EventCategory, NormalizedEvent


@pytest.fixture
def group() -> CorrelationGroup:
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
def manager() -> IncidentManager:
    return IncidentManager()

def make_group(
    original:CorrelationGroup,
    correlation_id: str,
    minutes_later: int = 0,
    risk: RiskLevel = RiskLevel.HIGH,
    destination_ip: str = "203.0.113.10",
) -> CorrelationGroup:
    from dataclasses import replace

    findings = tuple(
        replace(
            finding,
            event=replace(
                finding.event,
                observed_at=finding.event.observed_at
                + timedelta(minutes=minutes_later),
                destination_ip=destination_ip,
            ),
        )
        for finding in original.findings
    )

    scores = {
        RiskLevel.INFORMATIONAL: 5,
        RiskLevel.LOW: 20,
        RiskLevel.MEDIUM: 40,
        RiskLevel.HIGH: 70,
        RiskLevel.CRITICAL: 90,
    }

    return CorrelationGroup(
        correlation_id=correlation_id,
        source_ip=original.source_ip,
        findings=findings,
        risk=RiskAssessment(
            score=scores[risk],
            level=risk,
            reasons=("Test risk",),
        ),
    )

def test_create_incident(manager: IncidentManager, group: CorrelationGroup) -> None:
    incident = manager.create_or_update(group, "analyst")

    assert incident.status == IncidentStatus.OPEN
    assert incident.priority == IncidentPriority.HIGH
    assert incident.evidence == (group,)
    assert incident.audit_log[0].action == "incident_created"

def test_generates_unique_incident_ids(
    manager: IncidentManager,
    group: CorrelationGroup,
) -> None:
    first = manager.create_or_update(group, "analyst")
    second_group = make_group(
        group,
        "corr-002",
        destination_ip="203.0.113.20",
    )
    second = manager.create_or_update(second_group, "analyst")

    assert first.incident_id != second.incident_id

def test_matching_evidence_updates_existing_incident(
    manager: IncidentManager,
    group: CorrelationGroup,
) -> None:
    first = manager.create_or_update(group, "analyst")
    second_group = make_group(group, "corr-002", minutes_later=10)

    updated = manager.create_or_update(second_group, "analyst")

    assert updated.incident_id == first.incident_id
    assert len(updated.evidence) == 2
    assert updated.audit_log[-1].action == "evidence_added"

def test_duplicate_correlation_group_does_not_duplicate_evidence(
    manager: IncidentManager,
    group: CorrelationGroup,
) -> None:
    first = manager.create_or_update(group, "analyst")
    second = manager.create_or_update(group, "analyst")

    assert first.incident_id == second.incident_id
    assert len(second.evidence) == 1
    assert len(second.audit_log) == 1

def test_updates_priority_when_high_risk_evidence_arrives(
    manager: IncidentManager,
    group: CorrelationGroup,
) -> None:
    first = manager.create_or_update(group, "analyst")
    critical_group = make_group(
        group,
        "corr-002",
        minutes_later=10,
        risk=RiskLevel.CRITICAL,
    )

    updated = manager.create_or_update(critical_group, "analyst")

    assert updated.incident_id == first.incident_id
    assert updated.priority == IncidentPriority.CRITICAL

def test_does_not_lower_existing_priority(
    manager: IncidentManager,
    group: CorrelationGroup,
) -> None:
    manager.create_or_update(group, "analyst")
    low_group = make_group(
        group,
        "corr-002",
        minutes_later=10,
        risk=RiskLevel.LOW,
    )

    updated = manager.create_or_update(low_group, "analyst")

    assert updated.priority == IncidentPriority.HIGH

def test_does_not_merge_different_destinations(
    manager: IncidentManager,
    group: CorrelationGroup,
) -> None:
    first = manager.create_or_update(group, "analyst")
    other_group = make_group(
        group,
        "corr-002",
        destination_ip="203.0.13.20",
    )

    second = manager.create_or_update(other_group, "analyst")

    assert first.incident_id != second.incident_id

def test_does_not_merge_outside_deduplication_window(
    group: CorrelationGroup,
) -> None:
    manager = IncidentManager(deduplication_window=timedelta(minutes=30))
    first = manager.create_or_update(group, "analyst")
    later_group = make_group(group, "corr-002", minutes_later=60)

    second = manager.create_or_update(later_group, "analyst")

    assert first.incident_id != second.incident_id

def test_reopen_resolved_incident_when_new_evidence_arrives(
    manager: IncidentManager,
    group: CorrelationGroup,
) -> None:
    from netsentry.incidents.lifecycle import transition_incident

    first = manager.create_or_update(group, "analyst")
    investigating = transition_incident(
        first,
        IncidentStatus.INVESTIGATING,
        "analyst",
        "Investigation started",
        first.updated_at + timedelta(minutes=1),
    )
    resolved = transition_incident(
        investigating,
        IncidentStatus.RESOLVED,
        "analyst",
        "Threat removed",
        investigating.updated_at + timedelta(minutes=1),
    )
    manager._incidents[first.incident_id] = resolved

    new_group = make_group(group, "corr-002", minutes_later=10)
    updated = manager.create_or_update(
        new_group,
        "analyst",
        resolved.updated_at + timedelta(minutes=1),
    )

    assert updated.status == IncidentStatus.INVESTIGATING
    assert updated.resolved_at is None
    assert len(updated.evidence) == 2

def test_does_not_reopen_closed_incident(
    manager: IncidentManager,
    group: CorrelationGroup,
) -> None:
    from netsentry.incidents.lifecycle import transition_incident

    first = manager.create_or_update(group, "analyst")
    investigating = transition_incident(
        first,
        IncidentStatus.INVESTIGATING,
        "analyst",
        "Investigation started",
        first.updated_at + timedelta(minutes=1),
    )
    resolved = transition_incident(
        investigating,
        IncidentStatus.RESOLVED,
        "analyst",
        "Threat removed",
        investigating.updated_at + timedelta(minutes=1),
    )
    closed = transition_incident(
        resolved,
        IncidentStatus.CLOSED,
        "analyst",
        "Investigation completed",
        resolved.updated_at + timedelta(minutes=1),
    )
    manager._incidents[first.incident_id] = closed

    new_group = make_group(group, "corr-002", minutes_later=10)
    second = manager.create_or_update(
        new_group,
        "analyst",
        closed.updated_at + timedelta(minutes=1,)
    )

    assert second.incident_id != first.incident_id
    assert second.status == IncidentStatus.OPEN

def test_retrieves_incident_by_id(
    manager: IncidentManager,
    group: CorrelationGroup,
) -> None:
    incident = manager.create_or_update(group, "analyst")

    assert manager.get_incident(incident.incident_id) == incident
    assert manager.get_incident("missing") is None

def test_lists_incidents_by_status(
    manager: IncidentManager,
    group: CorrelationGroup,
) -> None:
    incident = manager.create_or_update(group, "analyst")

    assert manager.list_incidents() == (incident,)
    assert manager.list_incidents(IncidentStatus.OPEN) == (incident,)
    assert manager.list_incidents(IncidentStatus.CLOSED) == ()

def test_rejects_empty_actor(
        manager: IncidentManager,
        group: CorrelationGroup,
) -> None:
    with pytest.raises(ValueError, match="actor"):
        manager.create_or_update(group, "")

def test_rejects_naive_timestamp(
    manager: IncidentManager,
    group: CorrelationGroup,
) -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        manager.create_or_update(
            group,
            "analyst",
            datetime(2026, 12, 25, 11, 0),
        )

def test_rejects_timestamp_before_incident_update(
        manager: IncidentManager,
        group: CorrelationGroup,
) -> None:
    manager.create_or_update(group, "analyst")

    later_group = make_group(group, "corr-002", minutes_later=10)

    with pytest.raises(ValueError, match="precede"):
        manager.create_or_update(
            later_group,
            "analyst",
            datetime(2026, 12, 25, 9, 0, tzinfo=UTC)
        )

def test_old_duplicate_evidence_does_not_create_new_incident(
    manager: IncidentManager,
    group: CorrelationGroup,
) -> None:
    first = manager.create_or_update(group, "analyst")

    second_group = make_group(group, "corr-002", minutes_later=50)
    manager.create_or_update(second_group, "analyst")

    third_group = make_group(group, "corr-003", minutes_later=100)
    manager.create_or_update(third_group, "analyst")

    duplicate = manager.create_or_update(group, "analyst")

    assert duplicate.incident_id == first.incident_id
    assert len(duplicate.evidence) == 3
