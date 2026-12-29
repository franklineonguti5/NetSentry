from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from netsentry.correlation.models import CorrelationGroup, RiskAssessment, RiskLevel
from netsentry.detection.models import DetectionFinding, DetectionSeverity
from netsentry.incidents.models import IncidentStatus
from netsentry.incidents.service import IncidentService
from netsentry.ingestion.models import TelemetrySource
from netsentry.normalization.models import EventCategory, NormalizedEvent
from netsentry.storage import Base, create_database_engine, create_session_factory
from netsentry.storage.models import IncidentRecord
from netsentry.storage.repositories import IncidentRepository


@pytest.fixture
def session_factory() -> Any:
    engine = create_database_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = create_session_factory(engine)
    yield factory
    engine.dispose()

@pytest.fixture
def group() -> CorrelationGroup:
    timestamp = datetime(2026, 12, 28, 10, 0, tzinfo=UTC)

    event = NormalizedEvent(
        source=TelemetrySource.SURICATA,
        category=EventCategory.ALERT,
        observed_at=timestamp,
        source_ip="192.168.1.10",
        destination_ip="203.0.113.10",
        source_port=50000,
        destination_port=443,
        protocol="TCP",
        provider_event_type="alert",
        provider_uid=None,
        raw_payload={"alert": {"signature": "Suspicious activity"}},
    )

    finding = DetectionFinding(
        rule_id="NET-001",
        title="Suspicious connection",
        description="Suspicious outbound connection detected",
        severity=DetectionSeverity.HIGH,
        event=event,
        evidence={"signature": "Suspicious activity"},
    )
    second_finding = replace(
        finding,
        rule_id="NET-002",
        title="Suspicious follow-up",
    )

    return CorrelationGroup(
        correlation_id="corr-service-001",
        source_ip="192.168.1.10",
        findings=(finding, second_finding),
        risk=RiskAssessment(
            score=75,
            level=RiskLevel.HIGH,
            reasons=("High severity detection",),
        ),
    )

def make_group(
    original: CorrelationGroup,
    correlation_id: str,
    minutes_later: int = 0,
) -> CorrelationGroup:
    findings = tuple(
        replace(
            finding,
            event=replace(
                finding.event,
                observed_at=finding.event.observed_at
                + timedelta(minutes=minutes_later),
            ),
        )
        for finding in original.findings
    )

    return CorrelationGroup(
        correlation_id=correlation_id,
        source_ip=original.source_ip,
        findings=findings,
        risk=original.risk,
    )

def test_persists_incident_across_service_instances(
    session_factory: Any,
    group: CorrelationGroup,
) -> None:
    first_service = IncidentService(session_factory)

    created = first_service.create_or_update(group, "analyst")

    second_service = IncidentService(session_factory)
    retrieved = second_service.get_incident(created.incident_id)

    assert retrieved is not None
    assert retrieved.incident_id == created.incident_id
    assert retrieved.fingerprint == created.fingerprint
    assert len(retrieved.evidence) == 1

def test_detects_duplicate_evidence_after_service_restarts(
    session_factory: Any,
    group: CorrelationGroup,
) -> None:
    first_service = IncidentService(session_factory)
    created = first_service.create_or_update(group, "analyst")

    second_service = IncidentService(session_factory)
    duplicate = second_service.create_or_update(group, "another-analyst")

    assert duplicate.incident_id == created.incident_id
    assert len(duplicate.evidence) == 1
    assert len(duplicate.audit_log) == 1

def test_adds_new_evidence_to_persisted_incident(
    session_factory: Any,
    group: CorrelationGroup,
) -> None:
    first_service = IncidentService(session_factory)
    created = first_service.create_or_update(group, "analyst")

    additional_group = make_group(
        group,
        correlation_id="corr-service-002",
        minutes_later=10,
    )

    second_service = IncidentService(session_factory)
    updated = second_service.create_or_update(
        additional_group,
        "analyst",
    )

    assert updated.incident_id == created.incident_id
    assert len(updated.evidence) == 2
    assert len(updated.audit_log) == 2
    assert updated.audit_log[-1].action == "evidence_added"

def test_lists_persisted_incidents_by_status(
    session_factory: Any,
    group: CorrelationGroup,
) -> None:
    service = IncidentService(session_factory)
    created = service.create_or_update(group, "analyst")

    incidents = service.list_incidents(IncidentStatus.OPEN)

    assert len(incidents) == 1
    assert incidents[0].incident_id == created.incident_id

    assert service.list_incidents(IncidentStatus.CLOSED) == ()

def test_failed_repository_save_rolls_back(
    session_factory: Any,
    group: CorrelationGroup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_save = IncidentRepository.save

    def failing_save(self: IncidentRepository, incident: Any) -> IncidentRecord:
        original_save(self, incident)
        raise RuntimeError("Simulated persistence failure")

    monkeypatch.setattr(
        IncidentRepository,
        "save",
        failing_save,
    )

    service = IncidentService(session_factory)

    with pytest.raises(RuntimeError, match="Simulated persistence failure"):
        service.create_or_update(group, "analyst")

    monkeypatch.setattr(
        IncidentRepository,
        "save",
        original_save,
    )

    with session_factory() as session:
        assert session.query(IncidentRecord).count() == 0