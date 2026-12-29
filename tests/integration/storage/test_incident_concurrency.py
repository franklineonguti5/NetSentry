from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from threading import Barrier
from typing import Any

import pytest
from sqlalchemy import delete
from sqlalchemy.engine import make_url

from netsentry.correlation.models import CorrelationGroup, RiskAssessment, RiskLevel
from netsentry.detection.models import DetectionFinding, DetectionSeverity
from netsentry.incidents.service import IncidentService
from netsentry.ingestion.models import TelemetrySource
from netsentry.normalization.models import EventCategory, NormalizedEvent
from netsentry.storage import create_database_engine, create_session_factory
from netsentry.storage.models import IncidentRecord
from netsentry.storage.models.audit import IncidentAuditRecord
from netsentry.storage.models.evidence import IncidentEvidenceRecord


@pytest.fixture(scope="session")
def postgres_engine() -> Any:
    database_url = os.getenv("NETSENTRY_TEST_DATABASE_URL")

    if not database_url:
        pytest.skip("NETSENTRY_TEST_DATABASE_URL is not configured")

    parsed_url = make_url(database_url)

    if parsed_url.get_backend_name() != "postgresql":
        pytest.fail("Integration tests require PostgreSQL")

    if parsed_url.database != "netsentry_test":
        pytest.fail("Integration tests may only use the netsentry_test database")

    engine = create_database_engine(database_url)

    with engine.connect() as connection:
        database_name = connection.exec_driver_sql(
            "SELECT current_database()"
        ).scalar_one()

        if database_name != "netsentry_test":
            pytest.fail("Connected to an unexpected database")

    yield engine
    engine.dispose()

@pytest.fixture
def session_factory(postgres_engine: Any) -> Any:
    factory = create_session_factory(postgres_engine)

    with factory.begin() as session:
        session.execute(delete(IncidentAuditRecord))
        session.execute(delete(IncidentEvidenceRecord))
        session.execute(delete(IncidentRecord))
    return factory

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
        provider_uid="uid",
        raw_payload={"alert": {"signature": "Suspicious activity"}}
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
        correlation_id="corr-concurrently-001",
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
    source_ip: str | None = None,
) -> CorrelationGroup:
    findings = tuple(
        replace(
            finding,
            event=replace(
                finding.event,
                observed_at=finding.event.observed_at
                + timedelta(minutes=minutes_later),
                source_ip=source_ip or finding.event.source_ip,
            ),
        )
        for finding in original.findings
    )

    return CorrelationGroup(
        correlation_id=correlation_id,
        source_ip=source_ip or original.source_ip,
        findings=findings,
        risk=original.risk,
    )

def run_concurrently(
    first_service: IncidentService,
    first_group: CorrelationGroup,
    second_service: IncidentService,
    second_group: CorrelationGroup,
) -> tuple[Any, Any]:
    barrier = Barrier(2)

    def submit(
        service: IncidentService,
        correlation_group: CorrelationGroup,
    ) -> Any:
        barrier.wait(timeout=10)
        return service.create_or_update(
            correlation_group,
            actor="integration-analyst"
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(submit, first_service, first_group)
        second = executor.submit(submit, second_service, second_group)

        return first.result(timeout=30), second.result(timeout=30)

def test_concurrent_duplicate_evidence_creates_once_record(
    session_factory: Any,
    group: CorrelationGroup
) -> None:
    first_service = IncidentService(session_factory)
    second_service = IncidentService(session_factory)

    first, second = run_concurrently(
        first_service,
        group,
        second_service,
        group,
    )

    assert first.incident_id == second.incident_id

    incidents = first_service.list_incidents()

    assert len(incidents) == 1
    assert len(incidents[0].evidence) == 1
    assert len(incidents[0].audit_log) == 1

def test_concurrent_related_evidence_updates_on_incident(
    session_factory: Any,
    group: CorrelationGroup,
) -> None:
    additional_group = make_group(
        group,
        correlation_id="corr-concurrency-002",
        minutes_later=2,
    )

    first_service = IncidentService(session_factory)
    second_service = IncidentService(session_factory)

    first, second = run_concurrently(
        first_service,
        group,
        second_service,
        additional_group,
    )

    assert first.incident_id == second.incident_id

    incidents = first_service.list_incidents()

    assert len(incidents) == 1
    assert len(incidents[0].evidence)  == 2
    assert len(incidents[0].audit_log) == 2

def test_concurrent_different_fingerprint_create_separate_incident(
    session_factory: Any,
    group: CorrelationGroup,
) -> None:
    different_group = make_group(
        group,
        correlation_id="corr-concurrency-003",
        source_ip="192.168.1.100",
    )

    first_service = IncidentService(session_factory)
    second_service = IncidentService(session_factory)

    first, second = run_concurrently(
        first_service,
        group,
        second_service,
        different_group,
    )

    assert first.incident_id != second.incident_id

    incidents = first_service.list_incidents()

    assert len(incidents) == 2