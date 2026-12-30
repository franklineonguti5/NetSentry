from __future__ import annotations

import os
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import delete
from sqlalchemy.engine import make_url

from netsentry.correlation.models import CorrelationGroup, RiskAssessment, RiskLevel
from netsentry.detection.models import DetectionFinding, DetectionSeverity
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
        correlation_id="corr-concurrently-001",
        source_ip="192.168.1.10",
        findings=(finding, second_finding),
        risk=RiskAssessment(
            score=75,
            level=RiskLevel.HIGH,
            reasons=("High severity detection",),
        ),
    )
