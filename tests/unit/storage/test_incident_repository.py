from dataclasses import replace
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from netsentry.correlation.models import (
    CorrelationGroup,
    RiskAssessment,
    RiskLevel,
)
from netsentry.detection.models import DetectionFinding, DetectionSeverity
from netsentry.incidents.models import (
    Incident,
    IncidentAuditEntry,
    IncidentPriority,
    IncidentStatus,
)
from netsentry.ingestion.models import TelemetrySource
from netsentry.normalization.models import EventCategory, NormalizedEvent
from netsentry.storage import Base, create_database_engine
from netsentry.storage.models import (
    IncidentAuditRecord,
    IncidentEvidenceRecord,
    IncidentRecord,
)
from netsentry.storage.repositories import IncidentRepository


@pytest.fixture
def engine():
    database_engine = create_database_engine("sqlite:///:memory:")

    Base.metadata.create_all(database_engine)
    yield database_engine
    database_engine.dispose()


@pytest.fixture
def session(engine):
    with Session(engine) as database_session:
        yield database_session


def make_group(
    correlation_id: str = "corr-001",
    minute_offset: int = 0,
) -> CorrelationGroup:
    timestamp = datetime(2026, 12, 27, 10, 0, tzinfo=UTC)
    timestamp += timedelta(minutes=minute_offset)

    findings = []

    for index in range(2):
        event = NormalizedEvent(
            source=TelemetrySource.SURICATA,
            category=EventCategory.ALERT,
            observed_at=timestamp,
            source_ip="192.168.1.10",
            destination_ip="8.8.8.8",
            source_port=50000,
            destination_port=443,
            protocol="tcp",
            provider_event_type="alert",
            provider_uid=None,
            raw_payload={"alert": {"signature": "Test alert"}},
        )

        findings.append(
            DetectionFinding(
                rule_id=f"NET-00{index + 1}",
                title="Test alert",
                description="Test detection",
                severity=DetectionSeverity.HIGH,
                event=event,
                evidence={"signature": "Test alert"},
            )
        )
    return CorrelationGroup(
        correlation_id=correlation_id,
        source_ip="192.168.1.10",
        findings=tuple(findings),
        risk=RiskAssessment(
            score=75,
            level=RiskLevel.HIGH,
            reasons=("Repeated suspicious activity",),
        ),
    )


def make_incident(
    group: CorrelationGroup | None = None,
) -> Incident:
    timestamp = datetime(2026, 12, 27, 10, 0, tzinfo=UTC)

    return Incident(
        incident_id="INC-000001",
        fingerprint="a" * 64,
        title="Suspicious outbound activity",
        description="Suspicious network activity detected",
        priority=IncidentPriority.HIGH,
        evidence=(group or make_group(),),
        created_at=timestamp,
        updated_at=timestamp,
        audit_log=(
            IncidentAuditEntry(
                actor="analyst",
                action="incident_created",
                timestamp=timestamp,
                reason="Initial detection",
                new_status=IncidentStatus.OPEN,
            ),
        ),
    )


def test_saves_new_incident(session: Session) -> None:
    incident = make_incident()

    record = IncidentRepository(session).save(incident)
    session.commit()

    stored = session.get(IncidentRecord, incident.incident_id)

    assert stored is not None
    assert record.incident_id == incident.incident_id
    assert stored.priority == IncidentPriority.HIGH
    assert stored.status == IncidentStatus.OPEN

def test_save_evidence_and_audit_history(session: Session) -> None:
    incident = make_incident()

    IncidentRepository(session).save(incident)
    session.commit()

    evidence = session.scalars(select(IncidentEvidenceRecord)).all()
    audit = session.scalars(select(IncidentAuditRecord)).all()

    assert len(evidence) == 1
    assert evidence[0].correlation_id == "corr-001"
    assert evidence[0].evidence_snapshot["source_ip"] == "192.168.1.10"
    assert len(audit) == 1
    assert audit[0].actor == "analyst"

def test_retrieves_incident_with_relationship(session: Session) -> None:
    incident = make_incident()

    repository = IncidentRepository(session)
    repository.save(incident)
    session.commit()

    stored = repository.get(incident.incident_id)

    assert stored is not None
    assert len(stored.evidence) == 1

    assert len(stored.audit_log) == 1

def test_return_none_for_missing_incident(session: Session) -> None:
    assert IncidentRepository(session).get("INC-MISSING") is None

def test_updates_incident_and_adds_evidence(session: Session) -> None:
    incident = make_incident()

    repository = IncidentRepository(session)
    repository.save(incident)
    session.commit()

    second_group = make_group("corr-002", 5)
    timestamp = datetime(2026, 12, 27, 10, 5, tzinfo=UTC)

    updated = replace(
        incident,
        evidence=(incident.evidence[0], second_group),
        updated_at=timestamp,
        audit_log=(
            *incident.audit_log,
            IncidentAuditEntry(
                actor="analyst",
                action="evidence_added",
                timestamp=timestamp,
                reason="additional evidence",
            ),
        ),
    )

    repository.save(updated)
    session.commit()

    stored = repository.get(incident.incident_id)

    assert stored is not None
    assert len(stored.evidence) == 2
    assert len(stored.audit_log) == 2
    assert stored.updated_at.replace(tzinfo=UTC) == timestamp

def test_does_not_duplicate_existing_evidence(session: Session) -> None:
    incident = make_incident()

    repository = IncidentRepository(session)
    repository.save(incident)
    session.commit()

    repository.save(incident)
    session.commit()

    evidence = session.scalars(select(IncidentEvidenceRecord)).all()

    assert len(evidence) == 1

def test_rejects_modified_audit_history(session: Session) -> None:
    incident = make_incident()

    repository = IncidentRepository(session)
    repository.save(incident)
    session.commit()

    modified_entry = replace(
        incident.audit_log[0],
        reason="Modified audit history",
    )

    modified_incident = replace(
        incident,
        audit_log=(modified_entry,),
    )

    with pytest.raises(ValueError, match="cannot be modified"):
        repository.save(modified_incident)

def test_rejects_shortened_audit_history(session: Session) -> None:
    incident = make_incident()
    repository = IncidentRepository(session)
    repository.save(incident)
    session.commit()

    modified_incident = replace(
        incident,
        audit_log=(),
    )

    with pytest.raises(ValueError, match="cannot be shortened"):
        repository.save(modified_incident)

def test_rolls_back_failed_transaction(engine) -> None:
    incident = make_incident()

    with Session(engine) as session:
        repository = IncidentRepository(session)
        repository.save(incident)

        session.add(
            IncidentEvidenceRecord(
                incident_id="INC-MISSING",
                correlation_id="corr-invalid",
                first_seen=datetime.now(UTC),
                last_seen=datetime.now(UTC),
                evidence_snapshot={},
            )
        )

        with pytest.raises(IntegrityError):
            session.commit()

        session.rollback()

    with Session(engine) as session:
        assert session.get(IncidentRecord, incident.incident_id) is None


def test_lists_incidents(session: Session) -> None:
    first = make_incident()
    second_group = make_group("corr-002")

    second = replace(
        first,
        incident_id="INC-000002",
        fingerprint="b" * 64,
        status=IncidentStatus.INVESTIGATING,
        evidence=(second_group,),
    )

    repository = IncidentRepository(session)
    repository.save(first)
    repository.save(second)
    session.commit()

    all_incidents = repository.list()
    investigating = repository.list(IncidentStatus.INVESTIGATING)

    assert len(all_incidents) == 2
    assert len(investigating) == 1
    assert investigating[0].incident_id == "INC-000002"

def test_lock_fingerprint_rejects_empty_fingerprint(session) -> None:
    repository = IncidentRepository(session)

    with pytest.raises(ValueError, match="fingerprint cannot be empty"):
        repository.lock_fingerprint("")

def test_lock_fingerprint_skips_sqlite(session) -> None:
    repository = IncidentRepository(session)

    repository.lock_fingerprint("a" * 64)

    assert session.execute(select(1)).scalar_one() == 1

def test_lock_fingerprint_executes_postgresql_advisory_lock(session) -> None:
    repository = IncidentRepository(session)
    execute = Mock()
    bind = Mock()
    bind.dialect.name = "postgresql"
    repository.session.get_bind = Mock(return_value=bind)
    repository.session.execute = execute

    fingerprint = "a" * 64
    repository.lock_fingerprint(fingerprint)

    execute.assert_called_once()

    statement = str(execute.call_args.args[0])
    parameters = execute.call_args.args[1]

    assert "pg_advisory_xact_lock" in statement
    assert isinstance(parameters["lock_key"], int)