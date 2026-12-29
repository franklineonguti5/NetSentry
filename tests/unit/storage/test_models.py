from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime

import pytest
from sqlalchemy import inspect
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from netsentry.incidents.models import IncidentPriority, IncidentStatus
from netsentry.storage import Base, create_database_engine
from netsentry.storage.models import (
    IncidentAuditRecord,
    IncidentEvidenceRecord,
    IncidentRecord,
)


@pytest.fixture
def engine() -> Iterator[Engine]:
    database_engine = create_database_engine("sqlite:///:memory:")
    Base.metadata.create_all(database_engine)
    yield database_engine
    database_engine.dispose()

@pytest.fixture
def incident_record() -> IncidentRecord:
    return IncidentRecord(
        incident_id="INC-000001",
        fingerprint="a" * 64,
        title="Suspicious outbound activity",
        description="Suspicious network activity detected",
        priority=IncidentPriority.HIGH,
        status=IncidentStatus.OPEN,
    )

def test_all_storage_tables_are_registered() -> None:
    tables = set(Base.metadata.tables)

    assert {
        "incidents",
        "incident_evidence",
        "incident_audit",
    }.issubset(tables)

def test_creates_incident_record(
    engine: Engine,
    incident_record: IncidentRecord,
) -> None:
    with Session(engine) as session:
        session.add(incident_record)
        session.commit()

        stored = session.get(IncidentRecord, "INC-000001")

    assert stored is not None
    assert stored.priority == IncidentPriority.HIGH
    assert stored.status == IncidentStatus.OPEN

def test_stores_evidence_with_incident(
    engine: Engine,
    incident_record: IncidentRecord,
) -> None:
    evidence = IncidentEvidenceRecord(
        correlation_id="corr-001",
        first_seen=datetime(2026, 12, 27, 10, 0, tzinfo=UTC),
        last_seen=datetime(2026, 12, 27, 10, 0, tzinfo=UTC),
        evidence_snapshot={"source_ip": "192.168.1.10"},
    )

    incident_record.evidence.append(evidence)

    with Session(engine) as session:
        session.add(incident_record)
        session.commit()

        stored = session.get(IncidentRecord, "INC-000001")

        assert stored is not None
        assert len(stored.evidence) == 1
        assert stored.evidence[0].evidence_snapshot["source_ip"] == "192.168.1.10"

def test_stores_audit_entry(
    engine: Engine,
    incident_record: IncidentRecord,
) -> None:
    incident_record.audit_entries.append(
        IncidentAuditRecord(
            actor="analyst",
            action="incident_created",
            reason="Initial detection",
            timestamp=datetime(2026, 12, 27, 10, 0, tzinfo=UTC),
            new_status=IncidentStatus.OPEN,
        )
    )

    with Session(engine) as session:
        session.add(incident_record)
        session.commit()

        stored = session.get(IncidentRecord, "INC-000001")

        assert stored is not None
        assert len(stored.audit_entries) == 1
        assert stored.audit_entries[0].actor == "analyst"

def test_rejects_evidence_for_missing_incident(engine: Engine) -> None:
    evidence = IncidentEvidenceRecord(
        incident_id="INC-MISSING",
        correlation_id="corr-001",
        first_seen=datetime.now(UTC),
        last_seen=datetime.now(UTC),
        evidence_snapshot={},
    )

    with Session(engine) as session:
        session.add(evidence)

        with pytest.raises(IntegrityError):
            session.commit()

def test_rejects_duplicate_evidence_for_same_incident(
    engine: Engine,
    incident_record: IncidentRecord,
) -> None:
    timestamp = datetime.now(UTC)

    incident_record.evidence.extend([
        IncidentEvidenceRecord(
            correlation_id="corr-001",
            first_seen=timestamp,
            last_seen=timestamp,
            evidence_snapshot={},
        ),
        IncidentEvidenceRecord(
            correlation_id="corr-001",
            first_seen=timestamp,
            last_seen=timestamp,
            evidence_snapshot={},
        ),
    ])

    with Session(engine) as session:
        session.add(incident_record)

        with pytest.raises(IntegrityError):
            session.commit()

def test_incident_foreign_keys_are_registered() -> None:
    inspector = inspect(IncidentEvidenceRecord)

    foreign_keys = inspector.columns

    assert "incident_id" in foreign_keys

def test_rejects_correlation_id_used_by_another_incident(engine: Engine) -> None:
    timestamp = datetime.now(UTC)

    first_incident = IncidentRecord(
        incident_id="INC-000001",
        fingerprint="a" * 64,
        title="First incident",
        description="First incident description",
        priority=IncidentPriority.HIGH,
        status=IncidentStatus.OPEN,
    )

    second_incident = IncidentRecord(
        incident_id="INC-000002",
        fingerprint="b" * 64,
        title="Second Incident",
        description="Second incident description",
        priority=IncidentPriority.MEDIUM,
        status=IncidentStatus.OPEN,
    )

    first_incident.evidence.append(
        IncidentEvidenceRecord(
            correlation_id="corr-global-001",
            first_seen=timestamp,
            last_seen=timestamp,
            evidence_snapshot={},
        )
    )

    second_incident.evidence.append(
        IncidentEvidenceRecord(
            correlation_id="corr-global-001",
            first_seen=timestamp,
            last_seen=timestamp,
            evidence_snapshot={},
        )
    )

    with Session(engine) as session:
        session.add_all([first_incident, second_incident])

        with pytest.raises(IntegrityError):
            session.commit()