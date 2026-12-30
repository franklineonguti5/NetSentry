from dataclasses import replace
from typing import Any

import pytest
from sqlalchemy import func, select

from netsentry.correlation.models import CorrelationGroup
from netsentry.incidents.service import IncidentService
from netsentry.storage.models import IncidentRecord
from netsentry.storage.models.audit import IncidentAuditRecord
from netsentry.storage.models.evidence import IncidentEvidenceRecord
from netsentry.storage.repositories import IncidentRepository


def test_failed_incident_save_rolls_back_transaction(
    session_factory: Any,
    group: CorrelationGroup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_save = IncidentRepository.save

    def failing_save(
        repository: IncidentRepository,
        incident: Any,
    ) -> None:
        original_save(repository, incident)
        raise RuntimeError("Simulated persistence failure")

    monkeypatch.setattr(IncidentRepository, "save", failing_save)

    service = IncidentService(session_factory)

    with pytest.raises(
        RuntimeError,
        match="Simulated persistence failure",
    ):
        service.create_or_update(
            group,
            actor="integration-analyst",
        )

    with session_factory() as session:
        incident_count = session.scalar(
            select(func.count()).select_from(IncidentRecord)
        )
        evidence_count = session.scalar(
            select(func.count()).select_from(IncidentEvidenceRecord)
        )
        audit_count = session.scalar(
            select(func.count()).select_from(IncidentAuditRecord)
        )

    assert incident_count == 0
    assert evidence_count == 0
    assert audit_count == 0


def test_service_recovers_after_failed_transaction(
    session_factory: Any,
    group: CorrelationGroup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_save = IncidentRepository.save

    def failing_save(
        repository: IncidentRepository,
        incident: Any,
    ) -> None:
        original_save(repository, incident)
        raise RuntimeError("Simulated persistence failure")

    monkeypatch.setattr(IncidentRepository, "save", failing_save)

    service = IncidentService(session_factory)

    with pytest.raises(RuntimeError, match="Simulated persistence failure"):
        service.create_or_update(group, actor="integration-analyst")

    monkeypatch.setattr(IncidentRepository, "save", original_save)

    incident = service.create_or_update(
        group,
        actor="integration-analyst",
    )

    assert incident.incident_id
    assert len(incident.evidence) == 1

    incidents = service.list_incidents()

    assert len(incidents) == 1
    assert len(incidents[0].evidence) == 1


def test_failed_incident_update_rolls_back_evidence_and_audit(
    session_factory: Any,
    group: CorrelationGroup,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = IncidentService(session_factory)

    original_incident = service.create_or_update(
        group,
        actor="integration-analyst",
    )

    updated_group = replace(
        group,
        correlation_id="corr-update-002",
    )

    original_save = IncidentRepository.save

    def failing_save(
        repository: IncidentRepository,
        incident: Any,
    ) -> None:
        original_save(repository, incident)
        raise RuntimeError("Simulated update failure")

    monkeypatch.setattr(IncidentRepository, "save", failing_save)

    with pytest.raises(RuntimeError, match="Simulated update failure"):
        service.create_or_update(
            updated_group,
            actor="integration-analyst",
        )

    monkeypatch.setattr(IncidentRepository, "save", original_save)

    persisted_incident = service.get_incident(
        original_incident.incident_id
    )

    assert persisted_incident is not None
    assert len(persisted_incident.evidence) == 1
    assert persisted_incident.evidence[0].correlation_id == group.correlation_id
    assert len(persisted_incident.audit_log) == len(original_incident.audit_log)

    incidents = service.list_incidents()
    assert len(incidents) == 1