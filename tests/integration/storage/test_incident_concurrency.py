from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from threading import Barrier
from typing import Any

from netsentry.correlation.models import CorrelationGroup
from netsentry.incidents.service import IncidentService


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