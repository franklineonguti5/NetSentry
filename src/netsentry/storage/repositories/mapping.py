from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from netsentry.correlation.models import (
    CorrelationGroup,
    RiskAssessment,
    RiskLevel,
)
from netsentry.detection.models import DetectionFinding, DetectionSeverity
from netsentry.incidents.models import (
    Incident,
    IncidentAuditEntry,
    IncidentStatus,
)
from netsentry.ingestion.models import TelemetrySource
from netsentry.normalization.models import EventCategory, NormalizedEvent
from netsentry.storage.models import IncidentRecord


def _restore_datetime(value: str | datetime) -> datetime:
    timestamp = datetime.fromisoformat(value) if isinstance(value, str) else value
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        timestamp = timestamp.replace(tzinfo=UTC)
    return timestamp.astimezone(UTC)


def _parse_datetime(value: str) -> datetime:
    timestamp = _restore_datetime(value)
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("stored timestamp must be timezone-aware")
    return timestamp


def _restore_group(snapshot: dict[str, Any]) -> CorrelationGroup:
    risk_data = snapshot["risk"]

    findings = []

    for item in snapshot["findings"]:
        event_data = item["event"]

        event = NormalizedEvent(
            source=TelemetrySource(event_data["source"]),
            category=EventCategory(event_data["category"]),
            observed_at=_parse_datetime(event_data["observed_at"]),
            source_ip=event_data["source_ip"],
            destination_ip=event_data["destination_ip"],
            source_port=event_data["source_port"],
            destination_port=event_data["destination_port"],
            protocol=event_data["protocol"],
            provider_event_type=event_data["provider_event_type"],
            provider_uid=event_data["provider_uid"],
            raw_payload=event_data["raw_payload"],
        )

        findings.append(
            DetectionFinding(
                rule_id=item["rule_id"],
                title=item["title"],
                description=item["description"],
                severity=DetectionSeverity[item["severity"]],
                event=event,
                evidence=item["evidence"],
            )
        )

    return CorrelationGroup(
        correlation_id=snapshot["correlation_id"],
        source_ip=snapshot["source_ip"],
        findings=tuple(findings),
        risk=RiskAssessment(
            score=risk_data["score"],
            level=RiskLevel(risk_data["level"]),
            reasons=tuple(risk_data["reasons"]),
        ),
    )

def record_to_incident(record: IncidentRecord) -> Incident:
    evidence = tuple(
        _restore_group(item.evidence_snapshot)
        for item in record.evidence
    )

    audit_log = tuple(
        IncidentAuditEntry(
            actor=item.actor,
            action=item.action,
            timestamp=_restore_datetime(item.timestamp),
            reason=item.reason,
            previous_status=(
                IncidentStatus(item.previous_status)
                if item.previous_status
                else None
            ),
            new_status=(
                IncidentStatus(item.new_status)
                if item.new_status
                else None
            ),
        )
        for item in record.audit_entries
    )

    return Incident(
        incident_id=record.incident_id,
        fingerprint=record.fingerprint,
        title=record.title,
        description=record.description,
        priority=record.priority,
        evidence=evidence,
        created_at=_restore_datetime(record.created_at),
        updated_at=_restore_datetime(record.updated_at),
        status=record.status,
        audit_log=audit_log,
        resolved_at=(
            _restore_datetime(record.resolved_at)
            if record.resolved_at is not None
            else None
        ),
        closed_at=(
            _restore_datetime(record.closed_at)
            if record.closed_at is not None
            else None
        ),
    )