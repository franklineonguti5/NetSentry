from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session, selectinload

from netsentry.correlation.models import CorrelationGroup
from netsentry.detection.models import DetectionFinding
from netsentry.incidents.models import Incident, IncidentStatus
from netsentry.storage.models import (
    IncidentAuditRecord,
    IncidentEvidenceRecord,
    IncidentRecord,
)
from netsentry.storage.repositories.mapping import record_to_incident


def _finding_snapshot(finding: DetectionFinding) -> dict[str, Any]:
    event = finding.event
    return {
        "rule_id": finding.rule_id,
        "title": finding.title,
        "description": finding.description,
        "severity": finding.severity.name,
        "evidence": finding.evidence,
        "event": {
            "source": event.source.value,
            "category": event.category.value,
            "observed_at": event.observed_at.isoformat(),
            "source_ip": event.source_ip,
            "destination_ip": event.destination_ip,
            "source_port": event.source_port,
            "destination_port": event.destination_port,
            "protocol": event.protocol,
            "provider_event_type": event.provider_event_type,
            "provider_uid": event.provider_uid,
            "raw_payload": event.raw_payload,
        },
    }


def _evidence_snapshot(group: CorrelationGroup) -> dict[str, Any]:
    return {
        "correlation_id": group.correlation_id,
        "source_ip": group.source_ip,
        "risk": {
            "score": group.risk.score,
            "level": group.risk.level.value,
            "reasons": list(group.risk.reasons),
        },
        "findings": [
            _finding_snapshot(finding)
            for finding in group.findings
        ],
    }


def _timestamps_equal(left: datetime, right: datetime) -> bool:
    if left.tzinfo is None:
        left = left.replace(tzinfo=UTC)
    if right.tzinfo is None:
        right = right.replace(tzinfo=UTC)
    return left.astimezone(UTC) == right.astimezone(UTC)


class IncidentRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def lock_fingerprint(self, fingerprint: str) -> None:
        if not fingerprint:
            raise ValueError("fingerprint cannot be empty")

        if self.session.get_bind().dialect.name != "postgresql":
            return

        lock_key = int.from_bytes(
            hashlib.sha256(fingerprint.encode("utf-8")).digest()[:8],
            byteorder="big",
            signed=True,
        )

        self.session.execute(
            text("SELECT pg_advisory_xact_lock(:lock_key)"),
            {"lock_key": lock_key},
        )

    def save(self, incident: Incident) -> IncidentRecord:
        record = self.session.get(IncidentRecord, incident.incident_id)

        if record is None:
            record = IncidentRecord(
                incident_id=incident.incident_id,
                fingerprint=incident.fingerprint,
                title=incident.title,
                description=incident.description,
                priority=incident.priority,
                status=incident.status,
                created_at=incident.created_at,
                updated_at=incident.updated_at,
                resolved_at=incident.resolved_at,
                closed_at=incident.closed_at,
            )
            self.session.add(record)
        else:
            if record.fingerprint != incident.fingerprint:
                raise ValueError("incident fingerprint cannot be changed")

            record.title = incident.title
            record.description = incident.description
            record.priority = incident.priority
            record.status = incident.status
            record.updated_at = incident.updated_at
            record.resolved_at = incident.resolved_at
            record.closed_at = incident.closed_at

        existing_evidence = {
            item.correlation_id
            for item in record.evidence
        }

        for group in incident.evidence:
            if group.correlation_id in existing_evidence:
                continue

            record.evidence.append(
                IncidentEvidenceRecord(
                    correlation_id=group.correlation_id,
                    first_seen=group.first_seen,
                    last_seen=group.last_seen,
                    evidence_snapshot=_evidence_snapshot(group),
                )
            )

        existing_audit = list(record.audit_entries)

        if len(existing_audit) > len(incident.audit_log):
            raise ValueError("incident audit history cannot be shortened")

        for index, audit_record in enumerate(existing_audit):
            expected = incident.audit_log[index]

            if (
                audit_record.actor != expected.actor
                or audit_record.action != expected.action
                or not _timestamps_equal(
                    audit_record.timestamp,
                    expected.timestamp,
                )
                or audit_record.reason != expected.reason
                or audit_record.previous_status != (
                    expected.previous_status.value
                    if expected.previous_status is not None
                    else None
                )
                or audit_record.new_status != (
                    expected.new_status.value
                    if expected.new_status is not None
                    else None
                )
            ):
                raise ValueError("existing audit history cannot be modified")

        for audit_entry in incident.audit_log[len(existing_audit):]:
            record.audit_entries.append(
                IncidentAuditRecord(
                    actor=audit_entry.actor,
                    action=audit_entry.action,
                    reason=audit_entry.reason,
                    timestamp=audit_entry.timestamp,
                    previous_status=(
                        audit_entry.previous_status.value
                        if audit_entry.previous_status else None
                    ),
                    new_status=(
                        audit_entry.new_status.value
                        if audit_entry.new_status else None
                    ),
                )
            )
        self.session.flush()
        return record

    def get(self, incident_id: str) -> Incident | None:
        statement = (
            select(IncidentRecord)
            .options(
                selectinload(IncidentRecord.evidence),
                selectinload(IncidentRecord.audit_entries),
            )
            .where(IncidentRecord.incident_id == incident_id)
        )

        record = self.session.scalar(statement)
        return record_to_incident(record) if record is not None else None

    def list(
        self,
        status: IncidentStatus | None = None,
    ) -> tuple[Incident, ...]:
        statement = (
            select(IncidentRecord)
            .options(
                selectinload(IncidentRecord.evidence),
                selectinload(IncidentRecord.audit_entries),
            )
            .order_by(IncidentRecord.created_at.desc())
        )

        if status is not None:
            statement = statement.where(IncidentRecord.status == status)

        records = self.session.scalars(statement).all()
        return tuple(record_to_incident(record) for record in records)

    def find_by_correlation_id(self, correlation_id: str) -> Incident | None:
        statement = (
            select(IncidentRecord)
            .join(IncidentEvidenceRecord)
            .options(
                selectinload(IncidentRecord.evidence),
                selectinload(IncidentRecord.audit_entries)
            )
            .where(
                IncidentEvidenceRecord.correlation_id == correlation_id
            )
        )
        record = self.session.scalars(statement).first()
        return record_to_incident(record) if record is not None else None

    def list_by_fingerprint(self, fingerprint: str) -> tuple[Incident, ...]:
        statement = (
            select(IncidentRecord)
            .options(
                selectinload(IncidentRecord.evidence),
                selectinload(IncidentRecord.audit_entries),
            )
            .where(IncidentRecord.fingerprint == fingerprint)
            .order_by(IncidentRecord.updated_at.desc())
        )
        records = self.session.scalars(statement).all()
        return tuple(record_to_incident(record) for record in records)