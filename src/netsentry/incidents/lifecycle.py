from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime

from netsentry.incidents.models import (
    Incident,
    IncidentAuditEntry,
    IncidentStatus,
)

_ALLOWED_TRANSITIONS = {
    IncidentStatus.OPEN: {IncidentStatus.INVESTIGATING},
    IncidentStatus.INVESTIGATING: {
        IncidentStatus.CONTAINED,
        IncidentStatus.RESOLVED,
    },
    IncidentStatus.CONTAINED: {
        IncidentStatus.INVESTIGATING,
        IncidentStatus.RESOLVED,
    },
    IncidentStatus.RESOLVED: {
        IncidentStatus.INVESTIGATING,
        IncidentStatus.CLOSED,
    },
    IncidentStatus.CLOSED: set(),
}


def transition_incident(
    incident: Incident,
    new_status: IncidentStatus,
    actor: str,
    reason: str,
    timestamp: datetime | None = None,
) -> Incident:
    if not isinstance(new_status, IncidentStatus):
        raise ValueError("invalid target incident status")
    if not actor.strip():
        raise ValueError("actor cannot be empty")
    if not reason.strip():
        raise ValueError("transition reason cannot be empty")

    if new_status not in _ALLOWED_TRANSITIONS[incident.status]:
        raise ValueError(
            f"transition from {incident.status.value} to {new_status.value} is not allowed"
        )

    transition_time = timestamp or datetime.now(UTC)

    if transition_time.tzinfo is None or transition_time.utcoffset() is None:
        raise ValueError("transition timestamp must be timezone-aware")

    if transition_time < incident.updated_at:
        raise ValueError("transition timestamp cannot precede updated_at")

    audit_entry = IncidentAuditEntry(
        actor=actor,
        action="status_changed",
        timestamp=transition_time,
        reason=reason,
        previous_status=incident.status,
        new_status=new_status,
    )

    resolved_at = incident.resolved_at
    closed_at = incident.closed_at

    if new_status == IncidentStatus.RESOLVED:
        resolved_at = transition_time
        closed_at = None
    elif new_status == IncidentStatus.CLOSED:
        if resolved_at is None:
            resolved_at = transition_time
        closed_at = transition_time
    elif new_status == IncidentStatus.INVESTIGATING:
        resolved_at = None
        closed_at = None

    return replace(
        incident,
        status=new_status,
        updated_at=transition_time,
        resolved_at=resolved_at,
        closed_at=closed_at,
        audit_log=(*incident.audit_log, audit_entry),
    )
