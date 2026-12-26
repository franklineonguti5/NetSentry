from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum

from netsentry.correlation.models import CorrelationGroup


class IncidentStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    CLOSED = "closed"


class IncidentPriority(StrEnum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class IncidentAuditEntry:
    actor: str
    action: str
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    reason: str = ""
    previous_status: IncidentStatus | None = None
    new_status: IncidentStatus | None = None

    def __post_init__(self) -> None:
        if not self.actor.strip():
            raise ValueError("audit actor cannot be empty")
        if not self.action.strip():
            raise ValueError("audit action cannot be empty")
        if self.timestamp.tzinfo is None or self.timestamp.utcoffset() is None:
            raise ValueError("audit timestamp must be timezone-aware")
        if self.previous_status is not None and not isinstance(
            self.previous_status, IncidentStatus
        ):
            raise ValueError("invalid previous incident status")
        if self.new_status is not None and not isinstance(self.new_status, IncidentStatus):
            raise ValueError("invalid new incident status")


@dataclass(frozen=True, slots=True)
class Incident:
    incident_id: str
    fingerprint: str
    title: str
    description: str
    priority: IncidentPriority
    evidence: tuple[CorrelationGroup, ...]
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    status: IncidentStatus = IncidentStatus.OPEN
    audit_log: tuple[IncidentAuditEntry, ...] = ()
    resolved_at: datetime | None = None
    closed_at: datetime | None = None

    def __post_init__(self) -> None:
        if not self.incident_id.strip():
            raise ValueError("incident ID cannot be empty")
        if not self.fingerprint.strip():
            raise ValueError("incident fingerprint cannot be empty")
        if not self.title.strip():
            raise ValueError("incident title cannot be empty")
        if not self.description.strip():
            raise ValueError("incident description cannot be empty")

        if not isinstance(self.priority, IncidentPriority):
            raise ValueError("invalid incident priority")
        if not isinstance(self.status, IncidentStatus):
            raise ValueError("invalid incident status")

        if not isinstance(self.evidence, tuple):
            raise ValueError("incident evidence must be a tuple")
        if not self.evidence:
            raise ValueError("incident must contain at least one evidence group")
        if any(not isinstance(item, CorrelationGroup) for item in self.evidence):
            raise ValueError("incident evidence contains an invalid correlation group")

        correlation_ids = [item.correlation_id for item in self.evidence]
        if len(correlation_ids) != len(set(correlation_ids)):
            raise ValueError("incident cannot contain duplicate evidence groups")

        if not isinstance(self.audit_log, tuple):
            raise ValueError("incident audit log must be a tuple")
        if any(not isinstance(item, IncidentAuditEntry) for item in self.audit_log):
            raise ValueError("incident audit log contains an invalid entry")

        timestamps = [self.created_at, self.updated_at]
        timestamps.extend(
            timestamp for timestamp in (self.resolved_at, self.closed_at) if timestamp is not None
        )

        for timestamp in timestamps:
            if timestamp.tzinfo is None or timestamp.utcoffset() is None:
                raise ValueError("incident timestamps must be timezone-aware")

        if self.updated_at < self.created_at:
            raise ValueError("updated_at cannot precede created_at")

        if self.resolved_at is not None and self.resolved_at < self.created_at:
            raise ValueError("resolved_at cannot precede created_at")

        if self.closed_at is not None and self.closed_at < self.created_at:
            raise ValueError("closed_at cannot precede created_at")

        if self.closed_at is not None and self.resolved_at is None:
            raise ValueError("closed incident must have a resolution timestamp")

        if self.status == IncidentStatus.CLOSED and self.resolved_at is None:
            raise ValueError("closed incident must have a resolution timestamp")
