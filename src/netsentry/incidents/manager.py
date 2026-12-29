from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta

from netsentry.correlation.models import CorrelationGroup, RiskLevel
from netsentry.incidents.lifecycle import transition_incident
from netsentry.incidents.models import (
    Incident,
    IncidentAuditEntry,
    IncidentPriority,
    IncidentStatus,
)

_PRIORITY_MAP = {
    RiskLevel.INFORMATIONAL: IncidentPriority.INFORMATIONAL,
    RiskLevel.LOW: IncidentPriority.LOW,
    RiskLevel.MEDIUM: IncidentPriority.MEDIUM,
    RiskLevel.HIGH: IncidentPriority.HIGH,
    RiskLevel.CRITICAL: IncidentPriority.CRITICAL,
}

class IncidentManager:
    def __init__(
        self,
        deduplication_window: timedelta = timedelta(hours=1),
    ) -> None:
        if deduplication_window <= timedelta(0):
            raise ValueError("deduplication window must be positive")

        self.deduplication_window = deduplication_window
        self._incidents: dict[str, Incident] = {}

    def create_or_update(
        self,
        group: CorrelationGroup,
        actor: str,
        timestamp: datetime | None = None,
    ) -> Incident:
        if not isinstance(group, CorrelationGroup):
            raise ValueError("invalid correlation group")
        if not actor.strip():
            raise ValueError("actor cannot be empty")

        now = timestamp or datetime.now(UTC)

        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("timestamp must be timezone-aware")

        duplicate = self._find_duplicate_evidence(group.correlation_id)

        if duplicate is not None:
            return duplicate

        fingerprint = self.fingerprint_for(group)
        existing = self._find_matching_incident(fingerprint, group)

        if existing is not None:
            updated = self._add_evidence(existing, group, actor, now)
            self._incidents[updated.incident_id] = updated
            return updated

        incident = self._create_incident(group, fingerprint, actor, now)
        self._incidents[incident.incident_id] = incident
        return incident

    def get_incident(self, incident_id: str) -> Incident | None:
        return self._incidents.get(incident_id)

    def list_incidents(
        self,
        status: IncidentStatus | None = None,
    ) -> tuple[Incident, ...]:
        incidents = sorted(
            self._incidents.values(),
            key=lambda incident: incident.created_at,
            reverse=True,
        )

        if status is not None:
            incidents = [
                incident for incident in incidents
                if incident.status == status
            ]

        return tuple(incidents)

    @staticmethod
    def fingerprint_for(group: CorrelationGroup) -> str:
        destinations = sorted({
            finding.event.destination_ip or "unknown"
            for finding in group.findings
        })
        rules = sorted({finding.rule_id for finding in group.findings})
        categories = sorted({
            finding.event.category.value
            for finding in group.findings
        })

        identity = "|".join([
            group.source_ip,
            ",".join(destinations),
            ",".join(rules),
            ",".join(categories),
        ])

        return hashlib.sha256(identity.encode()).hexdigest()

    def _find_duplicate_evidence(
        self,
        correlation_id: str,
    ) -> Incident | None:
        for incident in self._incidents.values():
            if any(
                evidence.correlation_id == correlation_id
                for evidence in incident.evidence
            ):
                return incident

        return None

    def _find_matching_incident(
        self,
        fingerprint: str,
        group: CorrelationGroup,
    ) -> Incident | None:
        candidates = [
            incident
            for incident in self._incidents.values()
            if incident.fingerprint == fingerprint
            and incident.status != IncidentStatus.CLOSED
        ]

        candidates.sort(
            key=lambda incident: incident.updated_at,
            reverse=True,
        )

        for incident in candidates:
            latest_evidence = max(
                evidence.last_seen for evidence in incident.evidence
            )
            distance = abs(group.first_seen - latest_evidence)

            if distance <= self.deduplication_window:
                return incident

        return None

    def _create_incident(
        self,
        group: CorrelationGroup,
        fingerprint: str,
        actor: str,
        timestamp: datetime,
    ) -> Incident:
        findings = group.findings
        rules = sorted({finding.rule_id for finding in findings})

        audit_entry = IncidentAuditEntry(
            actor=actor,
            action="incident_created",
            timestamp=timestamp,
            reason="Incident created from correlated detection evidence",
        )

        return Incident(
            incident_id=f"INC-{uuid.uuid4().hex[:12].upper()}",
            fingerprint=fingerprint,
            title=f"Suspicious activity from {group.source_ip}",
            description=(
                f"Correlated network activity generated by detection "
                f"rule(s) {', '.join(rules)}."
            ),
            priority=_PRIORITY_MAP[group.risk.level],
            evidence=(group,),
            created_at=timestamp,
            updated_at=timestamp,
            audit_log=(audit_entry,),
        )

    @staticmethod
    def _add_evidence(
        incident: Incident,
        group: CorrelationGroup,
        actor: str,
        timestamp: datetime,
    ) -> Incident:
        if any(
            evidence.correlation_id == group.correlation_id
            for evidence in incident.evidence
        ):
            return incident

        if timestamp < incident.updated_at:
            raise ValueError("timestamp cannot precede incident updated_at")

        if incident.status == IncidentStatus.RESOLVED:
            incident = transition_incident(
                incident,
                IncidentStatus.INVESTIGATING,
                actor,
                "New correlated evidence received",
                timestamp,
            )

        priority = max(
            (incident.priority, _PRIORITY_MAP[group.risk.level]),
            key=lambda item: list(IncidentPriority).index(item),
        )

        audit_entry = IncidentAuditEntry(
            actor=actor,
            action="evidence_added",
            timestamp=timestamp,
            reason=f"Correlation {group.correlation_id} added",
        )

        return Incident(
            incident_id=incident.incident_id,
            fingerprint=incident.fingerprint,
            title=incident.title,
            description=incident.description,
            priority=priority,
            evidence=(*incident.evidence, group),
            created_at=incident.created_at,
            updated_at=timestamp,
            status=incident.status,
            audit_log=(*incident.audit_log, audit_entry),
            resolved_at=incident.resolved_at,
            closed_at=incident.closed_at,
        )

    def load_incidents(self, incidents: tuple[Incident, ...]) -> None:
        for incident in incidents:
            if not isinstance(incident, Incident):
                raise ValueError("invalid incident")

            existing = self._incidents.get(incident.incident_id)

            if existing is not None and existing != incident:
                raise ValueError("conflicting incidnt already loaded")

            self._incidents[incident.incident_id] = incident