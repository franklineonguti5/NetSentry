from __future__ import annotations

from collections.abc import Iterable

from netsentry.detection.models import DetectionFinding, DetectionSeverity
from netsentry.normalization.models import EventCategory, NormalizedEvent


class SuricataAlertRule:
    rule_id = "NET-001"

    def evaluate(self, event: NormalizedEvent) -> DetectionFinding | None:
        if event.category != EventCategory.ALERT:
            return None

        alert = event.raw_payload.get("alert")
        if not isinstance(alert, dict):
            return None

        signature = alert.get("signature")
        if not isinstance(signature, str) or not signature.strip():
            return None

        raw_severity = alert.get("severity")
        severity_map = {
            1: DetectionSeverity.HIGH,
            2: DetectionSeverity.MEDIUM,
            3: DetectionSeverity.LOW,
        }

        severity = (
            severity_map.get(raw_severity, DetectionSeverity.MEDIUM)
            if isinstance(raw_severity, int)
            else DetectionSeverity.MEDIUM
        )

        return DetectionFinding(
            rule_id=self.rule_id,
            title="Suricata security alert",
            description=f"Suricata generated an alert: {signature}",
            severity=severity,
            event=event,
            evidence={
                "signature": signature,
                "suricata_severity": raw_severity,
                "source_ip": event.source_ip,
                "destination_ip": event.destination_ip,
            },
        )


class ThreatIntelligenceDomainRule:
    rule_id = "NET-002"

    def __init__(self, indicators: Iterable[str]) -> None:
        normalized = {domain.strip().lower().rstrip(".") for domain in indicators}

        if any(not domain for domain in normalized):
            raise ValueError("Threat intelligence indicator cannot be empty")

        self.indicators = frozenset(normalized)

    def evaluate(self, event: NormalizedEvent) -> DetectionFinding | None:
        if event.category != EventCategory.DNS:
            return None

        query = None

        if event.source.value == "zeek":
            query = event.raw_payload.get("query")
        elif event.source.value == "suricata":
            details = event.raw_payload.get("dns")
            if isinstance(details, dict):
                query = details.get("rrname")

        if not isinstance(query, str):
            return None

        domain = query.strip().lower().rstrip(".")

        if domain not in self.indicators:
            return None

        return DetectionFinding(
            rule_id=self.rule_id,
            title="Known malicious domain queried",
            description=f"DNS activity matched threat intelligence indicator: {domain}",
            severity=DetectionSeverity.HIGH,
            event=event,
            evidence={
                "matched_domain": domain,
                "source_ip": event.source_ip,
                "destination_ip": event.destination_ip,
            },
        )
