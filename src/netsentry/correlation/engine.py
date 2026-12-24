from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Iterable
from datetime import timedelta

from netsentry.correlation.models import CorrelationGroup
from netsentry.correlation.scoring import calculate_risk
from netsentry.detection.models import DetectionFinding


class CorrelationEngine:
    def __init__(self, window: timedelta = timedelta(minutes=5)) -> None:
        if window <= timedelta(0):
            raise ValueError("correlation window must be positive")

        self.window = window

    def correlate(
        self,
        findings: Iterable[DetectionFinding],
    ) -> list[CorrelationGroup]:
        grouped: dict[str, list[DetectionFinding]] = defaultdict(list)

        for finding in findings:
            source_ip = finding.event.source_ip

            if source_ip is not None:
                grouped[source_ip].append(finding)

        correlations: list[CorrelationGroup] = []

        for source_ip, source_findings in sorted(grouped.items()):
            ordered = sorted(
                source_findings,
                key=lambda finding: finding.event.observed_at,
            )

            current_group: list[DetectionFinding] = []

            for finding in ordered:
                if not current_group:
                    current_group.append(finding)
                    continue

                elapsed = (
                    finding.event.observed_at
                    - current_group[0].event.observed_at
                )

                if elapsed <= self.window:
                    current_group.append(finding)
                else:
                    self._append_group(
                        correlations,
                        source_ip,
                        current_group,
                    )
                    current_group = [finding]

            self._append_group(
                correlations,
                source_ip,
                current_group,
            )
        return correlations

    @staticmethod
    def _append_group(
        correlations: list[CorrelationGroup],
        source_ip: str,
        findings: list[DetectionFinding],
    ) -> None:
        if len(findings) < 2:
            return

        identity = "|".join(
            f"{finding.rule_id}:"
            f"{finding.event.observed_at.isoformat()}:"
            f"{finding.event.provider_uid or ''}:"
            f"{finding.event.destination_ip or ''}"
            for finding in findings
        )

        correlation_id = hashlib.sha256(
            f"{source_ip}|{identity}".encode()
        ).hexdigest()[:24]

        correlations.append(
            CorrelationGroup(
                correlation_id=correlation_id,
                source_ip=source_ip,
                findings=tuple(findings),
                risk=calculate_risk(findings),
            )
        )
