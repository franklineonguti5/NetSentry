from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from netsentry.detection.models import DetectionFinding


class RiskLevel(StrEnum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    score: int
    level: RiskLevel
    reasons: tuple[str, ...]

    def __post_init__(self) -> None:
        if (
            isinstance(self.score, bool)
            or not isinstance(self.score, int)
            or not 0 <= self.score <= 100
        ):
            raise ValueError("risk score must be between 0 and 100")
        if not isinstance(self.level, RiskLevel):
            raise ValueError("invalid risk level")
        if not self.reasons:
            raise ValueError("risk assessment must contain at least one reason")


@dataclass(frozen=True, slots=True)
class CorrelationGroup:
    correlation_id: str
    source_ip: str
    findings: tuple[DetectionFinding, ...]
    risk: RiskAssessment

    def __post_init__(self) -> None:
        if not self.correlation_id.strip():
            raise ValueError("correlation_id cannot be empty")
        if not self.source_ip.strip():
            raise ValueError("source_ip cannot be empty")
        if len(self.findings) < 2:
            raise ValueError("a correlation group requires at least two findings")

    @property
    def first_seen(self) -> datetime:
        return min(finding.event.observed_at for finding in self.findings)

    @property
    def last_seen(self) -> datetime:
        return max(finding.event.observed_at for finding in self.findings)

    @property
    def finding_count(self) -> int:
        return len(self.findings)