from __future__ import annotations

from collections.abc import Sequence

from netsentry.correlation.models import RiskAssessment, RiskLevel
from netsentry.detection.models import DetectionFinding, DetectionSeverity

_BASE_SCORES = {
    DetectionSeverity.INFO: 5,
    DetectionSeverity.LOW: 15,
    DetectionSeverity.MEDIUM: 30,
    DetectionSeverity.HIGH: 45,
    DetectionSeverity.CRITICAL: 60,
}


def classify_risk(score: int) -> RiskLevel:
    if (
        isinstance(score, bool)
        or not isinstance(score, int)
        or not 0 <= score <= 100
    ):
        raise ValueError("risk score must be between 0 and 100")

    if score >= 80:
        return RiskLevel.CRITICAL
    if score >= 60:
        return RiskLevel.HIGH
    if score >= 40:
        return RiskLevel.MEDIUM
    if score >= 20:
        return RiskLevel.LOW
    return RiskLevel.INFORMATIONAL


def calculate_risk(findings: Sequence[DetectionFinding]) -> RiskAssessment:
    if not findings:
        raise ValueError("cannot calculate risk without findings")

    highest_severity = max(f.severity for f in findings)
    base_score = _BASE_SCORES[highest_severity]

    distinct_rules = len({f.rule_id for f in findings})
    distinct_categories = len({f.event.category for f in findings})

    rule_bonus = min((distinct_rules - 1) * 10, 20)
    repetition_bonus = min((len(findings) - 1) * 5, 15)
    category_bonus = min((distinct_categories - 1) * 5, 10)

    score = min(
        base_score + rule_bonus + repetition_bonus + category_bonus,
        100,
    )

    reasons = [
        f"Highest detection severity: {highest_severity.name}",
        f"{distinct_rules} distinct detection rule(s)",
        f"{len(findings)} correlated finding(s)",
        f"{distinct_categories} distinct event category/categories",
    ]

    return RiskAssessment(
        score=score,
        level=classify_risk(score),
        reasons=tuple(reasons),
    )