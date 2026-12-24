from datetime import UTC, datetime, timedelta

import pytest

from netsentry.correlation.models import RiskLevel
from netsentry.correlation.scoring import calculate_risk, classify_risk
from netsentry.detection.models import DetectionFinding, DetectionSeverity
from netsentry.ingestion.models import TelemetrySource
from netsentry.normalization.models import EventCategory, NormalizedEvent


def make_finding(
    rule_id: str = "NET-001",
    severity: DetectionSeverity = DetectionSeverity.LOW,
    category: EventCategory = EventCategory.ALERT,
    offset: int = 0,
) -> DetectionFinding:
    event = NormalizedEvent(
        source=TelemetrySource.SURICATA,
        category=category,
        observed_at=datetime(2026, 12, 24, tzinfo=UTC) + timedelta(seconds=offset),
        source_ip="192.168.1.10",
        destination_ip="8.8.8.8",
        source_port=50000,
        destination_port=443,
        protocol="tcp",
        provider_event_type=category.value,
        provider_uid=None,
        raw_payload={},
    )
    return DetectionFinding(
        rule_id=rule_id,
        title="Test finding",
        description="Test detection",
        severity=severity,
        event=event,
        evidence={},
    )

@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0, RiskLevel.INFORMATIONAL),
        (19, RiskLevel.INFORMATIONAL),
        (20, RiskLevel.LOW),
        (39, RiskLevel.LOW),
        (40, RiskLevel.MEDIUM),
        (59, RiskLevel.MEDIUM),
        (60, RiskLevel.HIGH),
        (79, RiskLevel.HIGH),
        (80, RiskLevel.CRITICAL),
        (100, RiskLevel.CRITICAL),
    ],
)
def test_classifies_risk(score, expected):
    assert classify_risk(score) == expected

@pytest.mark.parametrize("score", [-1, 101])
def test_rejects_out_of_range_risk_score(score):
    with pytest.raises(ValueError):
        classify_risk(score)

def test_rejects_empty_findings():
    with pytest.raises(ValueError):
        calculate_risk([])

@pytest.mark.parametrize(
    ("severity", "expected"),
    [
        (DetectionSeverity.INFO, 5),
        (DetectionSeverity.LOW, 15),
        (DetectionSeverity.MEDIUM, 30),
        (DetectionSeverity.HIGH, 45),
        (DetectionSeverity.CRITICAL, 60),
    ],
)
def test_uses_highest_severity_as_base_score(severity, expected):
    assessment = calculate_risk([make_finding(severity=severity)])
    assert assessment.score == expected

def test_uses_highest_severity_when_findings_differ():
    findings = [
        make_finding(severity=DetectionSeverity.LOW),
        make_finding(
            rule_id="NET-002",
            severity=DetectionSeverity.HIGH,
        ),
    ]
    assessment = calculate_risk(findings)
    assert assessment.score == 60

def test_rewards_distinct_detection_rules():
    findings = [
        make_finding(rule_id="NET-001"),
        make_finding(rule_id="NET-002"),
    ]
    assessment = calculate_risk(findings)
    assert assessment.score == 30

def test_rewards_repeated_findings():
    findings = [
        make_finding(),
        make_finding(offset=1),
        make_finding(offset=2),
    ]
    assessment = calculate_risk(findings)
    assert assessment.score == 25

def test_rewards_distinct_event_categories():
    findings = [
        make_finding(category=EventCategory.ALERT),
        make_finding(
            rule_id="NET-002",
            category=EventCategory.DNS,
        ),
    ]
    assessment = calculate_risk(findings)
    assert assessment.score == 35

def test_risk_score_never_exceeds_100():
    findings = [
        make_finding(
            rule_id=f"NET-{index}",
            severity=DetectionSeverity.CRITICAL,
            category=category,
            offset=index,
        )
        for index, category in enumerate(EventCategory)
    ]
    assessment = calculate_risk(findings)
    assert assessment.score <= 100

def test_assessment_contains_explanations():
    assessment = calculate_risk([make_finding()])
    assert len(assessment.reasons) == 4
