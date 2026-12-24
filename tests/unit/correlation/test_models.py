from datetime import UTC, datetime

import pytest

from netsentry.correlation.models import CorrelationGroup, RiskAssessment, RiskLevel
from netsentry.detection.models import DetectionFinding, DetectionSeverity
from netsentry.ingestion.models import TelemetrySource
from netsentry.normalization.models import EventCategory, NormalizedEvent


def make_finding() -> DetectionFinding:
    event = NormalizedEvent(
        source=TelemetrySource.SURICATA,
        category=EventCategory.ALERT,
        observed_at=datetime.now(UTC),
        source_ip="192.168.1.10",
        destination_ip="8.8.8.8",
        source_port=50000,
        destination_port=443,
        protocol="tcp",
        provider_event_type="alert",
        provider_uid=None,
        raw_payload={},
    )
    return DetectionFinding(
        rule_id="NET-001",
        title="Test alert",
        description="Test detection",
        severity=DetectionSeverity.HIGH,
        event=event,
        evidence={"signature": "Test"},
    )

def test_creates_risk_assessment():
    assessment = RiskAssessment(
        score=75,
        level=RiskLevel.HIGH,
        reasons=("High severity detection",),
    )
    assert assessment.score == 75
    assert assessment.level == RiskLevel.HIGH


@pytest.mark.parametrize("score", [-1, 101, True])
def test_rejects_invalid_risk_score(score):
    with pytest.raises(ValueError):
        RiskAssessment(score, RiskLevel.LOW, ("Test",))

def test_rejects_invalid_risk_level():
    with pytest.raises(ValueError):
        RiskAssessment(50, "high", ("Test",))

def test_rejects_empty_risk_reasons():
    with pytest.raises(ValueError):
        RiskAssessment(50, RiskLevel.MEDIUM, ())

def test_creates_correlation_group():
    finding = make_finding()
    group = CorrelationGroup(
        correlation_id="abc123",
        source_ip="192.168.1.10",
        findings=(finding, finding),
        risk=RiskAssessment(
            75,
            RiskLevel.HIGH,
            ("Repeated activity",),
        ),
    )
    assert group.finding_count == 2
    assert group.source_ip == "192.168.1.10"

def test_correlation_group_first_and_last_seen():
    finding = make_finding()
    group = CorrelationGroup(
        correlation_id="abc123",
        source_ip="192.168.1.10",
        findings=(finding, finding),
        risk=RiskAssessment(75, RiskLevel.HIGH, ("Test",)),
    )
    assert group.first_seen == finding.event.observed_at
    assert group.last_seen == finding.event.observed_at

def test_rejects_empty_correlation_id():
    with pytest.raises(ValueError):
        CorrelationGroup(
            "",
            "192.168.1.10",
            (make_finding(), make_finding()),
            RiskAssessment(50, RiskLevel.MEDIUM, ("Test",)),
        )

def test_rejects_empty_source_ip():
    with pytest.raises(ValueError):
        CorrelationGroup(
            "abc123",
            " ",
            (make_finding(), make_finding()),
            RiskAssessment(50, RiskLevel.MEDIUM, ("Test",)),
        )

def test_rejects_group_with_fewer_than_two_findings():
    with pytest.raises(ValueError):
        CorrelationGroup(
            "abc123",
            "192.168.1.10",
            (make_finding(),),
            RiskAssessment(50, RiskLevel.MEDIUM, ("Test",)),
        )