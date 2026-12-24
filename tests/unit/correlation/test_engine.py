from datetime import UTC, datetime, timedelta

import pytest

from netsentry.correlation.engine import CorrelationEngine
from netsentry.detection.models import DetectionFinding, DetectionSeverity
from netsentry.ingestion.models import TelemetrySource
from netsentry.normalization.models import EventCategory, NormalizedEvent

BASE_TIME = datetime(2026, 12, 9, 0, tzinfo=UTC)


def make_finding(
    source_ip: str | None = "192.168.1.10",
    offset: int = 0,
    rule_id: str = "NET-001",
    category: EventCategory = EventCategory.ALERT,
) -> DetectionFinding:
    event = NormalizedEvent(
        source=TelemetrySource.SURICATA,
        category=category,
        observed_at=BASE_TIME + timedelta(seconds=offset),
        source_ip=source_ip,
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
        severity=DetectionSeverity.HIGH,
        event=event,
        evidence={},
    )


def test_rejects_zero_correlation_window():
    with pytest.raises(ValueError):
        CorrelationEngine(timedelta(0))

def test_rejects_negative_correlation_window():
    with pytest.raises(ValueError):
        CorrelationEngine(timedelta(minutes=-1))

def test_return_empty_for_no_findings():
    engine = CorrelationEngine()
    assert engine.correlate([]) == []

def test_correlates_findings_from_same_source_ip():
    findings = [
        make_finding(offset=0),
        make_finding(offset=60, rule_id="NET-002"),
    ]
    groups = CorrelationEngine().correlate(findings)
    assert len(groups) == 1
    assert groups[0].finding_count == 2


def test_does_not_correlate_different_source_ips():
    findings = [
        make_finding(source_ip="192.168.1.10"),
        make_finding(source_ip="192.168.1.20", rule_id="NET-002"),
    ]
    assert CorrelationEngine().correlate(findings) == []

def test_ignores_findings_without_source_ip():
    findings = [
        make_finding(source_ip=None),
        make_finding(source_ip=None, offset=10, rule_id="NET-002"),
    ]
    assert CorrelationEngine().correlate(findings) == []

def test_correlates_findings_at_exact_window_boundary():
    findings = [
        make_finding(offset=0),
        make_finding(offset=300, rule_id="NET-002"),
    ]
    groups = CorrelationEngine().correlate(findings)
    assert len(groups) == 1
    assert groups[0].finding_count == 2

def test_separates_findings_outside_window():
    findings = [
        make_finding(offset=0),
        make_finding(offset=301, rule_id="NET-002"),
        make_finding(offset=302, rule_id="NET-003"),
    ]
    groups = CorrelationEngine().correlate(findings)
    assert len(groups) == 1
    assert groups[0].finding_count == 2

def test_sorts_findings_chronologically():
    findings = [
        make_finding(offset=120),
        make_finding(offset=0, rule_id="NET-002"),
    ]
    groups = CorrelationEngine().correlate(findings)
    assert groups[0].findings[0].event.observed_at < groups[0].findings[1].event.observed_at

def test_generates_deterministic_correlation_ids():
    findings = [
        make_finding(offset=0),
        make_finding(offset=30, rule_id="NET-002"),
    ]
    engine = CorrelationEngine()
    first = engine.correlate(findings)
    second = engine.correlate(findings)
    assert first[0].correlation_id == second[0].correlation_id

def test_separates_multiple_groups_for_the_same_source():
    findings = [
        make_finding(offset=0),
        make_finding(offset=10, rule_id="NET-002"),
        make_finding(offset=600, rule_id="NET-003"),
        make_finding(offset=610, rule_id="NET-004"),
    ]
    groups = CorrelationEngine().correlate(findings)
    assert len(groups) == 2
    assert all(group.finding_count == 2 for group in groups)

def test_calculates_risk_for_correlated_group():
    findings = [
        make_finding(offset=0),
        make_finding(offset=10, rule_id="NET-002"),
    ]
    group = CorrelationEngine().correlate(findings)[0]
    assert group.risk.score == 60