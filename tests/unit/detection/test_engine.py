from datetime import UTC, datetime

import pytest

from netsentry.detection.engine import DetectionEngine
from netsentry.detection.models import DetectionFinding, DetectionSeverity
from netsentry.ingestion.models import TelemetrySource
from netsentry.normalization.models import EventCategory, NormalizedEvent


def make_event() -> NormalizedEvent:
    return NormalizedEvent(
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


class TestRule:
    rule_id = "TEST-001"

    def evaluate(self, event: NormalizedEvent) -> DetectionFinding:
        return DetectionFinding(
            rule_id=self.rule_id,
            title="Test finding",
            description="Test detection",
            severity=DetectionSeverity.LOW,
            event=event,
            evidence={},
        )


class SilentRule:
    rule_id = "TEST-002"

    def evaluate(self, event: NormalizedEvent) -> None:
        return None


def test_engine_evaluates_event():
    engine = DetectionEngine([TestRule()])
    findings = engine.evaluate_event(make_event())
    assert len(findings) == 1
    assert findings[0].rule_id == "TEST-001"

def test_engine_returns_no_findings_when_rules_do_not_match():
    engine = DetectionEngine([SilentRule()])
    assert engine.evaluate_event(make_event()) == []


def test_engine_evaluates_multiple_events():
    engine = DetectionEngine([TestRule()])
    findings = engine.evaluate([make_event(), make_event()])
    assert len(findings) == 2


def test_engine_accepts_no_rules():
    engine = DetectionEngine([])
    assert engine.evaluate_event(make_event()) == []


def test_engine_rejects_duplicate_rule_ids():
    with pytest.raises(ValueError, match="unique"):
        DetectionEngine([TestRule(), TestRule()])


def test_engine_rejects_empty_rule_id():
    rule = TestRule()
    rule.rule_id = " "
    with pytest.raises(ValueError, match="cannot be empty"):
        DetectionEngine({rule})

def test_engine_accepts_generator_of_rule_id():
    engine = DetectionEngine(rule for rule in [TestRule()])
    assert len(engine.evaluate_event(make_event())) == 1
