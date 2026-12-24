from datetime import UTC, datetime

import pytest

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
        destination_port=433,
        protocol="tcp",
        provider_event_type="alert",
        provider_uid=None,
        raw_payload={"alert": {"signature": "Test alert"}},
    )


def test_creates_detection_finding():
    event = make_event()
    finding = DetectionFinding(
        rule_id="NET-001",
        title="Test alert",
        description="A test detection",
        severity=DetectionSeverity.HIGH,
        event=event,
        evidence={"signature": "Test alert"},
    )
    assert finding.rule_id == "NET-001"
    assert finding.severity == DetectionSeverity.HIGH
    assert finding.event is event


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("rule_id", ""),
        ("title", ""),
        ("description", ""),
    ],
)
def test_rejects_empty_required_text(field, value):
    values = {
        "rule_id": "NET-001",
        "title": "Test alert",
        "description": "A test detection",
        "severity": DetectionSeverity.HIGH,
        "event": make_event(),
        "evidence": {},
    }
    values[field] = value
    with pytest.raises(ValueError):
        DetectionFinding(**values)


def test_rejects_invalid_severity():
    with pytest.raises(ValueError):
        DetectionFinding(
            rule_id="NET-001",
            title="Test",
            description="Test",
            severity=99,
            event=make_event(),
            evidence={},
        )


def test_rejects_non_mapping_evidence():
    with pytest.raises(TypeError):
        DetectionFinding(
            rule_id="NET-001",
            title="Test",
            description="Test",
            severity=DetectionSeverity.LOW,
            event=make_event(),
            evidence=[],
        )


def test_copies_evidence_mapping():
    evidence = {"signature": "Test alert"}
    finding = DetectionFinding(
        rule_id="NET-001",
        title="Test",
        description="Test",
        severity=DetectionSeverity.LOW,
        event=make_event(),
        evidence=evidence,
    )
    evidence["signature"] = "Changed"
    assert finding.evidence["signature"] == "Test alert"