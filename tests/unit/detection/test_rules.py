from datetime import UTC, datetime

import pytest

from netsentry.detection.models import DetectionSeverity
from netsentry.detection.rules import (
    SuricataAlertRule,
    ThreatIntelligenceDomainRule,
)
from netsentry.ingestion.models import TelemetrySource
from netsentry.normalization.models import EventCategory, NormalizedEvent


def make_event(
    source: TelemetrySource,
    category: EventCategory,
    payload: dict,
) -> NormalizedEvent:
    return NormalizedEvent(
        source=source,
        category=category,
        observed_at=datetime.now(UTC),
        source_ip="192.168.1.10",
        destination_ip="8.8.8.8",
        source_port=50000,
        destination_port=443,
        protocol="udp",
        provider_event_type=category.value,
        provider_uid=None,
        raw_payload=payload,
    )


def test_suricata_alert_rule_detects_alert():
    event = make_event(
        TelemetrySource.SURICATA,
        EventCategory.ALERT,
        {"alert": {"signature": "ET MALWARE Test", "severity": 1}},
    )
    finding = SuricataAlertRule().evaluate(event)
    assert finding is not None
    assert finding.severity == DetectionSeverity.HIGH
    assert finding.evidence["signature"] == "ET MALWARE Test"

@pytest.mark.parametrize(
    ("raw_severity", "expected"),
    [
        (1, DetectionSeverity.HIGH),
        (2, DetectionSeverity.MEDIUM),
        (3, DetectionSeverity.LOW),
        (99, DetectionSeverity.MEDIUM),
    ],
)
def test_suricata_alert_severity_mapping(raw_severity, expected):
    event = make_event(
        TelemetrySource.SURICATA,
        EventCategory.ALERT,
        {"alert": {"signature": "Test alert", "severity": raw_severity}},
    )
    finding = SuricataAlertRule().evaluate(event)
    assert finding is not None
    assert finding.severity == expected

def test_suricata_rule_ignores_non_alert_event():
    event = make_event(
        TelemetrySource.SURICATA,
        EventCategory.DNS,
        {"dns": {"rrname": "example.com"}},
    )
    assert SuricataAlertRule().evaluate(event) is None

def test_suricata_ignores_missing_alert_details():
    event = make_event(
        TelemetrySource.SURICATA,
        EventCategory.ALERT,
        {},
    )
    assert SuricataAlertRule().evaluate(event) is None

def test_threat_intelligence_detects_zeek_domain():
    event = make_event(
        TelemetrySource.ZEEK,
        EventCategory.DNS,
        {"query": "malicious.example"},
    )
    rule = ThreatIntelligenceDomainRule(["malicious.example"])
    finding = rule.evaluate(event)
    assert finding is not None
    assert finding.severity == DetectionSeverity.HIGH
    assert finding.evidence["matched_domain"] == "malicious.example"

def test_threat_intelligence_detects_suricata_domain():
    event = make_event(
        TelemetrySource.SURICATA,
        EventCategory.DNS,
        {"dns": {"rrname": "malicious.example"}},
    )
    rule = ThreatIntelligenceDomainRule(["malicious.example"])
    assert rule.evaluate(event) is not None

def test_domain_matching_is_case_insensitive():
    event = make_event(
        TelemetrySource.ZEEK,
        EventCategory.DNS,
        {"query": "MALICIOUS.EXAMPLE."},
    )
    rule = ThreatIntelligenceDomainRule(["malicious.example"])
    assert rule.evaluate(event) is not None

def test_threat_intelligence_ignores_unmatched_domain():
    event = make_event(
        TelemetrySource.ZEEK,
        EventCategory.DNS,
        {"query": "safe.example"},
    )
    rule = ThreatIntelligenceDomainRule(["malicious.example"])
    assert rule.evaluate(event) is None

def test_threat_intelligence_ignores_non_dns_event():
    event = make_event(
        TelemetrySource.ZEEK,
        EventCategory.CONNECTION,
        {"query": "malicious.example"},
    )
    rule = ThreatIntelligenceDomainRule(["malicious.example"])
    assert rule.evaluate(event) is None

def test_threat_intelligence_rejects_empty_indicator():
    with pytest.raises(ValueError):
        ThreatIntelligenceDomainRule(["malicious.example", ""])