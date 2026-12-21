from typing import Any

import pytest

from netsentry.ingestion.models import IngestionRecord, TelemetrySource
from netsentry.ingestion.suricata import (
    SuricataEventType,
    parse_suricata_record,
)


def make_record(payload: dict[str, Any]) -> IngestionRecord:
    return IngestionRecord(
        source=TelemetrySource.SURICATA,
        line_number=1,
        payload=payload,
    )

def test_parses_alert_event():
    record = make_record({
        "timestamp": "2026-12-21T10:30:00.000000+0000",
        "event_type": "alert",
        "src_ip": "192.168.1.10",
        "dest_ip": "8.8.8.8",
        "src_port": 45000,
        "dest_port": 53,
        "proto": "udp",
        "alert": {
            "signature": "suspicious DNS activity",
            "severity": 2,
        },
    })

    event = parse_suricata_record(record)

    assert event.event_type == SuricataEventType.ALERT
    assert event.source_ip == "192.168.1.10"
    assert event.destination_ip == "8.8.8.8"
    assert event.protocol == "UDP"
    assert event.source_port == 45000

@pytest.mark.parametrize(
    ("event_type", "details"),
    [
        ("dns", {"dns": {"rrname": "example.com"}}),
        ("http", {"http": {"hostname": "example.com"}}),
        ("tls", {"tls": {"sni": "example.com"}}),
        ("flow", {"flow": {"pkts_toserver": 10}}),
    ],
)
def test_parses_supported_event_types(event_type: str, details: dict):
    record = make_record({
        "timestamp": "2026-12-21T10:30:00+00:00",
        "event_type": event_type,
        **details,
    })

    event = parse_suricata_record(record)

    assert event.event_type == SuricataEventType(event_type)

def test_rejects_wrong_telemetry_source():
    record = IngestionRecord(
        source=TelemetrySource.ZEEK,
        line_number=1,
        payload={
            "timestamp": "2026-12-21T10:30:00+00:00",
            "event_type": "alert",
            "alert": {"signature": "Test"},
        },
    )

    with pytest.raises(ValueError, match="source"):
        parse_suricata_record(record)

def test_rejects_unsupported_event_type():
    record = make_record({
        "timestamp": "2026-12-21T10:30:00+00:00",
        "event_type": "unknown",
    })

    with pytest.raises(ValueError, match="unsupported"):
        parse_suricata_record(record)

def test_rejects_invalid_timestamp():
    record = make_record({
        "timestamp": "not-a-timestamp",
        "event_type": "flow",
        "flow": {},
    })

    with pytest.raises(ValueError, match="timestamp"):
        parse_suricata_record(record)

def test_rejects_timestamp_without_timezone():
    record = make_record({
        "timestamp": "2026-12-21T10:30:00",
        "event_type": "flow",
        "flow": {},
    })

    with pytest.raises(ValueError, match="timezone"):
        parse_suricata_record(record)


@pytest.mark.parametrize("address", ["invalid-ip", "999.999.999.999"])
def test_rejects_invalid_source_ip(address: str):
    record = make_record({
        "timestamp": "2026-12-21T10:30:00+00:00",
        "event_type": "flow",
        "src_ip": address,
        "flow": {},
    })

    with pytest.raises(ValueError, match="src_ip"):
        parse_suricata_record(record)

@pytest.mark.parametrize("port", [0, 65536, -1, True, "443"])
def test_rejects_invalid_source_port(port):
    record = make_record({
        "timestamp": "2026-12-21T10:30:00+00:00",
        "event_type": "flow",
        "src_port": port,
        "flow": {},
    })

    with pytest.raises(ValueError, match="src_port"):
        parse_suricata_record(record)

def test_rejects_alert_without_signature():
    record = make_record({
        "timestamp": "2026-12-21T10:30:00+00:00",
        "event_type": "alert",
        "alert": {"severity": 2},
    })

    with pytest.raises(ValueError, match="signature"):
        parse_suricata_record(record)

@pytest.mark.parametrize(
    ("event_type", "details"),
    [
        ("dns", {}),
        ("http", {}),
        ("tls", {}),
        ("flow", {}),
    ],
)
def test_rejects_missing_event_details(event_type: str, details: dict):
    record = make_record({
        "timestamp": "2026-12-21T10:30:00+00:00",
        "event_type": event_type,
        **details,
    })

    with pytest.raises(ValueError):
        parse_suricata_record(record)

def test_rejects_invalid_protocol():
    record = make_record({
        "timestamp": "2026-12-21T10:30:00+00:00",
        "event_type": "flow",
        "proto": "",
        "flow": {},
    })

    with pytest.raises(ValueError, match="proto"):
        parse_suricata_record(record)