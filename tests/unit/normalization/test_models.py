from datetime import UTC, datetime, timedelta, timezone

import pytest

from netsentry.ingestion.models import TelemetrySource
from netsentry.normalization.models import EventCategory, NormalizedEvent


def make_event(**overrides):
    values = {
        "source": TelemetrySource.ZEEK,
        "category": EventCategory.CONNECTION,
        "observed_at": datetime(2026, 12, 22, 8, 0, tzinfo=UTC),
        "source_ip": "192.168.1.10",
        "destination_ip": "8.8.8.8",
        "source_port": 45000,
        "destination_port": 53,
        "protocol": "udp",
        "provider_event_type": "conn",
        "provider_uid": "C123",
        "raw_payload": {"proto": "udp"},
    }
    values.update(overrides)
    return NormalizedEvent(**values)

def test_creates_normalized_event():
    event = make_event()

    assert event.source == TelemetrySource.ZEEK
    assert event.category == EventCategory.CONNECTION
    assert event.source_ip == "192.168.1.10"
    assert event.destination_port == 53

def test_normalizes_timestamp_to_utc():
    timestamp = datetime(
        2026,
        12,
        22,
        11,
        0,
        tzinfo=timezone(timedelta(hours=3)),
    )
    event = make_event(observed_at=timestamp)

    assert event.observed_at.hour == 8
    assert event.observed_at.tzinfo == UTC

def test_rejects_naive_timestamp():
    with pytest.raises(ValueError, match="timezone-aware"):
        make_event(observed_at=datetime(2026, 12, 22, 8, 0))

@pytest.mark.parametrize("port", [-1, 65536, True, "443"])
def test_rejects_invalid_ports(port):
    with pytest.raises(ValueError):
        make_event(source_port=port)

def test_accepts_missing_network_fields():
    event = make_event(
        source_ip=None,
        destination_ip=None,
        source_port=None,
        destination_port=None,
    )

    assert event.source_ip is None
    assert event.destination_ip is None

def test_normalizes_protocol():
    event = make_event(protocol="tcp")

    assert event.protocol == "TCP"

def test_rejects_empty_provider_event_type():
    with pytest.raises(ValueError, match="provider_event_type"):
        make_event(provider_event_type=" ")

def test_preserves_raw_payload():
    payload = {"proto": "udp", "custom": {"value": 10}}
    event = make_event(raw_payload=payload)

    assert event.raw_payload == payload