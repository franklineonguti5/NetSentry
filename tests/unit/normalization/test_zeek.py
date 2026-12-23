from datetime import UTC

from netsentry.ingestion.models import TelemetrySource
from netsentry.ingestion.zeek import ZeekEvent, ZeekEventType
from netsentry.normalization.models import EventCategory
from netsentry.normalization.zeek import normalize_zeek


def make_zeek_event(event_type=ZeekEventType.CONNECTION):
    return ZeekEvent(
        event_type=event_type,
        timestamp=1797926400.0,
        uid="C123",
        source_ip="192.168.1.10",
        source_port=45000,
        destination_ip="8.8.8.8",
        destination_port=53,
        protocol="udp",
        payload={"proto": "udp"},
    )

def test_normalizes_zeek_connection():
    event = normalize_zeek(make_zeek_event())

    assert event.source == TelemetrySource.ZEEK
    assert event.category == EventCategory.CONNECTION
    assert event.provider_uid == "C123"
    assert event.source_ip == "192.168.1.10"
    assert event.protocol == "UDP"

def test_normalizes_zeek_dns():
    event = normalize_zeek(make_zeek_event(ZeekEventType.DNS))

    assert event.category == EventCategory.DNS

def test_normalizes_zeek_http():
    event = normalize_zeek(make_zeek_event(ZeekEventType.HTTP))

    assert event.category == EventCategory.HTTP

def test_maps_zeek_ssl_to_tls():
    event = normalize_zeek(make_zeek_event(ZeekEventType.SSL))

    assert event.category == EventCategory.TLS

def test_uses_utc_timestamp():
    event = normalize_zeek(make_zeek_event())

    assert event.observed_at.tzinfo == UTC