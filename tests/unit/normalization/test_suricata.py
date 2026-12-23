from netsentry.ingestion.models import TelemetrySource
from netsentry.ingestion.suricata import SuricataEvent, SuricataEventType
from netsentry.normalization.models import EventCategory
from netsentry.normalization.suricata import normalize_suricata


def make_suricata_event(event_type=SuricataEventType.ALERT, **overrides):
    values = {
        "timestamp": 1797926400.0,
        "event_type": event_type,
        "source_ip": "192.168.1.10",
        "destination_ip": "8.8.8.8",
        "source_port": 45000,
        "destination_port": 53,
        "protocol": "UDP",
        "payload": {"event_type": event_type.value},
    }
    values.update(overrides)
    return SuricataEvent(**values)

def test_normalize_suricata_alert():
    event = normalize_suricata(make_suricata_event())

    assert event.source == TelemetrySource.SURICATA
    assert event.category == EventCategory.ALERT
    assert event.provider_event_type == "alert"
    assert event.provider_uid is None

def test_normalizes_suricata_dns():
    event = normalize_suricata(make_suricata_event(SuricataEventType.DNS))

    assert event.category == EventCategory.DNS

def test_normalizes_suricata_http():
    event = normalize_suricata(make_suricata_event(SuricataEventType.HTTP))

    assert event.category == EventCategory.HTTP

def test_normalizes_suricata_tls():
    event = normalize_suricata(make_suricata_event(SuricataEventType.TLS))

    assert event.category == EventCategory.TLS

def test_normalize_suricata_flow():
    event = normalize_suricata(make_suricata_event(SuricataEventType.FLOW))

    assert event.category == EventCategory.FLOW

def test_preserves_missing_network_fields():
    event = normalize_suricata(
        make_suricata_event(
            SuricataEventType.FLOW,
            source_ip=None,
            destination_ip=None,
            source_port=None,
            destination_port=None,
            protocol=None,
            payload={"event_type": "flow"},
        )
    )

    assert event.source_ip is None
    assert event.destination_ip is None