from datetime import UTC, datetime

from netsentry.ingestion.models import TelemetrySource
from netsentry.ingestion.zeek import ZeekEvent, ZeekEventType
from netsentry.normalization.models import EventCategory, NormalizedEvent

ZEEK_CATEGORIES = {
    ZeekEventType.CONNECTION: EventCategory.CONNECTION,
    ZeekEventType.DNS: EventCategory.DNS,
    ZeekEventType.HTTP: EventCategory.HTTP,
    ZeekEventType.SSL: EventCategory.TLS
}

def normalize_zeek(event: ZeekEvent) -> NormalizedEvent:
    category = ZEEK_CATEGORIES[event.event_type]

    return NormalizedEvent(
        source=TelemetrySource.ZEEK,
        category=category,
        observed_at=datetime.fromtimestamp(event.timestamp, tz=UTC),
        source_ip=event.source_ip,
        destination_ip=event.destination_ip,
        source_port=event.source_port,
        destination_port=event.destination_port,
        protocol=event.protocol,
        provider_event_type=event.event_type.value,
        provider_uid=event.uid,
        raw_payload=event.payload,
    )