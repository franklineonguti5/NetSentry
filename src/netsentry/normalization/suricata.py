from datetime import UTC, datetime

from netsentry.ingestion.models import TelemetrySource
from netsentry.ingestion.suricata import SuricataEvent, SuricataEventType
from netsentry.normalization.models import EventCategory, NormalizedEvent

SURICATA_CATEGORIES = {
    SuricataEventType.ALERT: EventCategory.ALERT,
    SuricataEventType.DNS: EventCategory.DNS,
    SuricataEventType.HTTP: EventCategory.HTTP,
    SuricataEventType.TLS: EventCategory.TLS,
    SuricataEventType.FLOW: EventCategory.FLOW,
}

def normalize_suricata(event: SuricataEvent) -> NormalizedEvent:
    category = SURICATA_CATEGORIES[event.event_type]

    return NormalizedEvent(
        source=TelemetrySource.SURICATA,
        category=category,
        observed_at=datetime.fromtimestamp(event.timestamp, tz=UTC),
        source_ip=event.source_ip,
        destination_ip=event.destination_ip,
        source_port=event.source_port,
        destination_port=event.destination_port,
        protocol=event.protocol,
        provider_event_type=event.event_type.value,
        provider_uid=None,
        raw_payload=event.payload,
    )