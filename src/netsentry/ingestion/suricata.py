from __future__ import annotations

import ipaddress
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any

from netsentry.ingestion.models import IngestionRecord, TelemetrySource


class SuricataEventType(StrEnum):
    ALERT = "alert"
    DNS = "dns"
    HTTP = "http"
    TLS = "tls"
    FLOW = "flow"


@dataclass(frozen=True, slots=True)
class SuricataEvent:
    timestamp: float
    event_type: SuricataEventType
    source_ip: str | None
    destination_ip: str | None
    source_port: int | None
    destination_port: int | None
    protocol: str | None
    payload: Mapping[str, Any]


def _parse_timestamp(value: Any) -> float:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp must be a non-empty ISO 8601 string")

    try:
        normalized = value.strip()
        if normalized.endswith(("Z", "z")):
            normalized = f"{normalized[:-1]}+00:00"
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError("Invalid timestamp") from exc

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("timestamp must include a timezone")

    return parsed.timestamp()

def _parse_ip(value: Any, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string")

    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ValueError(f"invalid {field}") from exc

def _parse_port(value: Any, field: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field} must be an integer")
    if not 1 <= value <= 65535:
        raise ValueError(f"{field} must be between 1 and 65535")
    return value

def _validate_event_details(
    event_type: SuricataEventType,
    payload: Mapping[str, Any],
) -> None:
    if event_type == SuricataEventType.ALERT:
        details = payload.get("alert")
        if not isinstance(details, Mapping):
            raise ValueError("alert event requires an alert object")
        if not isinstance(details.get("signature"), str) or not details["signature"].strip():
            raise ValueError("alert event requires a valid signature")

    elif event_type == SuricataEventType.DNS:
        details = payload.get("dns")
        if not isinstance(details, Mapping):
            raise ValueError("dns event requires a dns object")

    elif event_type == SuricataEventType.HTTP:
        details = payload.get("http")
        if not isinstance(details, Mapping):
            raise ValueError("http event requires an http object")

    elif event_type == SuricataEventType.TLS:
        details = payload.get("tls")
        if not isinstance(details, Mapping):
            raise ValueError("tls event requires a tls object")

    elif event_type == SuricataEventType.FLOW:
        details = payload.get("flow")
        if not isinstance(details, Mapping):
            raise ValueError("flow event requires a flow object")

def parse_suricata_record(record: IngestionRecord) -> SuricataEvent:
    if record.source != TelemetrySource.SURICATA:
        raise ValueError("record source must be Suricata")

    payload = record.payload
    raw_event_type = payload.get("event_type")

    if not isinstance(raw_event_type, str):
        raise ValueError("event_type must be a string")

    try:
        event_type = SuricataEventType(raw_event_type)
    except ValueError as exc:
        raise ValueError(f"unsupported Suricata event type: {raw_event_type}") from exc

    timestamp = _parse_timestamp(payload.get("timestamp"))
    source_ip = _parse_ip(payload.get("src_ip"), "src_ip")
    destination_ip = _parse_ip(payload.get("dest_ip"), "dest_ip")
    source_port = _parse_port(payload.get("src_port"), "src_port")
    destination_port = _parse_port(payload.get("dest_port"), "dest_port")

    protocol = payload.get("proto")
    if protocol is not None and (not isinstance(protocol, str) or not protocol.strip()):
        raise ValueError("proto must be a non-empty string")

    _validate_event_details(event_type, payload)

    return SuricataEvent(
        timestamp=timestamp,
        event_type=event_type,
        source_ip=source_ip,
        destination_ip=destination_ip,
        source_port=source_port,
        destination_port=destination_port,
        protocol=protocol.upper() if protocol else None,
        payload=dict(payload),
    )