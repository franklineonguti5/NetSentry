from __future__ import annotations

import ipaddress
import math
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, TypeGuard

from netsentry.ingestion.models import (
    IngestionIssue,
    IngestionRecord,
    IssueCode,
    TelemetrySource,
)


class ZeekEventType(StrEnum):
    CONNECTION = "conn"
    DNS = "dns"
    HTTP = "http"
    SSL = "ssl"

@dataclass(frozen=True, slots=True)
class ZeekEvent:
    event_type: ZeekEventType
    timestamp: float
    uid: str
    source_ip: str
    source_port: int
    destination_ip: str
    destination_port: int
    protocol: str | None
    payload: Mapping[str, Any]

    @property
    def protocal(self) -> str | None:
        return self.protocol

def _issue(record: IngestionRecord, code: IssueCode, message: str) -> IngestionIssue:
    return IngestionIssue(
        source=TelemetrySource.ZEEK,
        line_number=record.line_number,
        code=code,
        message=message,
    )

def _valid_string(value: Any) -> TypeGuard[str]:
    return isinstance(value, str) and bool(value.strip())

def _valid_port(value: Any) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 65535

def parse_zeek_record(
    record: IngestionRecord,
    event_type: str,
) -> ZeekEvent | IngestionIssue:
    if record.source != TelemetrySource.ZEEK:
        return _issue(record, IssueCode.INVALID_RECORD, "Record is not from zeek")

    try:
        parsed_type = ZeekEventType(event_type.lower())
    except (ValueError, AttributeError):
        return _issue(
            record,
            IssueCode.UNSUPPORTED_EVENT,
            f"unsupported Zeek event type: {event_type}",
        )

    payload = record.payload

    timestamp = payload.get("ts")
    if(
        isinstance(timestamp, bool)
        or not isinstance(timestamp, (int, float))
        or not math.isfinite(timestamp)
    ):
        return _issue(record, IssueCode.INVALID_RECORD, "Invalid Zeek timestamp")

    uid = payload.get("uid")
    if not _valid_string(uid):
        return _issue(record, IssueCode.INVALID_RECORD, "Missing or invalid Zeek UID")

    source_ip = payload.get("id.orig_h")
    destination_ip = payload.get("id.resp_h")

    if not _valid_string(source_ip) or not _valid_string(destination_ip):
        return _issue(record, IssueCode.INVALID_RECORD, "Missing source or destination IP")

    try:
        source_ip = str(ipaddress.ip_address(source_ip))
        destination_ip = str(ipaddress.ip_address(destination_ip))
    except ValueError:
        return _issue(record, IssueCode.INVALID_RECORD, "Invalid source or destination IP")
    except TypeError:
        return _issue(record, IssueCode.INVALID_RECORD, "Missing source or destination IP")

    source_port = payload.get("id.orig_p")
    destination_port = payload.get("id.resp_p")

    if not _valid_port(source_port) or not _valid_port(destination_port):
        return _issue(record, IssueCode.INVALID_RECORD, "Invalid source or destination port")

    protocol = payload.get("proto")

    if protocol is not None and not _valid_string(protocol):
        return _issue(record, IssueCode.INVALID_RECORD, "Invalid transport protocol")

    required_fields = {
        ZeekEventType.CONNECTION: ("proto",),
        ZeekEventType.DNS: ("query",),
        ZeekEventType.HTTP: ("method", "host", "url"),
        ZeekEventType.SSL: (),
    }

    for field in required_fields[parsed_type]:
        if not _valid_string(payload.get(field)):
            return _issue(
                record,
                IssueCode.INVALID_RECORD,
                f"Missing or Invalid {parsed_type.value} field: {field}",
            )

    return ZeekEvent(
        event_type=parsed_type,
        timestamp=float(timestamp),
        uid=uid,
        source_ip=source_ip,
        source_port=source_port,
        destination_ip=destination_ip,
        destination_port=destination_port,
        protocol=protocol,
        payload=dict(payload),
    )