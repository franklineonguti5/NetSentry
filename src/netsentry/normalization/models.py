from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from netsentry.ingestion.models import TelemetrySource


class EventCategory(StrEnum):
    CONNECTION = "connection"
    ALERT = "alert"
    DNS = "dns"
    HTTP = "http"
    TLS = "tls"
    FLOW = "flow"


@dataclass(frozen=True, slots=True)
class NormalizedEvent:
    source: TelemetrySource
    category: EventCategory
    observed_at: datetime
    source_ip: str | None
    destination_ip: str | None
    source_port: int | None
    destination_port: int | None
    protocol: str | None
    provider_event_type: str
    provider_uid: str | None
    raw_payload: Mapping[str, Any]

    def __post_init__(self) -> None:
        if self.observed_at.tzinfo is None or self.observed_at.utcoffset() is None:
            raise ValueError("observed_at must be timezone-aware")

        if not self.provider_event_type.strip():
            raise ValueError("provider_event_type cannot be empty")

        for field_name, value in (
            ("source_port", self.source_port),
            ("destination_port", self.destination_port),
        ):
            if value is not None:
                if isinstance(value, bool) or not isinstance(value, int):
                    raise ValueError(f"{field_name} must be an integer")
                if not 0 <= value <= 65535:
                    raise ValueError(f"{field_name} must be between 0 and 65535")

        if self.protocol is not None and not self.protocol.strip():
            raise ValueError("protocol cannot be empty")

        if not isinstance(self.raw_payload, Mapping):
            raise TypeError("raw_payload must be a mapping")

        object.__setattr__(self, "observed_at", self.observed_at.astimezone(UTC))
        object.__setattr__(self, "raw_payload", dict(self.raw_payload))
        if self.protocol is not None:
            object.__setattr__(self, "protocol", self.protocol.upper())