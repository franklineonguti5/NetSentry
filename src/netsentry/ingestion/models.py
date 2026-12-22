from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class TelemetrySource(StrEnum):
    ZEEK = "zeek"
    SURICATA = "suricata"


class IssueCode(StrEnum):
    INVALID_JSON = "invalid_json"
    INVALID_ENCODING = "invalid_encoding"
    EMPTY_RECORD = "empty_record"
    RECORD_TOO_LARGE = "record_too_large"
    INVALID_RECORD = "invalid_record"
    UNSUPPORTED_EVENT = "unsupported_event"
    FILE_READ_ERROR = "file_read_error"


@dataclass(frozen=True, slots=True)
class IngestionRecord:
    source: TelemetrySource
    line_number: int
    payload: Mapping[str, Any]

    def __post_init__(self) -> None:
        if self.line_number < 1:
            raise ValueError("line_number must be positive")
        if not isinstance(self.payload, Mapping):
            raise TypeError("payload must be a mapping")
        object.__setattr__(self, "payload", dict(self.payload))


@dataclass(frozen=True, slots=True)
class IngestionIssue:
    source: TelemetrySource
    line_number: int
    code: IssueCode
    message: str

    def __post_init__(self) -> None:
        if self.line_number < 1:
            raise ValueError("line_number must be positive")
        if not self.message.strip():
            raise ValueError("message cannot be empty")


@dataclass(slots=True)
class IngestionStats:
    records_seen: int = 0
    records_read: int = 0
    records_rejected: int = 0
    bytes_read: int = 0
    issues: list[IngestionIssue] = field(default_factory=list)

    @property
    def rejection_rate(self) -> float:
        if self.records_seen == 0:
            return 0.0
        return self.records_rejected / self.records_seen

    def record_success(self, bytes_read: int) -> None:
        if bytes_read < 0:
            raise ValueError("bytes_read cannot be negative")
        self.records_seen += 1
        self.records_read += 1
        self.bytes_read += bytes_read

    def record_failure(self, issue: IngestionIssue, bytes_read: int = 0) -> None:
        if bytes_read < 0:
            raise ValueError("bytes_read cannot be negative")
        self.records_seen += 1
        self.records_rejected += 1
        self.bytes_read += bytes_read
        self.issues.append(issue)

    def record_validation_failure(self, issue: IngestionIssue) -> None:
        if self.records_read <= 0:
            raise ValueError("no successfully read record to reject")
        self.records_read -= 1
        self.records_rejected += 1
        self.issues.append(issue)

    def record_operational_issue(self, issue: IngestionIssue) -> None:
        self.issues.append(issue)