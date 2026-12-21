from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any, BinaryIO

from netsentry.ingestion.models import (
    IngestionIssue,
    IngestionRecord,
    IngestionStats,
    IssueCode,
    TelemetrySource,
)

DEFAULT_MAX_RECORD_SIZE = 1024 * 1024
READ_CHUNK_SIZE = 64 * 1024


def _decode_escapes(value: str) -> str:
    result = []
    index = 0

    while index < len(value):
        if value[index] != "\\" or index + 1 >= len(value):
            result.append(value[index])
            index += 1
            continue

        escape = value[index + 1]

        if escape == "x" and index + 3 < len(value):
            try:
                result.append(chr(int(value[index + 2:index + 4], 16)))
                index += 4
                continue
            except ValueError:
                pass

        escapes = {"t": "\t", "n": "\n", "r": "\r", "\\": "\\"}

        if escape in escapes:
            result.append(escapes[escape])
        else:
            result.extend(("\\", escape))

        index += 2
    return "".join(result)

def _convert_value(value: str, field_type: str) -> Any:
    if field_type in {"count", "int"}:
        return int(value)

    if field_type == "port":
        port = int(value)
        if not 0 <= port <= 65535:
            raise ValueError("Port must be between 0 and 65535")
        return port

    if field_type in {"time", "interval", "double"}:
        return float(value)

    if field_type == "bool":
        if value == "T":
            return True
        if value == "F":
            return False
        raise ValueError(f"Invalid Zeek boolean {value}")

    return value

def _make_issue(line_number: int, code: IssueCode, message: str) -> IngestionIssue:
    return IngestionIssue(
        source=TelemetrySource.ZEEK,
        line_number=line_number,
        code=code,
        message=message,
    )

def _discard_remaining_line(handle: BinaryIO) -> int:
    discarded = 0

    while True:
        chunk = handle.readline(READ_CHUNK_SIZE)
        discarded += len(chunk)

        if not chunk or chunk.endswith(b"\n"):
            return discarded

def read_zeek_log(
    path: Path,
    stats: IngestionStats,
    max_record_size: int = DEFAULT_MAX_RECORD_SIZE,
) -> Iterator[IngestionRecord | IngestionIssue]:
    if max_record_size < 1:
        raise ValueError("max_record_size must be positive")

    try:
        handle = path.open("rb")
    except OSError as exc:
        issue = _make_issue(
            1,
            IssueCode.FILE_READ_ERROR,
            f"Unable to open Zeek log: {exc}",
        )
        stats.record_operational_issue(issue)
        yield issue
        return

    with handle:
        line_number = 0
        separator = "\t"
        unset_field = "-"
        empty_field = "(empty)"
        fields: list[str] = []
        types: list[str] = []
        header_valid = False

        while True:
            try:
                raw_line = handle.readline(max_record_size + 2)
            except OSError as exc:
                issue = _make_issue(
                    line_number + 1,
                    IssueCode.FILE_READ_ERROR,
                    f"Unable to read Zeek log: {exc}",
                )
                stats.record_operational_issue(issue)
                yield issue
                return

            if not raw_line:
                return

            line_number += 1
            line_bytes = len(raw_line)
            terminated = raw_line.endswith(b"\n")
            content = raw_line.rstrip(b"\r\n")

            if len(content) > max_record_size:
                if not terminated:
                    try:
                        line_bytes += _discard_remaining_line(handle)
                    except OSError as exc:
                        issue = _make_issue(
                            line_number,
                            IssueCode.FILE_READ_ERROR,
                            f"Unable to finish oversized Zeek record: {exc}",
                        )
                        stats.record_operational_issue(issue)
                        yield issue
                        return

                issue = _make_issue(
                    line_number,
                    IssueCode.RECORD_TOO_LARGE,
                    f"Zeek record exceeds {max_record_size} bytes",
                )
                stats.record_failure(issue, line_bytes)
                yield issue
                continue

            if not content:
                issue = _make_issue(
                    line_number,
                    IssueCode.EMPTY_RECORD,
                    "Empty Zeek log record",
                )
                stats.record_failure(issue, line_bytes)
                yield issue
                continue

            try:
                line = content.decode("utf-8")
            except UnicodeDecodeError as exc:
                issue = _make_issue(
                    line_number,
                    IssueCode.INVALID_ENCODING,
                    f"Invalid UTF-8 encoding: {exc}",
                )
                stats.record_failure(issue, line_bytes)
                yield issue
                continue

            if line.startswith("#"):
                if line.startswith("#separator"):
                    value = line[len("#separator"):].strip()
                    separator = _decode_escapes(value)

                    if len(separator) != 1:
                        issue = _make_issue(
                            line_number,
                            IssueCode.INVALID_RECORD,
                            "Zeek separator must decode to one character",
                        )
                        stats.record_operational_issue(issue)
                        yield issue
                        return

                elif line.startswith("#unset_field"):
                    unset_field = line[len("#unset_field"):].strip()

                elif line.startswith("#empty_field"):
                    empty_field = line[len("#empty_field"):].strip()

                elif line.startswith("#fields"):
                    fields = line[len("#fields"):].split()
                    header_valid = False

                elif line.startswith("#types"):
                    types = line[len("#types"):].split()

                    if len(fields) != len(types) or not fields:
                        issue = _make_issue(
                            line_number,
                            IssueCode.INVALID_RECORD,
                            "Zeek fields and types do not match",
                        )
                        stats.record_operational_issue(issue)
                        yield issue
                        return

                    if len(set(fields)) != len(fields):
                        issue = _make_issue(
                            line_number,
                            IssueCode.INVALID_RECORD,
                            "Zeek log contains duplicate field names",
                        )
                        stats.record_operational_issue(issue)
                        yield issue
                        return

                    header_valid = True

                continue

            if not header_valid:
                issue = _make_issue(
                    line_number,
                    IssueCode.INVALID_RECORD,
                    "Zeek record encountered before valid fields and types headers",
                )
                stats.record_failure(issue, line_bytes)
                yield issue
                continue

            values = line.split(separator) if separator in line else line.split()

            if len(values) != len(fields):
                issue = _make_issue(
                    line_number,
                    IssueCode.INVALID_RECORD,
                    "Zeek record field count does not match its header",
                )
                stats.record_failure(issue, line_bytes)
                yield issue
                continue

            payload: dict[str, Any] = {}
            conversion_error = None

            for name, field_type, raw_value in zip(fields, types, values, strict=True):
                if raw_value == unset_field:
                    payload[name] = None
                    continue

                if raw_value == empty_field:
                    payload[name] = ""
                    continue

                decoded = _decode_escapes(raw_value)

                try:
                    payload[name] = _convert_value(decoded, field_type)
                except (ValueError, OverflowError) as exc:
                    conversion_error = f"Invalid value for field {name}: {exc}"
                    break

            if conversion_error is not None:
                issue = _make_issue(
                    line_number,
                    IssueCode.INVALID_RECORD,
                    conversion_error,
                )
                stats.record_failure(issue, line_bytes)
                yield issue
                continue

            stats.record_success(line_bytes)

            yield IngestionRecord(
                source=TelemetrySource.ZEEK,
                line_number=line_number,
                payload=payload,
            )