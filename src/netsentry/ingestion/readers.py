from __future__ import annotations

import json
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


def _discard_remaining_line(handle: BinaryIO) -> int:
    bytes_discarded = 0
    while True:
        chunk = handle.readline(READ_CHUNK_SIZE)
        bytes_discarded += len(chunk)
        if not chunk or chunk.endswith(b"\n"):
            return bytes_discarded


def _reject_constant(value: str) -> None:
    raise ValueError(f"Non-standard JSON constant: {value}")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON object key: {key}")
        result[key] = value
    return result


def _make_issue(
    source: TelemetrySource,
    line_number: int,
    code: IssueCode,
    message: str,
) -> IngestionIssue:
    return IngestionIssue(
        source=source,
        line_number=line_number,
        code=code,
        message=message,
    )


def read_jsonl(
    path: Path,
    source: TelemetrySource,
    stats: IngestionStats,
    max_record_size: int = DEFAULT_MAX_RECORD_SIZE,
) -> Iterator[IngestionRecord | IngestionIssue]:
    if max_record_size < 1:
        raise ValueError("max_record_size must be positive")

    try:
        handle = path.open("rb")
    except OSError as exc:
        issue = _make_issue(
            source,
            1,
            IssueCode.FILE_READ_ERROR,
            f"Unable to open telemetry file: {exc}",
        )
        stats.record_operational_issue(issue)
        yield issue
        return

    with handle:
        line_number = 0

        while True:
            try:
                raw_line = handle.readline(max_record_size + 2)
            except OSError as exc:
                issue = _make_issue(
                    source,
                    line_number + 1,
                    IssueCode.FILE_READ_ERROR,
                    f"Unable to read telemetry file: {exc}",
                )
                stats.record_operational_issue(issue)
                yield issue
                return

            if not raw_line:
                return

            line_number += 1
            line_bytes = len(raw_line)
            terminated = raw_line.endswith(b"\n")

            if terminated:
                content = raw_line[:-1]
                if content.endswith(b"\r"):
                    content = content[:-1]
            else:
                content = raw_line

            if len(content) > max_record_size:
                if not terminated:
                    try:
                        line_bytes += _discard_remaining_line(handle)
                    except OSError as exc:
                        issue = _make_issue(
                            source,
                            line_number,
                            IssueCode.FILE_READ_ERROR,
                            f"Unable to finish reading oversized record: {exc}",
                        )
                        stats.record_operational_issue(issue)
                        stats.record_failure(
                            _make_issue(
                                source,
                                line_number,
                                IssueCode.RECORD_TOO_LARGE,
                                f"Record exceeds {max_record_size} bytes",
                            ),
                            line_bytes,
                        )
                        yield issue
                        return

                issue = _make_issue(
                    source,
                    line_number,
                    IssueCode.RECORD_TOO_LARGE,
                    f"Record exceeds {max_record_size} bytes",
                )
                stats.record_failure(issue, line_bytes)
                yield issue
                continue

            if not content.strip():
                issue = _make_issue(
                    source,
                    line_number,
                    IssueCode.EMPTY_RECORD,
                    "Empty JSONL record",
                )
                stats.record_failure(issue, line_bytes)
                yield issue
                continue

            try:
                decoded = content.decode("utf-8")
            except UnicodeDecodeError as exc:
                issue = _make_issue(
                    source,
                    line_number,
                    IssueCode.INVALID_ENCODING,
                    f"Invalid UTF-8 encoding: {exc}",
                )
                stats.record_failure(issue, line_bytes)
                yield issue
                continue

            try:
                payload: Any = json.loads(
                    decoded,
                    parse_constant=_reject_constant,
                    object_pairs_hook=_unique_object,
                )
            except json.JSONDecodeError as exc:
                issue = _make_issue(
                    source,
                    line_number,
                    IssueCode.INVALID_JSON,
                    f"Invalid JSON: {exc.msg}",
                )
                stats.record_failure(issue, line_bytes)
                yield issue
                continue
            except (ValueError, RecursionError) as exc:
                issue = _make_issue(
                    source,
                    line_number,
                    IssueCode.INVALID_JSON,
                    f"Invalid JSON structure: {exc}",
                )
                stats.record_failure(issue, line_bytes)
                yield issue
                continue

            if not isinstance(payload, dict):
                issue = _make_issue(
                    source,
                    line_number,
                    IssueCode.INVALID_RECORD,
                    "JSON record must be an object",
                )
                stats.record_failure(issue, line_bytes)
                yield issue
                continue

            stats.record_success(line_bytes)
            yield IngestionRecord(
                source=source,
                line_number=line_number,
                payload=payload,
            )