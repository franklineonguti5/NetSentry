from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from netsentry.ingestion.models import (
    IngestionIssue,
    IngestionStats,
    IssueCode,
    TelemetrySource,
)
from netsentry.ingestion.readers import read_jsonl
from netsentry.ingestion.suricata import SuricataEvent, parse_suricata_record


def read_suricata_eve(
    path: str | Path,
    stats: IngestionStats,
    max_record_size: int = 1024 * 1024,
) -> Iterator[SuricataEvent | IngestionIssue]:
    path = Path(path)
    for result in read_jsonl(
        path,
        source=TelemetrySource.SURICATA,
        stats=stats,
        max_record_size=max_record_size,
    ):
        if isinstance(result, IngestionIssue):
            yield result
            continue

        try:
            yield parse_suricata_record(result)
        except ValueError as exc:
            message = str(exc)
            code = (
                IssueCode.UNSUPPORTED_EVENT
                if message.startswith("unsupported Suricata event type:")
                else IssueCode.INVALID_RECORD
            )
            issue = IngestionIssue(
                source=TelemetrySource.SURICATA,
                line_number=result.line_number,
                code=code,
                message=message,
            )
            stats.record_validation_failure(issue)
            yield issue