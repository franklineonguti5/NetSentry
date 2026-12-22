import pytest

from netsentry.ingestion.models import (
    IngestionIssue,
    IngestionRecord,
    IngestionStats,
    IssueCode,
    TelemetrySource,
)


def test_ingestion_record_preserves_source_and_line():
    record = IngestionRecord(
        source=TelemetrySource.ZEEK,
        line_number=5,
        payload={"uid": "C123", "proto": "tcp"},
    )

    assert record.source == TelemetrySource.ZEEK
    assert record.line_number == 5
    assert record.payload["uid"] == "C123"

def test_ingestion_record_rejects_invalid_line_number():
    with pytest.raises(ValueError):
        IngestionRecord(
            source=TelemetrySource.ZEEK,
            line_number=0,
            payload={},
        )

def test_ingestion_record_rejects_non_dictionary_payload():
    with pytest.raises(TypeError):
        IngestionRecord(
            source=TelemetrySource.ZEEK,
            line_number=1,
            payload=[], # type: ignore[arg-type]
        )

def test_ingestion_issue_rejects_empty_message():
    with pytest.raises(ValueError):
        IngestionIssue(
            source=TelemetrySource.ZEEK,
            line_number=1,
            code=IssueCode.INVALID_JSON,
            message=" ",
        )

def test_ingestion_stats_calculates_rejection_rate():
    stats = IngestionStats()

    stats.record_success(100)
    stats.record_success(200)

    stats.record_failure(
        IngestionIssue(
            source=TelemetrySource.ZEEK,
            line_number=3,
            code=IssueCode.INVALID_JSON,
            message="Malformed JSON",
        )
    )

    assert stats.records_seen == 3
    assert stats.records_read == 2
    assert stats.records_rejected == 1
    assert stats.rejection_rate == pytest.approx(1 / 3)

def test_validation_failure_reclassifies_successful_record():
    stats = IngestionStats()
    stats.record_success(100)
    issue = IngestionIssue(
        source=TelemetrySource.SURICATA,
        line_number=1,
        code=IssueCode.INVALID_RECORD,
        message="Invalid Suricata event",
    )

    stats.record_validation_failure(issue)

    assert stats.records_seen == 1
    assert stats.records_read == 0
    assert stats.records_rejected == 1
    assert stats.bytes_read == 100
    assert stats.issues == [issue]