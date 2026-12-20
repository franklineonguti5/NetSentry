import json

from netsentry.ingestion.models import (
    IngestionIssue,
    IngestionRecord,
    IngestionStats,
    IssueCode,
    TelemetrySource,
)
from netsentry.ingestion.readers import read_jsonl


def test_reads_multiple_json_records(tmp_path):
    path = tmp_path / "events.jsonl"

    path.write_text(
        '{"uid": "A1", "proto": "tcp"}\n'
        '{"uid": "A2", "proto": "udp"}\n',
    )

    stats = IngestionStats()
    results = list(read_jsonl(path, TelemetrySource.ZEEK, stats))

    assert len(results) == 2
    assert all(isinstance(item, IngestionRecord) for item in results)
    assert results[0].line_number == 1
    assert results[1].line_number == 2
    assert stats.records_read == 2

def test_invalid_json_does_not_stop_processing(tmp_path):
    path = tmp_path / "events.jsonl"

    path.write_text(
        '{"uid": "A1"}\n'
        '{"uid": invalid}\n'
        '{"uid": "A3"}\n',
        encoding="utf-8",
    )

    stats = IngestionStats()
    results = list(read_jsonl(path, TelemetrySource.ZEEK, stats))

    assert len(results) == 3
    assert isinstance(results[0], IngestionRecord)
    assert isinstance(results[1], IngestionIssue)
    assert isinstance(results[2], IngestionRecord)
    assert results[1].code == IssueCode.INVALID_JSON
    assert stats.records_read == 2
    assert stats.records_rejected == 1

def test_rejects_non_object_json(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text('[1, 2, 3]\n', encoding="utf-8")

    stats = IngestionStats()
    results = list(read_jsonl(path, TelemetrySource.ZEEK, stats))

    assert isinstance(results[0], IngestionIssue)
    assert results[0].code == IssueCode.INVALID_RECORD

def test_rejects_empty_records(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text('\n{"uid": "A1"}\n', encoding="utf-8")

    stats = IngestionStats()
    results = list(read_jsonl(path, TelemetrySource.ZEEK, stats))

    assert isinstance(results[0], IngestionIssue)
    assert results[0].code == IssueCode.EMPTY_RECORD
    assert isinstance(results[1], IngestionRecord)

def test_rejects_oversized_records_and_continues(tmp_path):
    path = tmp_path / "events.jsonl"

    path.write_text(
        json.dumps({"data": "x" * 100}) + "\n"
        + '{"uid": "A2"}\n',
        encoding="utf-8"
    )

    stats = IngestionStats()

    results = list(
        read_jsonl(
            path,
            TelemetrySource.ZEEK,
            stats,
            max_record_size=50,
        )
    )

    assert isinstance(results[0], IngestionIssue)
    assert results[0].code == IssueCode.RECORD_TOO_LARGE
    assert isinstance(results[1], IngestionRecord)

def test_rejects_invalid_utf8_and_continues(tmp_path):
    path = tmp_path / "events.jsonl"

    path.write_bytes(
        b'{"uid": "A1"}\n'
        b'\xff\xfe\xfd\n'
        b'{"uid": "A3"}\n'
    )

    stats = IngestionStats()
    results = list(read_jsonl(path, TelemetrySource.ZEEK, stats))

    assert isinstance(results[0], IngestionRecord)
    assert isinstance(results[1], IngestionIssue)
    assert results[1].code == IssueCode.INVALID_ENCODING
    assert isinstance(results[2], IngestionRecord)

def test_empty_file_returns_no_record(tmp_path):
    path = tmp_path / "empty.jsonl"
    path.write_bytes(b"")

    stats = IngestionStats()
    results = list(read_jsonl(path, TelemetrySource.ZEEK, stats))

    assert results == []
    assert stats.records_seen == 0

def test_invalid_record_size_configuration():
    import pytest

    with pytest.raises(ValueError):
        list(
            read_jsonl(
                tmp_path_path(),
                TelemetrySource.ZEEK,
                IngestionStats(),
                max_record_size=0,
            )
        )

def tmp_path_path():
    from pathlib import Path

    return Path("nonexistent.jsonl")

def test_accepts_record_at_exact_size_limit(tmp_path):
    path = tmp_path / "boundary.jsonl"
    content = b'{"a": "' + (b"x" * 90) + b'"}'
    path.write_bytes(content + b"\r\n")

    stats = IngestionStats()
    results = list(
        read_jsonl(path, TelemetrySource.ZEEK, stats, max_record_size=len(content))
    )

    assert isinstance(results[0], IngestionRecord)
    assert stats.records_read == 1
    assert stats.bytes_read == len(content) + 2

def test_rejects_duplicate_json_keys(tmp_path):
    path=tmp_path / "duplicate.jsonl"
    path.write_text('{"uid": "A1", "uid": "A2"}\n', encoding="utf-8")

    stats = IngestionStats()
    results = list(read_jsonl(path, TelemetrySource.ZEEK, stats))

    assert isinstance(results[0], IngestionIssue)
    assert results[0].code == IssueCode.INVALID_JSON
    assert stats.records_rejected == 1
    assert len(stats.issues) == 1

def test_rejects_non_standard_json_constants(tmp_path):
    path = tmp_path / "invalid_constant.jsonl"
    path.write_text('{"value" :NaN}\n', encoding="utf-8")

    stats = IngestionStats()
    results = list(read_jsonl(path, TelemetrySource.ZEEK, stats))

    assert isinstance(results[0], IngestionIssue)
    assert results[0].code == IssueCode.INVALID_JSON

def test_oversized_record_counts_all_consumed_bytes(tmp_path):
    path = tmp_path / "oversized.jsonl"
    oversized = b'{"date":"' + (b"x" * 200) + b'"}\n'
    valid = b'{"uid":"A2"}\n'
    path.write_bytes(oversized + valid)

    stats = IngestionStats()
    results = list(
        read_jsonl(path, TelemetrySource.ZEEK, stats, max_record_size=50)
    )

    assert isinstance(results[0], IngestionIssue)
    assert results[0].code == IssueCode.RECORD_TOO_LARGE
    assert isinstance(results[1], IngestionRecord)
    assert stats.bytes_read == len(oversized) + len(valid)
    assert stats.records_seen == 2
    assert stats.records_read == 1
    assert stats.records_rejected == 1

def test_missing_file_records_operational_issue(tmp_path):
    path = tmp_path / "missing.jsonl"

    stats = IngestionStats()
    results = list(read_jsonl(path, TelemetrySource.ZEEK, stats))

    assert len(results) == 1
    assert isinstance(results[0], IngestionIssue)
    assert results[0].code == IssueCode.FILE_READ_ERROR
    assert stats.records_seen == 0
    assert stats.records_rejected == 0
    assert len(stats.issues) == 1

def test_reader_continues_after_duplicate_key_record(tmp_path):
    path = tmp_path / "mixed.jsonl"
    path.write_text(
        '{"uid": "A1", "uid": "A2"}\n'
        '{"uid": "A3"}\n',
        encoding="utf-8",
    )

    stats = IngestionStats()
    results = list(read_jsonl(path, TelemetrySource.ZEEK, stats))

    assert isinstance(results[0], IngestionIssue)
    assert isinstance(results[1], IngestionRecord)
    assert results[1].payload["uid"] == "A3"
    assert stats.records_seen == 2
    assert stats.records_read == 1
    assert stats.records_rejected == 1

