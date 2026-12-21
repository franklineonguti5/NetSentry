from netsentry.ingestion.models import (
    IngestionIssue,
    IngestionRecord,
    IngestionStats,
    IssueCode,
)
from netsentry.ingestion.zeek_reader import (
    _convert_value,
    _decode_escapes,
    read_zeek_log,
)


def test_decode_escapes_and_convert_typed_values():
    assert _decode_escapes(r"A\x09B\tC\nD\rE\\F\q") == "A\tB\tC\nD\rE\\F\\q"
    assert _convert_value("12", "count") == 12
    assert _convert_value("-3", "int") == -3
    assert _convert_value("1.25", "time") == 1.25
    assert _convert_value("0.5", "interval") == 0.5
    assert _convert_value("2.5", "double") == 2.5
    assert _convert_value("value", "string") == "value"


def test_rejects_port_outside_valid_range():
    try:
        _convert_value("70000", "port")
        raise AssertionError("Expected ValueError")
    except ValueError:
        pass


def test_rejects_duplicate_field_names(tmp_path):
    path = tmp_path / "duplicate.log"
    path.write_text(
        "#separator \\x09\n"
        "#fields first first\n"
        "#types string string\n",
        encoding="utf-8",
    )

    results = list(read_zeek_log(path, IngestionStats()))

    assert isinstance(results[0], IngestionIssue)
    assert results[0].code == IssueCode.INVALID_RECORD


def test_rejects_record_before_headers(tmp_path):
    path = tmp_path / "no_headers.log"
    path.write_text("value\n", encoding="utf-8")

    results = list(read_zeek_log(path, IngestionStats()))

    assert isinstance(results[0], IngestionIssue)
    assert results[0].code == IssueCode.INVALID_RECORD


def test_rejects_empty_line(tmp_path):
    path = tmp_path / "empty.log"
    path.write_text("\n", encoding="utf-8")

    results = list(read_zeek_log(path, IngestionStats()))

    assert isinstance(results[0], IngestionIssue)
    assert results[0].code == IssueCode.EMPTY_RECORD


def test_rejects_invalid_utf8_in_zeek_log(tmp_path):
    path = tmp_path / "invalid.log"
    path.write_bytes(b"\xff\xfe\xfd\n")

    results = list(read_zeek_log(path, IngestionStats()))

    assert isinstance(results[0], IngestionIssue)
    assert results[0].code == IssueCode.INVALID_ENCODING


def test_rejects_oversized_zeek_record(tmp_path):
    path = tmp_path / "oversized.log"
    path.write_bytes(b"x" * 20 + b"\n")

    results = list(read_zeek_log(path, IngestionStats(), max_record_size=10))

    assert isinstance(results[0], IngestionIssue)
    assert results[0].code == IssueCode.RECORD_TOO_LARGE


def test_reads_zeek_tsv_records(tmp_path):
    path = tmp_path / "conn.log"
    path.write_text(
        "#separator \\x09\n"
        "#set_separator , \n"
        "#empty_field (empty)\n"
        "#unset_field -\n"
        "#path conn\n"
        "#open 2026-12-21-10-00-00\n"
        "#fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto\n"
        "#types time string addr port addr port enum\n"
        "1760000000.5 C123 192.168.1.10 51514 8.8.8.8 53 udp\n"
        "#close 2026-12-21-10-01-00\n",
        encoding="utf-8",
    )

    stats = IngestionStats()
    results = list(read_zeek_log(path, stats))

    assert len(results) == 1
    assert isinstance(results[0], IngestionRecord)
    assert results[0].payload["uid"] == "C123"
    assert results[0].payload["id.orig_p"] == 51514
    assert results[0].payload["ts"] == 1760000000.5
    assert stats.records_read == 1

def test_converts_zeek_boolean_values(tmp_path):
    path = tmp_path / "test.log"
    path.write_text(
        "#separator \\x09\n"
        "#fields enabled disabled\n"
        "#types bool bool\n"
        "T F\n",
        encoding="utf-8",
    )

    results = list(read_zeek_log(path, IngestionStats()))

    assert results[0].payload == {"enabled": True, "disabled": False}

def test_handles_unset_and_empty_fields(tmp_path):
    path = tmp_path / "test.log"
    path.write_text(
        "#separator \\x09\n"
        "#fields first second\n"
        "#types string string\n"
        "- (empty)\n",
        encoding="utf-8",
    )

    results = list(read_zeek_log(path, IngestionStats()))

    assert results[0].payload == {"first": None, "second": ""}

def test_rejects_field_count_mismatch(tmp_path):
    path = tmp_path / "test.log"
    path.write_text(
        "#separator \\x09\n"
        "#fields first second\n"
        "#types string string\n"
        "only-one-field\n",
        encoding="utf-8",
    )

    stats = IngestionStats()
    results = list(read_zeek_log(path, stats))

    assert isinstance(results[0], IngestionIssue)
    assert results[0].code == IssueCode.INVALID_RECORD
    assert stats.records_rejected == 1

def test_rejects_invalid_typed_value(tmp_path):
    path = tmp_path / "test.log"
    path.write_text(
        "#separator \\x09\n"
        "#fields source_port\n"
        "#types port\n"
        "invalid\n",
        encoding="utf-8",
    )

    results = list(read_zeek_log(path, IngestionStats()))

    assert isinstance(results[0], IngestionIssue)
    assert results[0].code == IssueCode.INVALID_RECORD

def test_rejects_mismatched_header_types(tmp_path):
    path = tmp_path / "test.log"
    path.write_text(
        "#separator \\x09\n"
        "#fields first second\n"
        "#types string\n"
        "value\n",
        encoding="utf-8",
    )

    results = list(read_zeek_log(path, IngestionStats()))

    assert len(results) == 1
    assert isinstance(results[0], IngestionIssue)

def test_rejects_invalid_separator(tmp_path):
    path = tmp_path / "test.log"
    path.write_text(
        "#separator invalid\n"
        "value\n",
        encoding="utf-8",
    )

    results = list(read_zeek_log(path, IngestionStats()))

    assert isinstance(results[0], IngestionIssue)

def test_rejects_invalid_record_size(tmp_path):
    path = tmp_path / "test.log"

    try:
        list(read_zeek_log(path, IngestionStats(), max_record_size=0))
        raise AssertionError("Expected ValueError")
    except ValueError:
        pass

def test_missing_file_returns_operational_issue(tmp_path):
    path = tmp_path / "missing.log"
    stats = IngestionStats()

    results = list(read_zeek_log(path, stats))

    assert isinstance(results[0], IngestionIssue)
    assert results[0].code == IssueCode.FILE_READ_ERROR
    assert stats.records_seen == 0

def test_reader_continues_after_invalid_record(tmp_path):
    path = tmp_path / "test.log"
    path.write_text(
        "#separator \\x09\n"
        "#fields source_port\n"
        "#types port\n"
        "invalid\n"
        "443\n",
        encoding="utf-8",
    )

    stats = IngestionStats()
    results = list(read_zeek_log(path, stats))

    assert len(results) == 2
    assert isinstance(results[0], IngestionIssue)
    assert isinstance(results[1], IngestionRecord)
    assert results[1].payload["source_port"] == 443
    assert stats.records_read == 1
    assert stats.records_rejected == 1
