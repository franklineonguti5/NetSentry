import json

from netsentry.ingestion.models import IngestionIssue, IngestionStats, IssueCode
from netsentry.ingestion.suricata import SuricataEvent, SuricataEventType
from netsentry.ingestion.suricata_reader import read_suricata_eve


def test_reads_valid_suricata_events(tmp_path):
    path = tmp_path / "eve.json"
    records = [
        {
            "timestamp": "2026-12-22T08:00:00+00:00",
            "event_type": "alert",
            "src_ip": "192.168.1.10",
            "dest_ip": "8.8.8.8",
            "alert": {"signature": "Suspicious DNS activity"},
        },
        {
            "timestamp": "2026-12-22T08:01:00+00:00",
            "event_type": "flow",
            "flow": {"pkts_toserver": 10},
        },
    ]
    path.write_text(
        "\n".join(json.dumps(record) for record in records),
        encoding="utf-8",
    )
    stats = IngestionStats()

    results = list(read_suricata_eve(path, stats))

    assert len(results) == 2
    assert all(isinstance(result, SuricataEvent) for result in results)
    assert results[0].event_type == SuricataEventType.ALERT
    assert results[1].event_type == SuricataEventType.FLOW
    assert stats.records_seen == 2
    assert stats.records_read == 2
    assert stats.records_rejected == 0

def test_rejects_invalid_event_and_continues(tmp_path):
    path = tmp_path / "eve.json"
    records = [
        {
            "timestamp": "2026-12-22T08:00:00+00:00",
            "event_type": "flow",
            "flow": {},
        },
        {
            "timestamp": "2026-12-22T08:01:00+00:00",
            "event_type": "alert",
            "alert": {},
        },
        {
            "timestamp": "2026-12-22T08:02:00+00:00",
            "event_type": "flow",
            "flow": {},
        },
    ]
    path.write_text(
        "\n".join(json.dumps(record) for record in records),
        encoding="utf-8"
    )
    stats = IngestionStats()

    results = list(read_suricata_eve(path, stats))

    assert len(results) == 3
    assert isinstance(results[0], SuricataEvent)
    assert isinstance(results[1], IngestionIssue)
    assert isinstance(results[2], SuricataEvent)
    assert results[1].code == IssueCode.INVALID_RECORD
    assert stats.records_seen == 3
    assert stats.records_read == 2
    assert stats.records_rejected == 1

def test_reports_unsupported_event_type(tmp_path):
    path = tmp_path / "eve.json"
    path.write_text(
        json.dumps({
            "timestamp": "2026-12-22T08:00:00+00:00",
            "event_type": "fileinfo",
        }),
        encoding="utf-8"
    )
    stats = IngestionStats()

    results = list(read_suricata_eve(path, stats))

    assert len(results) == 1
    assert isinstance(results[0], IngestionIssue)
    assert results[0].code == IssueCode.UNSUPPORTED_EVENT
    assert stats.records_read == 0
    assert stats.records_rejected == 1

def test_reports_malformed_json_and_continues(tmp_path):
    path = tmp_path / "eve.json"
    valid_record = {
        "timestamp": "2026-12-22T08:00:00+00:00",
        "event_type": "flow",
        "flow": {},
    }
    path.write_text(
        "{invalid json}\n" + json.dumps(valid_record),
        encoding="utf-8",
    )
    stats = IngestionStats()

    results = list(read_suricata_eve(path, stats))

    assert len(results) == 2
    assert isinstance(results[0], IngestionIssue)
    assert results[0].code == IssueCode.INVALID_JSON
    assert isinstance(results[1], SuricataEvent)
    assert stats.records_seen == 2
    assert stats.records_read == 1
    assert stats.records_rejected == 1

def test_missing_file_returns_operational_issue(tmp_path):
    stats = IngestionStats()

    results = list(read_suricata_eve(tmp_path / "missing.json", stats))

    assert len(results) == 1
    assert isinstance(results[0], IngestionIssue)
    assert results[0].code == IssueCode.FILE_READ_ERROR
    assert stats.records_seen == 0