import pytest

from netsentry.ingestion.models import (
    IngestionIssue,
    IngestionRecord,
    IssueCode,
    TelemetrySource,
)
from netsentry.ingestion.zeek import (
    ZeekEvent,
    ZeekEventType,
    parse_zeek_record,
)


@pytest.fixture
def connection_record():
    return IngestionRecord(
        source=TelemetrySource.ZEEK,
        line_number=1,
        payload={
            "ts": 1760000000.5,
            "uid": "C123",
            "id.orig_h": "192.168.1.10",
            "id.orig_p": 51514,
            "id.resp_h": "8.8.8.8",
            "id.resp_p": 53,
            "proto": "udp",
            "service": "dns",
            "duration": 0.25,
            "conn_state": "SF",
        },
    )

def test_parser_zeek_connection(connection_record):
    event = parse_zeek_record(connection_record, "conn")

    assert isinstance(event, ZeekEvent)
    assert event.event_type == ZeekEventType.CONNECTION
    assert event.uid == "C123"
    assert event.source_ip == "192.168.1.10"
    assert event.destination_ip == "8.8.8.8"
    assert event.source_port == 51514
    assert event.destination_port == 53
    assert event.protocol == "udp"

def test_parser_zeek_dns_event(connection_record):
    payload = dict(connection_record.payload)
    payload["query"] = "example.com"

    record = IngestionRecord(
        source=TelemetrySource.ZEEK,
        line_number=2,
        payload=payload,
    )

    event = parse_zeek_record(record, "dns")

    assert isinstance(event, ZeekEvent)
    assert event.event_type == ZeekEventType.DNS
    assert event.payload["query"] == "example.com"

def test_parser_zeek_http_event(connection_record):
    payload = dict(connection_record.payload)
    payload.update({
        "method": "GET",
        "host": "example.com",
        "url": "/index.html",
    })

    record = IngestionRecord(
        source=TelemetrySource.ZEEK,
        line_number=3,
        payload=payload,
    )

    event = parse_zeek_record(record, "http")

    assert isinstance(event, ZeekEvent)
    assert event.event_type == ZeekEventType.HTTP
    assert event.payload["method"] == "GET"

def test_parses_zeek_ssl_event(connection_record):
    payload = dict(connection_record.payload)
    payload.update({
        "server_name": "example.com",
        "version": "TLSv13",
    })

    record = IngestionRecord(
        source=TelemetrySource.ZEEK,
        line_number=4,
        payload=payload,
    )

    event = parse_zeek_record(record, "ssl")

    assert isinstance(event, ZeekEvent)
    assert event.event_type == ZeekEventType.SSL

def test_rejects_unsupported_event_type(connection_record):
    result = parse_zeek_record(connection_record, "Unknown")

    assert isinstance(result, IngestionIssue)
    assert result.code == IssueCode.UNSUPPORTED_EVENT

def test_rejects_invalid_timestamp(connection_record):
    payload = dict(connection_record.payload)
    payload["ts"] = float("nan")

    record = IngestionRecord(
        source=TelemetrySource.ZEEK,
        line_number=5,
        payload=payload,
    )

    result = parse_zeek_record(record, "conn")

    assert  isinstance(result, IngestionIssue)
    assert result.code == IssueCode.INVALID_RECORD

def test_rejects_invalid_ip_address(connection_record):
    payload = dict(connection_record.payload)
    payload["id.orig_h"] = "invalid-ip"

    record = IngestionRecord(
        source=TelemetrySource.ZEEK,
        line_number=6,
        payload=payload,
    )

    result = parse_zeek_record(record, "conn")

    assert isinstance(result, IngestionIssue)
    assert result.code == IssueCode.INVALID_RECORD

def test_rejects_invalid_port(connection_record):
    payload = dict(connection_record.payload)
    payload["id.orig_p"] = 70000
    record = IngestionRecord(TelemetrySource.ZEEK, 8, payload)
    result = parse_zeek_record(record, "conn")
    assert isinstance(result, IngestionIssue)
    assert result.code == IssueCode.INVALID_RECORD

def test_rejects_missing_connection_protocol(connection_record):
    payload = dict(connection_record.payload)
    del payload["proto"]
    record = IngestionRecord(TelemetrySource.ZEEK, 9, payload)
    result = parse_zeek_record(record, "conn")
    assert isinstance(result, IngestionIssue)
    assert result.code == IssueCode.INVALID_RECORD

def test_rejects_record_from_wrong_source(connection_record):
    record = IngestionRecord(
        TelemetrySource.SURICATA,
        10,
        dict(connection_record.payload),
    )
    result = parse_zeek_record(record, "conn")
    assert isinstance(result, IngestionIssue)
    assert result.code == IssueCode.INVALID_RECORD