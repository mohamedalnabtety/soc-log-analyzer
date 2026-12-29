from __future__ import annotations

import json
from pathlib import Path

import pytest

from soc_analyzer.parsers import ParseOptions, detect_parser, parse_file, parse_path
from soc_analyzer.safety import UnsafeInput

OPTIONS = ParseOptions()
SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_windows_json_array():
    events = parse_file(SAMPLES / "windows_events.json", OPTIONS)
    assert len(events) == 17
    first = events[0]
    assert first.action == "logon_failed"
    assert first.user == "administrator"
    assert first.source_ip == "10.10.4.51"
    assert first.host == "DC01.corp.local"
    assert first.event_id == "4625"
    assert first.timestamp.isoformat() == "2026-12-20T02:11:03.482114+00:00"


def test_windows_json_maps_group_membership_to_member(tmp_path):
    record = {
        "TimeCreated": "2026-12-20T02:49:12Z",
        "Id": 4728,
        "MachineName": "DC01",
        "EventData": {"TargetUserName": "Administrators", "MemberName": "CORP\\temp_user"},
    }
    path = tmp_path / "events.json"
    path.write_text(json.dumps([record]), encoding="utf-8")
    event = parse_file(path, OPTIONS)[0]
    assert event.action == "group_member_added"
    assert event.user == "CORP\\temp_user"
    assert event.extra["group"] == "Administrators"


def test_windows_json_lines(tmp_path):
    lines = [
        {"TimeCreated": "2026-12-20T02:00:00Z", "Id": 4625, "EventData": {"TargetUserName": "a"}},
        {"TimeCreated": "2026-12-20T02:01:00Z", "Id": 4624, "EventData": {"TargetUserName": "a"}},
    ]
    path = tmp_path / "events.jsonl"
    path.write_text("\n".join(json.dumps(line) for line in lines), encoding="utf-8")
    events = parse_file(path, OPTIONS)
    assert [event.action for event in events] == ["logon_failed", "logon_success"]


def test_windows_xml_with_namespace():
    events = parse_file(SAMPLES / "windows_events.xml", OPTIONS)
    assert len(events) == 3
    assert events[0].action == "logon_failed"
    assert events[0].host == "APP01.corp.local"
    assert events[2].action == "account_created"
    assert events[2].timestamp.isoformat() == "2026-12-20T03:14:09.902000+00:00"


def test_xml_entities_are_rejected(tmp_path):
    path = tmp_path / "evil.xml"
    path.write_text(
        '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">]><Events><Event/></Events>',
        encoding="utf-8",
    )
    with pytest.raises(UnsafeInput):
        parse_file(path, OPTIONS)


def test_auth_log_actions():
    events = parse_file(SAMPLES / "auth.log", OPTIONS)
    actions = [event.action for event in events]
    assert actions.count("ssh_login_failed") == 6
    assert "ssh_login_success" in actions
    assert "sudo_command" in actions
    assert "user_created" in actions
    assert "cron_modified" in actions

    sudo = next(event for event in events if event.action == "sudo_command")
    assert sudo.user == "deploy"
    assert sudo.command == "/bin/bash"
    assert sudo.extra["target_user"] == "root"


def test_syslog_lines_are_kept_as_events():
    events = parse_file(SAMPLES / "syslog.log", OPTIONS)
    assert len(events) == 10
    assert {event.host for event in events} == {"web01", "db01"}
    assert all(event.action == "log" for event in events)


def test_csv_events():
    events = parse_file(SAMPLES / "generic_events.csv", OPTIONS)
    assert len(events) == 5
    assert events[0].action == "process_start"
    assert events[0].path == "C:\\Users\\ahmed.ali\\AppData\\Local\\Temp\\update.exe"
    assert events[3].action == "logon_success"


def test_csv_with_unusual_header_names(tmp_path):
    path = tmp_path / "custom.csv"
    path.write_text(
        "Time,Hostname,Account,Remote IP,Activity,Image\n"
        "2026-12-20T05:00:00Z,srv1,svc,198.51.100.4,process_start,/tmp/tool\n",
        encoding="utf-8",
    )
    event = parse_file(path, OPTIONS)[0]
    assert event.host == "srv1"
    assert event.user == "svc"
    assert event.source_ip == "198.51.100.4"
    assert event.action == "process_start"


@pytest.mark.parametrize(
    "name,parser_name",
    [
        ("windows_events.json", "windows_json"),
        ("windows_events.xml", "windows_xml"),
        ("auth.log", "auth_log"),
        ("syslog.log", "syslog"),
        ("generic_events.csv", "csv_events"),
    ],
)
def test_detect_parser(name, parser_name):
    assert detect_parser(SAMPLES / name).__name__.split(".")[-1] == parser_name


def test_directory_parse_returns_files_and_sorted_events():
    events, files = parse_path(SAMPLES, OPTIONS)
    assert len(files) == 5
    assert len(events) == 53
    stamps = [event.timestamp for event in events if event.timestamp]
    assert stamps == sorted(stamps)


def test_oversized_file_is_refused(tmp_path):
    path = tmp_path / "big.log"
    path.write_text("x" * 2048, encoding="utf-8")
    with pytest.raises(UnsafeInput):
        parse_file(path, ParseOptions(max_file_mb=0))


def test_missing_file_is_refused(tmp_path):
    with pytest.raises(UnsafeInput):
        parse_file(tmp_path / "nope.log", OPTIONS)


def test_xml_doctype_after_a_long_comment_is_rejected(tmp_path):
    padding = "<!-- " + ("x" * 200000) + " -->"
    path = tmp_path / "late.xml"
    path.write_text(
        '<?xml version="1.0"?>' + padding + '<!DOCTYPE lolz [<!ENTITY lol "lol">]><Events><Event/></Events>',
        encoding="utf-8",
    )
    with pytest.raises(UnsafeInput):
        parse_file(path, OPTIONS)


def test_plain_xml_without_declarations_is_accepted(tmp_path):
    path = tmp_path / "plain.xml"
    path.write_text(
        '<?xml version="1.0"?><!-- exported --><Events><Event><System><EventID>4625</EventID>'
        "<TimeCreated SystemTime=\"2026-12-20T02:00:00Z\"/><Computer>H1</Computer></System></Event></Events>",
        encoding="utf-8",
    )
    events = parse_file(path, OPTIONS)
    assert len(events) == 1
    assert events[0].action == "logon_failed"
