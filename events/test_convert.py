"""Run from the main folder: python -m pytest events"""
import json
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).parent
LINUX = HERE / "wazuh_samples" / "linux.json"
WINDOWS = HERE / "wazuh_samples" / "windows.json"


def run(*files):
    result = subprocess.run([sys.executable, HERE / "convert.py", *files],
                            capture_output=True, text=True)
    return result.returncode, json.loads(result.stdout), result.stderr


def test_real_linux_event():
    code, events, errors = run(LINUX)
    assert (code, errors) == (0, "")
    assert events == [{
        "schema_version": "1.0",
        "event_id": "355e6870-c9db-4a57-8e81-a1eb18300718",
        "timestamp": "2026-12-28T19:21:54.000Z",
        "session_id": None,
        "sensor": "wazuh",
        "host": "srv01",
        "user": "fakeuser",
        "src_ip": "192.0.2.254",
        "action": "login_failed",
        "detail": "Failed password for invalid user fakeuser from 192.0.2.254 port 57682 ssh2",
        "attack_technique": "T1110",
        "tactic": "Credential Access",
        "honeytoken_id": None,
        "agent_id": None,
    }]


def test_real_windows_event():
    code, events, errors = run(WINDOWS)
    assert (code, errors) == (0, "")
    assert events == [{
        "schema_version": "1.0",
        "event_id": "6daeb0ae-80c3-449a-be05-366a7cabb8f0",
        "timestamp": "2026-12-30T22:12:02.0236349Z",
        "session_id": None,
        "sensor": "wazuh",
        "host": "dc01",
        "user": "fakeuser",  # not domainadmin, who was only logged in at the time
        "src_ip": None,      # ::1 means the login was tried on dc01 itself
        "action": "login_failed",
        "detail": "An account failed to log on",
        "attack_technique": "T1110",
        "tactic": "Credential Access",  # not Initial Access, which is first in Wazuh's list
        "honeytoken_id": None,
        "agent_id": None,
    }]


def damaged(change, sample=LINUX):
    document = json.loads(sample.read_text(encoding="utf-8"))
    change(document["_source"])
    return json.dumps(document)


@pytest.mark.parametrize("text, reason", [
    (LINUX.read_text(encoding="utf-8")[:900], "not complete, valid JSON"),
    ("", "not complete, valid JSON"),
    ("[]", "no _source"),
    (damaged(lambda s: s["wazuh"].pop("agent")), "host"),
    (damaged(lambda s: s["wazuh"].update(event="SECRET")), "event_id"),
    (damaged(lambda s: s.update(user={"name": ["SECRET"]})), "user"),
    (damaged(lambda s: s["event"].update(start="SECRET")), "timestamp"),
    (damaged(lambda s: s["event"].update(action="SECRET")), "event.action"),
    (damaged(lambda s: s["event"].update(action=["SECRET"])), "event.action"),
    (WINDOWS.read_text(encoding="utf-8")[:900], "not complete, valid JSON"),
    (damaged(lambda s: s["user"].update(target={"name": ["SECRET"]}), WINDOWS), "user"),
    (damaged(lambda s: s["wazuh"]["rule"]["mitre"]["technique"].update(id=[["SECRET"]]), WINDOWS),
     "attack_technique"),
    (damaged(lambda s: s.update(source={"ip": ["SECRET"]}), WINDOWS), "src_ip"),
], ids=["cut-in-half", "empty", "not-a-finding", "no-host", "no-id", "bad-user", "bad-time",
        "unknown-action", "bad-action", "windows-cut", "windows-bad-user",
        "windows-bad-technique", "windows-bad-address"])
def test_damaged_event_is_rejected_and_the_good_one_still_works(tmp_path, text, reason):
    bad = tmp_path / "damaged.json"
    bad.write_text(text, encoding="utf-8")
    code, events, errors = run(bad, LINUX)
    assert code == 1
    assert len(events) == 1
    assert errors.startswith("REJECTED  damaged.json") and len(errors.splitlines()) == 1
    assert reason in errors and "SECRET" not in errors


def test_missing_mitre_and_address(tmp_path):
    def change(source):
        source["wazuh"]["rule"].pop("mitre")
        source.pop("source")
    path = tmp_path / "local.json"
    path.write_text(damaged(change), encoding="utf-8")
    code, [event], _ = run(path)
    assert code == 0
    assert (event["attack_technique"], event["tactic"], event["src_ip"]) == ("untagged", None, None)
