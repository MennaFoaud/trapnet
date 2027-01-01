"""Convert findings copied from Wazuh 5 (one JSON file each) to the TrapNet event format.

    python events/convert.py events/wazuh_samples/linux.json events/wazuh_samples/windows.json

Good events are printed as a JSON list. A bad file gives one REJECTED line, and the others
still run. Exit code 0 means every file was converted, 1 means at least one was rejected.
Needs: pip install jsonschema
"""
import json
import sys
from ipaddress import ip_address
from pathlib import Path

from jsonschema import Draft202012Validator

SCHEMA = json.loads((Path(__file__).parent / "event.schema.json").read_text(encoding="utf-8"))

# Wazuh's event.action -> our action. Add a line only after seeing the value in a real event.
ACTIONS = {
    "authentication-failure": "login_failed",  # Linux and Windows
}

# Wazuh can list several tactics without saying which technique each belongs to.
# This gives the right one for our first technique. Add a line for each new technique.
TACTICS = {
    "T1110": "Credential Access",
}


class BadEvent(Exception):
    """The message names the field, never its value, because an attacker may have typed it."""


def get(data, path):
    """get(data, "source.ip") returns data["source"]["ip"], or None if any part is missing."""
    for key in path.split("."):
        data = data.get(key) if isinstance(data, dict) else None
    return data


def first(value):
    """Wazuh stores MITRE names and IDs as lists. We keep the first one."""
    return value[0] if isinstance(value, list) and value else None


def is_local(address):
    """True for 127.0.0.1 and ::1, which mean "this same machine"."""
    try:
        return ip_address(address).is_loopback
    except ValueError:
        return False


def convert(document):
    source = get(document, "_source")
    if not isinstance(source, dict):
        raise BadEvent("this is not a Wazuh finding (no _source)")
    wazuh_action = get(source, "event.action")
    if not isinstance(wazuh_action, str) or wazuh_action not in ACTIONS:
        raise BadEvent("event.action is missing or not in our ACTIONS list yet")

    host = get(source, "wazuh.agent.name")
    technique = (first(get(source, "wazuh.rule.mitre.subtechnique.id"))
                 or first(get(source, "wazuh.rule.mitre.technique.id")))
    tactics = get(source, "wazuh.rule.mitre.tactic.name")
    if isinstance(tactics, list) and len(tactics) > 1:
        tactics = [TACTICS.get(technique)] if isinstance(technique, str) else None
    address = get(source, "source.ip")
    event = {
        "schema_version": "1.0",
        "event_id": get(source, "wazuh.event.id"),
        # event.start is when it happened. @timestamp is when Wazuh received it.
        "timestamp": get(source, "event.start") or get(source, "@timestamp"),
        "session_id": None,  # the correlation service fills this in later
        # shortcut: always "wazuh", set "sysmon" once we have seen a real Sysmon event
        "sensor": "wazuh",
        "host": host.lower() if isinstance(host, str) else None,
        # On Windows, user.name is who was already logged in. The account tried is user.target.
        "user": get(source, "user.target.name") or get(source, "user.name"),
        "src_ip": None if isinstance(address, str) and is_local(address) else address,
        "action": ACTIONS[wazuh_action],
        "detail": get(source, "message") or get(source, "event.original"),
        "attack_technique": technique or "untagged",
        "tactic": first(tactics) if technique else None,
        "honeytoken_id": None,
        "agent_id": None,  # Caldera's agent, not Wazuh's agent number
    }
    wrong = sorted({str(e.path[0]) for e in Draft202012Validator(SCHEMA).iter_errors(event)})
    if wrong:
        raise BadEvent("missing or wrong value for: " + ", ".join(wrong))
    return event


def main(paths):
    if not paths:
        print("Usage: python events/convert.py FILE.json [FILE.json ...]", file=sys.stderr)
        return 1
    events = []
    for path in map(Path, paths):
        try:
            events.append(convert(json.loads(path.read_text(encoding="utf-8-sig"))))
        except BadEvent as error:
            print(f"REJECTED  {path.name}  {error}", file=sys.stderr)
        except OSError:
            print(f"REJECTED  {path.name}  file cannot be opened", file=sys.stderr)
        except (ValueError, RecursionError):
            print(f"REJECTED  {path.name}  file is not complete, valid JSON", file=sys.stderr)
    print(json.dumps(events, indent=2))
    return 0 if len(events) == len(paths) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
