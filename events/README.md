# TrapNet event format, version 1.0 (draft for team agreement)

An **event** is a record of one thing that happened, such as a failed login. Each sensor writes logs in its own style. TrapNet converts them all to this one format, so the backend, risk engine and dashboard need to understand only one shape.

| File | What it is |
| --- | --- |
| `event.schema.json` | The rules: which fields exist and which values are allowed |
| `sample_events.json` | 18 invented events to build and test with |
| `check_events.py` | Checks the samples against the rules |

## Fields

Every event has all 14 fields. `null` means "nothing to put here".

| Field | Meaning | Example |
| --- | --- | --- |
| `schema_version` | Version of this format | `1.0` |
| `event_id` | Unique ID, so a repeated event can be skipped | `E-0014` |
| `timestamp` | When it happened, in UTC (Cairo winter time minus 2 hours) | `2026-12-28T10:09:01Z` |
| `session_id` | The attack it belongs to. `null` until the correlation service fills it in | `S-0003` |
| `sensor` | The tool that recorded it | `cowrie` |
| `host` | The machine where it happened | `db01` |
| `user` | The account used | `svc_backup` |
| `src_ip` | The address it came from. `null` if local | `172.16.10.10` |
| `action` | The kind of action, from a fixed list | `login_failed` |
| `detail` | The exact command, file or request | `mysqldump customers` |
| `attack_technique` | MITRE ATT&CK technique ID, or `untagged` | `T1005` |
| `tactic` | The attacker's goal | `Collection` |
| `honeytoken_id` | Which bait was touched | `tk-8f21` |
| `agent_id` | Caldera's agent, if it did the action | `kqzvbn` |

**Treat `detail` as untrusted.** An attacker may have typed it. The dashboard must show it as plain text and never run it.

## The three sample sessions

| Session | Story | Events |
| --- | --- | --- |
| `S-0001` | Normal activity from the user simulator | 3 |
| `S-0002` | An attacker guesses an SSH password on the decoy | 6 |
| `S-0003` | An attacker goes from `web01` to `db01` to `bkp01` and takes two baits | 9 |

Machine names and addresses follow the planned NileMed network in the project guideline. The first small lab uses other names, such as `decoy01`; the format is the same.

## Decisions to confirm

1. **`timestamp`, not `ts`.** Our documents use both names.
2. **No `risk_score` in an event.** A score belongs to a whole session, so it travels in the `risk.scored` message. The guideline's example shows it inside an event.
3. **`session_id` may be `null` at first.** Sensors cannot know the session; correlation adds it later.

## Check the samples

```bash
pip install jsonschema
python check_events.py
```

Expected: `OK: 18 events match the format`

## Changing the format

Other people's code depends on it. Tell the team first, then change the schema, samples and this page together, and raise `schema_version`.
