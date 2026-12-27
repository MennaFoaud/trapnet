"""Check sample_events.json against event.schema.json. Needs: pip install jsonschema"""
import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

here = Path(__file__).parent
schema = json.loads((here / "event.schema.json").read_text(encoding="utf-8"))
events = json.loads((here / "sample_events.json").read_text(encoding="utf-8"))

validator = Draft202012Validator(schema)
problems = []
seen = set()

for number, event in enumerate(events, start=1):
    for error in validator.iter_errors(event):
        field = ".".join(map(str, error.path)) or "whole event"
        problems.append(f"Event {number}, {field}: {error.message}")
    event_id = event.get("event_id") if isinstance(event, dict) else None
    if event_id in seen:
        problems.append(f"Event {number}: event_id {event_id} is used twice")
    seen.add(event_id)

if problems:
    print("\n".join(problems))
    sys.exit(1)
print(f"OK: {len(events)} events match the format")
