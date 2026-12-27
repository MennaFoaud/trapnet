"""TrapNet backend, first version: gives the sample events to the dashboard."""
import json
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

PROJECT = Path(__file__).parent.parent
EVENTS_FILE = PROJECT / "events" / "sample_events.json"
DASHBOARD_FILE = PROJECT / "dashboard" / "index.html"

app = FastAPI(title="TrapNet backend")


def load_events():
    # shortcut: reads a sample file each time, replace with OpenSearch when the lab sends real events
    return json.loads(EVENTS_FILE.read_text(encoding="utf-8"))


@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse(DASHBOARD_FILE)


@app.get("/events")
def all_events():
    return load_events()


@app.get("/sessions/{session_id}/events")
def session_events(session_id: str):
    found = [event for event in load_events() if event["session_id"] == session_id]
    if not found:
        raise HTTPException(status_code=404, detail="Session not found")
    return found
