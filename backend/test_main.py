"""Check the backend. Run from the trapnet folder: python backend/test_main.py"""
from fastapi.testclient import TestClient

from main import app

client = TestClient(app)

everything = client.get("/events")
assert everything.status_code == 200
assert len(everything.json()) == 18

one_session = client.get("/sessions/S-0003/events")
assert one_session.status_code == 200
assert len(one_session.json()) == 9
assert {event["session_id"] for event in one_session.json()} == {"S-0003"}

assert client.get("/sessions/S-9999/events").status_code == 404

assert client.get("/hosts").json()["172.16.10.10"] == "web01"

print("OK: the backend works")
