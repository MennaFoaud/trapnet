# TrapNet

Graduation project: a fake company network (NileMed) that records attackers and adapts its bait to them.

| Folder | Contents |
| --- | --- |
| `events/` | The common event format, sample events and the machine address list |
| `backend/` | Sends the events to the dashboard (Python, FastAPI) |
| `dashboard/` | The page the team looks at (React) |

## Run it on Windows

First time only, in this folder:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
npm.cmd --prefix dashboard install
```

Then use two PowerShell windows, both in this folder:

```powershell
.\.venv\Scripts\python.exe -m fastapi dev backend\main.py
npm.cmd --prefix dashboard run dev
```

Open http://localhost:5173

**Never commit** passwords, API keys, tokens or WireGuard `.conf` files. If one is committed by mistake, tell the team and replace that key: deleting the file does not remove it from the history.
