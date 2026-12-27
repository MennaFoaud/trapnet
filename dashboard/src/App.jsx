import { useEffect, useMemo, useState } from "react";
import AttackMap from "./AttackMap.jsx";
import { buildMap } from "./map.js";

async function get(address) {
  const answer = await fetch(address);
  if (!answer.ok) throw new Error(`The backend answered ${answer.status}`);
  return answer.json();
}

const time = timestamp => timestamp.replace("T", " ").replace("Z", "");

export default function App() {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [session, setSession] = useState("");
  const [machine, setMachine] = useState("");

  useEffect(() => {
    Promise.all([get("/events"), get("/hosts")])
      .then(([events, hosts]) => {
        setData({ events, hosts });
        setSession(events.findLast(event => event.session_id)?.session_id ?? "");
      })
      .catch(problem => setError(problem.message));
  }, []);

  const events = useMemo(
    () => data?.events.filter(event => event.session_id === session) ?? [],
    [data, session],
  );
  const map = useMemo(() => buildMap(events, data?.hosts ?? {}), [events, data]);

  if (error) return <p role="alert">Could not load events. Is the backend running? {error}</p>;
  if (!data) return <p>Loading events…</p>;
  if (!session) return <p>No sessions yet.</p>;

  const sessions = [...new Set(data.events.map(event => event.session_id).filter(Boolean))].sort();
  // An outside address has no events of its own, so show what came from it.
  const shown = machine
    ? events.filter(event => event.host === machine || event.src_ip === machine)
    : events;

  return (
    <>
      <h1>TrapNet dashboard</h1>
      <div className="filters">
        <label>Session{" "}
          <select value={session} onChange={e => { setSession(e.target.value); setMachine(""); }}>
            {sessions.map(id => <option key={id}>{id}</option>)}
          </select>
        </label>
        <label>Machine{" "}
          <select value={machine} onChange={e => setMachine(e.target.value)}>
            <option value="">All machines</option>
            {map.machines.map(m => <option key={m.name}>{m.name}</option>)}
          </select>
        </label>
      </div>

      <h2>Attack map</h2>
      <AttackMap map={map} machine={machine} onMachine={setMachine} />
      <p className="key">
        <span className="outside">◆ Outside address</span>
        <span className="inside">● Machine</span>
        <span className="bait">■ Machine where bait was used</span>
      </p>
      <ol>
        {map.moves.map(move => (
          <li key={move.step}>{move.from} → {move.to} at {time(move.time)} UTC</li>
        ))}
      </ol>

      <h2>Events</h2>
      <p role="status">{shown.length} {shown.length === 1 ? "event" : "events"}{machine && ` for ${machine}`}</p>
      <div className="scroll">
        <table>
          <thead>
            <tr>
              <th scope="col">Time (UTC)</th>
              <th scope="col">Machine</th>
              <th scope="col">User</th>
              <th scope="col">Action</th>
              <th scope="col">Detail</th>
            </tr>
          </thead>
          <tbody>
            {shown.map(event => (
              <tr key={event.event_id} className={event.honeytoken_id ? "bait-row" : undefined}>
                <td>{time(event.timestamp)}</td>
                <td>{event.host}</td>
                <td>{event.user ?? "–"}</td>
                <td>{event.action.replaceAll("_", " ")}</td>
                <td>{event.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
