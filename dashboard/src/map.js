// Turn one session's events into circles (machines) and arrows (moves).
// hosts says which machine owns an address, such as {"172.16.10.10": "web01"}.
export function buildMap(events, hosts) {
  const machines = new Map();
  const moves = new Map();
  const inOrder = [...events].sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));

  for (const event of inOrder) {
    const target = machines.get(event.host) ?? { name: event.host, outside: false, bait: false };
    if (event.honeytoken_id) target.bait = true;
    machines.set(event.host, target);

    if (!event.src_ip) continue;
    const from = hosts[event.src_ip] ?? event.src_ip;
    if (from === event.host) continue;
    if (!machines.has(from)) {
      machines.set(from, { name: from, outside: !(event.src_ip in hosts), bait: false });
    }
    const key = `${from}>${event.host}`;
    if (!moves.has(key)) {
      moves.set(key, { step: moves.size + 1, from, to: event.host, time: event.timestamp });
    }
  }
  return { machines: [...machines.values()], moves: [...moves.values()] };
}
