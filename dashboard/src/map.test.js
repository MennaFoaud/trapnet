import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { buildMap } from "./map.js";

const read = name => JSON.parse(readFileSync(new URL(`../../events/${name}`, import.meta.url)));
const events = read("sample_events.json");
const hosts = read("hosts.json");
const session = id => events.filter(event => event.session_id === id);
const path = map => map.moves.map(move => `${move.step} ${move.from}>${move.to}`);

test("S-0003 goes from outside to web01, db01 and bkp01", () => {
  const map = buildMap(session("S-0003").reverse(), hosts);
  assert.deepEqual(path(map), ["1 203.0.113.7>web01", "2 web01>db01", "3 db01>bkp01"]);
  assert.deepEqual(map.machines.filter(m => m.bait).map(m => m.name), ["db01", "bkp01"]);
  assert.deepEqual(map.machines.filter(m => m.outside).map(m => m.name), ["203.0.113.7"]);
});

test("repeated actions between two machines make one arrow", () => {
  assert.deepEqual(path(buildMap(session("S-0002"), hosts)), ["1 203.0.113.25>ssh01"]);
});

test("normal activity has no outside address", () => {
  const map = buildMap(session("S-0001"), hosts);
  assert.deepEqual(path(map), ["1 ws-fin01>fs01"]);
  assert.ok(map.machines.every(machine => !machine.outside));
});
