import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { placeOnGrid, type VocalClip } from "../../desk/clips.ts";
import { EQ_HZ, EQ_MAX, EQ_MIN } from "../../desk/eq.ts";
import { GEO_DOOR, MOTOR_BUS, MOTOR_PORTS, assertBusOrder } from "./bus.ts";
import { eqCurve, nextBarAt, snap16, taktLock } from "./dsp.ts";
import { deskPatch, runMotor } from "./engine.ts";
import { EXTRA_IDS, EXTRA_REGISTRY, assertExtras } from "./extras.ts";
import { geoDoor, offlineGeo } from "./geo.ts";
import { fingerprint, generateVariants } from "./variants.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..", "..", "..");
const LOCKED = [
  "MI44OR-5GEM",
  "WHISP3RER",
  "DIRT-COL",
  "CLEAR-COL",
  "THEORY-SPINE",
  "ENERGY-MATCH",
  "TAKT-LOCK",
  "GYRATOR-AIR",
  "PRESHAPE-SAT",
  "STEREO-MX",
];

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (/\.(ts|tsx|mjs|js)$/.test(name)) out.push(p);
  }
  return out;
}

test("exactly 10 extras with stable ids, frozen, no 11th", () => {
  assert.deepEqual([...EXTRA_IDS], LOCKED);
  assert.equal(EXTRA_REGISTRY.length, 10);
  assert.ok(
    Object.isFrozen(EXTRA_IDS) &&
      Object.isFrozen(EXTRA_REGISTRY) &&
      Object.isFrozen(EXTRA_REGISTRY[0]),
  );
  assert.throws(() => (EXTRA_IDS as unknown as string[]).push("ELEVENTH"));
  assert.doesNotThrow(assertExtras);
  EXTRA_REGISTRY.forEach((s, i) => assert.equal(s.id, LOCKED[i]));
});

test("python runtime order and theory.ts agree with the single registry", () => {
  const py = readFileSync(join(ROOT, "scripts", "tracktrio_runtime_order.py"), "utf8");
  const block = py.slice(py.indexOf("EXTRA_IDS = ("), py.indexOf(")", py.indexOf("EXTRA_IDS = (")));
  assert.deepEqual(
    [...block.matchAll(/"([^"]+)"/g)].map((m) => m[1]),
    LOCKED,
  );
  const theory = readFileSync(join(HERE, "..", "theory.ts"), "utf8");
  assert.match(theory, /from "\.\/motor\/extras"/);
  assert.doesNotMatch(theory, /export const EXTRA_IDS\s*=/);
});

test("bus order: addable-bus → theory-mirror → rhyme-lock → equalizer → ip-api-lookup", async () => {
  assert.deepEqual(
    [...MOTOR_BUS],
    ["addable-bus", "theory-mirror", "rhyme-lock", "equalizer", "ip-api-lookup"],
  );
  assert.equal(MOTOR_PORTS.length, 0, "no hidden port");
  const r = await runMotor({ genre: "hardstyle", bpm: 150, seed: "bus", offline: true });
  assert.deepEqual(r.trace, [...MOTOR_BUS]);
  assert.doesNotThrow(() => assertBusOrder(r.trace));
  assert.throws(() => assertBusOrder(["theory-mirror", "addable-bus"]));
  assert.equal(r.extras.length, 10);
  assert.equal(r.motor, "track-trio");
});

test("closed loop: N variants unique, reproducible, inside energy window", () => {
  const a = generateVariants({ seed: "drop-a", n: 32 });
  const b = generateVariants({ seed: "drop-a", n: 32 });
  assert.equal(a.variants.length, 32);
  assert.equal(new Set(a.variants.map((v) => v.fingerprint)).size, 32, "dedupe gate");
  assert.deepEqual(
    a.variants.map((v) => v.fingerprint),
    b.variants.map((v) => v.fingerprint),
    "reproducible",
  );
  for (const v of a.variants) {
    assert.ok(v.energy >= 3 && v.energy <= 6, `energy ${v.energy}`);
    assert.equal(fingerprint(v.intensities), v.fingerprint);
    assert.equal(v.intensities["TAKT-LOCK"], 8, "pinned extra does not move");
    assert.equal(Object.keys(v.intensities).length, 10);
  }
  const c = generateVariants({ seed: "drop-b", n: 32 });
  assert.notDeepEqual(
    c.variants.map((v) => v.fingerprint),
    a.variants.map((v) => v.fingerprint),
  );
});

test("dedupe gate rejects duplicates and fails loud when the space is exhausted", () => {
  const tight = generateVariants({ seed: "x", n: 3, spread: 0.6 });
  assert.equal(new Set(tight.variants.map((v) => v.fingerprint)).size, 3);
  assert.ok(tight.rejectedDupes >= 0);
  assert.throws(
    () => generateVariants({ seed: "x", n: 5, spread: 0, maxAttempts: 40 }),
    /exhausted/,
  );
});

test("takt-lock handoff into desk BPM / bar / clips", async () => {
  const h = taktLock(150, { bar: 3 });
  assert.equal(h.bpm, 150);
  assert.equal(h.beatSec, 0.4);
  assert.ok(Math.abs(h.barSec - 1.6) < 1e-9);
  assert.ok(Math.abs(h.step16 - 0.1) < 1e-9);
  assert.equal(h.bar, 3);
  assert.ok(Math.abs(nextBarAt(h, 1.7) - 3.2) < 1e-9);
  assert.equal(nextBarAt(h, 0), 0);
  assert.ok(Math.abs(snap16(h, 0.26) - 0.3) < 1e-9);
  assert.equal(taktLock(20).bpm, 60);
  assert.equal(taktLock(999).bpm, 200);

  const r = await runMotor({ genre: "rap", bpm: 92.4, seed: "takt", offline: true });
  const patch = deskPatch(r);
  assert.equal(patch.bpm, 92);
  assert.equal(patch.autoTakt, true);
  assert.equal(patch.eq.length, 10);
  const clip: VocalClip = {
    id: "c",
    start: 0,
    end: 1,
    offset: 0.37,
    gain: 1,
    muted: false,
    kind: "main",
    score: 1,
    pitchHz: 0,
    pitchRatio: 1,
  };
  const [placed] = placeOnGrid([clip], patch.bpm);
  const beat = 60 / patch.bpm;
  assert.ok(
    Math.abs(placed.offset / beat - Math.round(placed.offset / beat)) < 1e-9,
    "clip lands on locked beat",
  );
});

test("EQ curve shape: low tilt, mud scoop, harsh cut, rising air, clamped", () => {
  const g = eqCurve({ mudCutDb: -3, harshCutDb: -2.5, airDb: 3, presenceDb: 1.5 });
  assert.equal(g.length, EQ_HZ.length);
  const at = (hz: number) => g[EQ_HZ.indexOf(hz as (typeof EQ_HZ)[number])];
  assert.ok(at(31) > 0 && at(62) > 0, "low tilt");
  assert.ok(at(250) < 0 && at(250) <= at(500), "mud scoop deepest at 250");
  assert.ok(at(2000) > 0, "presence");
  assert.ok(at(4000) < 0, "harsh cut");
  assert.ok(at(16000) >= at(8000) && at(8000) > 0, "air shelf rises");
  assert.equal(at(1000), 0);
  for (const db of eqCurve({ mudCutDb: -40, harshCutDb: -40, airDb: 40, lowTiltDb: 40 }))
    assert.ok(db >= EQ_MIN && db <= EQ_MAX);
});

test("single geo door with offline fallback", async () => {
  assert.equal(GEO_DOOR, "ip-api-lookup");
  const src = walk(join(ROOT, "src"));
  const needle = ["ip-api", "com"].join(".");
  const doors = src.filter(
    (f) => !f.endsWith(".test.ts") && readFileSync(f, "utf8").includes(needle),
  );
  assert.deepEqual(
    doors.map((f) => f.slice(ROOT.length + 1)),
    ["src/lib/studio/geo.ts"],
    "exactly one live geo caller",
  );
  for (const f of walk(HERE)) {
    if (f.endsWith(".test.ts")) continue;
    const body = readFileSync(f, "utf8");
    assert.doesNotMatch(
      body,
      /\bfetch\(|https?:\/\/|WebSocket|createServer|listen\(/,
      `${f} must not open a door or port`,
    );
  }

  const none = await geoDoor("", undefined);
  assert.equal(none.offline, true);
  assert.equal(none.ok, true);
  const fail = await geoDoor("1.1.1.1", async () => ({ ok: false, error: "rate 60s" }));
  assert.deepEqual([fail.offline, fail.reason], [true, "rate 60s"]);
  const thrown = await geoDoor("", async () => {
    throw new Error("boom");
  });
  assert.deepEqual([thrown.offline, thrown.reason], [true, "boom"]);
  const slow = await geoDoor("", () => new Promise(() => {}), 20);
  assert.deepEqual([slow.offline, slow.reason], [true, "timeout"]);
  const live = await geoDoor("", async () => ({
    ok: true,
    line: "Tallinn · EE",
    isp: "Telia",
    tz: "Europe/Tallinn",
  }));
  assert.deepEqual([live.offline, live.line], [false, "Tallinn · EE"]);
  assert.deepEqual(Object.keys(offlineGeo("x", "UTC")).sort(), [
    "isp",
    "line",
    "offline",
    "ok",
    "reason",
    "tz",
  ]);

  let calls = 0;
  const r = await runMotor({
    genre: "techno",
    bpm: 145,
    seed: "geo",
    offline: true,
    liveGeo: async () => (calls++, { ok: false, error: "x" }),
  });
  assert.equal(calls, 0, "offline run never calls the live door");
  assert.equal(r.geo.offline, true);
});

test("manifest keeps one geo addon and no second motor", () => {
  const m = JSON.parse(readFileSync(join(ROOT, "public", "kernel", "manifest.json"), "utf8")) as {
    addons: { id: string; name: string }[];
  };
  assert.equal(m.addons.filter((a) => a.id === "geo").length, 1);
  assert.equal(m.addons.filter((a) => /motor/i.test(a.id + a.name)).length, 0);
  assert.ok(m.addons.some((a) => a.id === "theory" && /10/.test(a.name)));
});

test("same input → same render (deterministic motor)", async () => {
  const input = {
    genre: "hardstyle" as const,
    bpm: 150,
    seed: "demo",
    lyrics: "the angels will fall\nthe angels will fall",
    variant: 3,
    offline: true,
  };
  const a = await runMotor(input);
  const b = await runMotor(input);
  assert.deepEqual({ ...a, geo: null }, { ...b, geo: null });
  assert.equal(a.rhyme.scheme, "AA");
  assert.equal(a.rhyme.lines[0], "the angels will fall");
  assert.equal(a.variant.index, 3);
});
