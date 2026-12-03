/**
 * Track Trio motor — THE single STEEL music motor.
 * Bus: addable-bus → theory-mirror → rhyme-lock → equalizer → ip-api-lookup.
 * Pure + async: no stores, no audio nodes. rack.ts applies the result to useRack / useDesk / steel transport.
 */
import { GEO_DOOR, MOTOR_BUS, MOTOR_ID, type BusStage } from "./bus.ts";
import {
  dirtClear,
  energyMatch,
  eqCurve,
  gyratorAir,
  mirror5gem,
  preshapeSat,
  rhymeLock,
  spine,
  stereoMx,
  taktLock,
  whisp3rer,
  type DirtClear,
  type MotorSpine,
  type RhymeLock,
  type StereoMode,
  type TaktHandoff,
} from "./dsp.ts";
import { EXTRA_REGISTRY, assertExtras, type ExtraId } from "./extras.ts";
import { geoDoor, type GeoAnswer, type LiveGeo } from "./geo.ts";
import { generateVariants, type Intensities, type Variant } from "./variants.ts";
import type { Genre } from "../types.ts";

export interface MotorExtraRow {
  id: ExtraId;
  action: string;
  on: boolean;
  intensity: number;
  why: string;
}

export interface MotorInput {
  genre: Genre;
  bpm: number;
  seed: string;
  /** Lyrics for rhyme-lock (kept verbatim). */
  lyrics?: string;
  dirtBias?: number;
  bankDirt?: number;
  bankClear?: number;
  /** Which unique variant to render (index into the closed-loop run). */
  variant?: number;
  /** How many unique variants the closed loop must produce. */
  variants?: number;
  base?: Partial<Intensities>;
  stereoMode?: StereoMode;
  bar?: number;
  /** Named facts on the addable-bus (ids only). */
  busObjects?: readonly string[];
  geoQuery?: string;
  /** Injected live geo (rack.ts → ../geo.ts lookupHost). Omit for offline. */
  liveGeo?: LiveGeo;
  /** Skip the geo stage entirely (still traced, answered offline). */
  offline?: boolean;
}

export interface MotorResult {
  motor: typeof MOTOR_ID;
  trace: BusStage[];
  bus: { objects: number };
  spine: MotorSpine;
  variant: Variant;
  variantCount: number;
  extras: MotorExtraRow[];
  dirtClear: DirtClear;
  energy: { glue: number; crestDb: number };
  takt: TaktHandoff;
  rhyme: RhymeLock;
  eq: number[];
  stereo: ReturnType<typeof stereoMx>;
  air: ReturnType<typeof gyratorAir>;
  sat: ReturnType<typeof preshapeSat>;
  gem: number[];
  dither: ReturnType<typeof whisp3rer>;
  geo: GeoAnswer;
}

export async function runMotor(input: MotorInput): Promise<MotorResult> {
  assertExtras();
  const trace: BusStage[] = [];

  // 1. addable-bus — collect named facts; never extras.
  trace.push(MOTOR_BUS[0]);
  const objects = (input.busObjects ?? []).filter(
    (id) => !EXTRA_REGISTRY.some((e) => e.id === id),
  ).length;

  // 2. theory-mirror — spine + closed-loop unique variant + ten extras.
  trace.push(MOTOR_BUS[1]);
  const sp = spine({
    genre: input.genre,
    bpm: input.bpm,
    dirtBias: input.dirtBias ?? 0.45,
    bankDirt: input.bankDirt,
    bankClear: input.bankClear,
  });
  const count = Math.max(1, input.variants ?? 8);
  const pick = Math.max(0, Math.min(count - 1, input.variant ?? 0));
  const base: Partial<Intensities> = {
    "DIRT-COL": sp.dirt * 10,
    "CLEAR-COL": Math.max(5, sp.clear * 10),
    ...(input.base ?? {}),
  };
  const run = generateVariants({ seed: `${input.seed}|${input.genre}|${sp.bpm}`, n: count, base });
  const v = run.variants[pick];
  const x = v.intensities;
  const dc = dirtClear((x["DIRT-COL"] / 10 + sp.dirt) / 2, (x["CLEAR-COL"] / 10 + sp.clear) / 2);
  const en = energyMatch(x["ENERGY-MATCH"]);
  const gem = mirror5gem(x["MI44OR-5GEM"]);
  const extras: MotorExtraRow[] = EXTRA_REGISTRY.map((s) => ({
    id: s.id,
    action: s.role,
    on: s.id === "DIRT-COL" ? x[s.id] > 1.2 : true,
    intensity: x[s.id],
    why: `${MOTOR_ID} v${v.index} · ${s.door}`,
  }));

  // 3. rhyme-lock — takt handoff + verbatim seed scheme.
  trace.push(MOTOR_BUS[2]);
  const takt = taktLock(sp.bpm, { beatsPerBar: sp.beatsPerBar, bar: input.bar, on: true });
  const rhyme = rhymeLock(input.lyrics ?? "", takt);

  // 4. equalizer — curve, stereo matrix, air, preshape, dither.
  trace.push(MOTOR_BUS[3]);
  const air = gyratorAir(x["GYRATOR-AIR"]);
  const sat = preshapeSat(x["PRESHAPE-SAT"]);
  const eq = eqCurve({
    mudCutDb: dc.mudCutDb,
    harshCutDb: dc.harshCutDb + sat.harshCutDb * 0.5,
    airDb: air.shelfDb,
    presenceDb: sp.chroma === "bright" ? 1.5 : 0.5,
  });
  const stereo = stereoMx(x["STEREO-MX"], input.stereoMode);
  const dither = whisp3rer(24);

  // 5. ip-api-lookup — the single geo door. Never blocks processing; offline fallback always answers.
  trace.push(GEO_DOOR);
  const geo = await geoDoor(input.geoQuery ?? "", input.offline ? undefined : input.liveGeo);

  return {
    motor: MOTOR_ID,
    trace,
    bus: { objects },
    spine: sp,
    variant: v,
    variantCount: run.variants.length,
    extras,
    dirtClear: dc,
    energy: en,
    takt,
    rhyme,
    eq,
    stereo,
    air,
    sat,
    gem,
    dither,
    geo,
  };
}

/** Map a motor result onto desk-bridge fields (useDesk). Pure so tests can check the handoff. */
export function deskPatch(r: MotorResult) {
  const x = r.variant.intensities;
  return {
    bpm: r.takt.bpm,
    autoTakt: r.takt.autoTakt,
    kare: Math.min(1, Math.max(0.15, x["MI44OR-5GEM"] / 10)),
    drive: r.dirtClear.drive,
    glue: r.energy.glue,
    width: r.stereo.width,
    eq: r.eq.slice(),
    applyMix: true,
  };
}
