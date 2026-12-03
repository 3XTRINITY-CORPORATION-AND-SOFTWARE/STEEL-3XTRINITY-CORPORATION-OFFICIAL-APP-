/**
 * Track Trio motor — pure parameter math for spine, dirt/clear, energy match, takt-lock,
 * EQ curve, rhyme-lock, stereo MX, gyrator air, preshape sat, 5-gen mirror and dither.
 * No audio nodes, no stores, no network: callers (rack.ts) push the numbers into the desk/steel engines.
 */
import { EQ_HZ, EQ_MAX, EQ_MIN } from "../../desk/eq.ts";
import type { Genre } from "../types.ts";

export const clamp = (n: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, n));
const r2 = (n: number) => Math.round(n * 100) / 100;

/* ---------- THEORY-SPINE ---------- */

export interface MotorSpine {
  genre: Genre;
  bpm: number;
  beatsPerBar: number;
  pulse: string;
  takt: string;
  dirt: number;
  clear: number;
  chroma: "bright" | "dark";
}

export function spine(opts: {
  genre: Genre;
  bpm: number;
  dirtBias: number;
  bankDirt?: number;
  bankClear?: number;
}): MotorSpine {
  const bias = clamp(opts.dirtBias, 0, 1);
  const boom = opts.genre === "rap" || opts.genre === "trap";
  const dirt = clamp((opts.bankDirt ?? 0.5) * (0.5 + bias * 0.5), 0, 1);
  const clear = clamp((opts.bankClear ?? 0.55) * (1.2 - bias * 0.4), 0, 1);
  const bpm = clamp(Math.round(opts.bpm), 60, 200);
  return {
    genre: opts.genre,
    bpm,
    beatsPerBar: 4,
    pulse: `${bpm} BPM · ${boom ? "4/4 boom-trap" : "4/4 floor"}`,
    takt: boom ? "stress 1+3, 808 on 1" : "kick every quarter",
    dirt: r2(dirt),
    clear: r2(clear),
    chroma: clear >= dirt ? "bright" : "dark",
  };
}

/* ---------- DIRT-COL / CLEAR-COL ---------- */

export interface DirtClear {
  drive: number; // 0..1 → desk.drive
  mudCutDb: number; // ≤ 0 at 250 Hz
  harshCutDb: number; // ≤ 0 at 4 kHz
}

/** Clear cuts before dirt boosts: cuts are always ≤ 0 dB. */
export function dirtClear(dirt: number, clear: number): DirtClear {
  const d = clamp(dirt, 0, 1);
  const c = clamp(clear, 0, 1);
  return {
    drive: r2(clamp(d * 0.85, 0, 1)),
    mudCutDb: r2(-c * 4),
    harshCutDb: r2(-c * 2.5 - d * 1.5),
  };
}

/* ---------- ENERGY-MATCH ---------- */

export function energyMatch(
  intensity: number,
  targetCrestDb = 9,
): { glue: number; crestDb: number } {
  const i = clamp(intensity, 0, 10) / 10;
  return {
    glue: r2(clamp(0.25 + i * 0.7, 0, 1)),
    crestDb: r2(clamp(targetCrestDb + 4 - i * 8, 4, 16)),
  };
}

/* ---------- TAKT-LOCK ---------- */

export interface TaktHandoff {
  bpm: number;
  beatsPerBar: number;
  beatSec: number;
  barSec: number;
  step16: number;
  /** 1-based bar number the transport should land on. */
  bar: number;
  autoTakt: boolean;
}

export function taktLock(
  bpm: number,
  opts: { beatsPerBar?: number; bar?: number; on?: boolean } = {},
): TaktHandoff {
  const b = clamp(Math.round(bpm), 60, 200);
  const beatsPerBar = clamp(Math.round(opts.beatsPerBar ?? 4), 1, 16);
  const beatSec = 60 / b;
  return {
    bpm: b,
    beatsPerBar,
    beatSec,
    barSec: beatSec * beatsPerBar,
    step16: beatSec / 4,
    bar: Math.max(1, Math.round(opts.bar ?? 1)),
    autoTakt: opts.on ?? true,
  };
}

/** Next bar line at or after time t (seconds). */
export function nextBarAt(h: TaktHandoff, t: number): number {
  return Math.max(0, Math.ceil(Math.max(0, t) / h.barSec - 1e-9)) * h.barSec;
}

/** Snap a time onto the 1/16 grid of the handoff. */
export function snap16(h: TaktHandoff, t: number): number {
  return Math.round(Math.max(0, t) / h.step16) * h.step16;
}

/* ---------- GYRATOR-AIR / PRESHAPE-SAT / STEREO-MX / MI44OR-5GEM / WHISP3RER ---------- */

export function gyratorAir(intensity: number, on = true): { shelfHz: number; shelfDb: number } {
  const i = clamp(intensity, 0, 10);
  return { shelfHz: 10000, shelfDb: on ? r2(clamp(i * 0.6, 0, 6)) : 0 };
}

export function preshapeSat(
  intensity: number,
  on = true,
): { harshHz: number; harshCutDb: number; satDrive: number } {
  const i = clamp(intensity, 0, 10);
  return { harshHz: 3500, harshCutDb: on ? r2(-i * 0.35) : 0, satDrive: r2(clamp(i / 12, 0, 1)) };
}

export type StereoMode = "EQUAL" | "MODERN";

export function stereoMx(
  intensity: number,
  mode?: StereoMode,
): { mode: StereoMode; width: number; mid: number; side: number } {
  const w = clamp(intensity, 0, 10) / 10;
  const m: StereoMode = mode ?? (w > 0.55 ? "MODERN" : "EQUAL");
  // equal-power M/S: mid² + side² = 1
  const angle = (m === "MODERN" ? w : w * 0.7) * (Math.PI / 4);
  return { mode: m, width: r2(w), mid: r2(Math.cos(angle)), side: r2(Math.sin(angle)) };
}

/** Five generations: fundamental keep / even body / odd edge / rounded HF / mid stability. */
export function mirror5gem(intensity: number): number[] {
  const i = clamp(intensity, 0, 10) / 10;
  return [1, r2(0.15 + i * 0.35), r2(0.08 + i * 0.22), r2(1 - i * 0.3), r2(0.6 + i * 0.3)];
}

export function whisp3rer(bitDepth = 24): { ditherLsb: number; bitDepth: number } {
  return { ditherLsb: 1, bitDepth: bitDepth === 16 || bitDepth === 32 ? bitDepth : 24 };
}

/* ---------- EQUALIZER curve ---------- */

export interface EqInputs {
  mudCutDb: number;
  harshCutDb: number;
  airDb: number;
  presenceDb?: number;
  lowTiltDb?: number;
}

/** Ten-band desk curve (EQ_HZ order). Shape: low tilt, mud scoop @250, presence @2k, harsh cut @4k, rising air shelf. */
export function eqCurve(p: EqInputs): number[] {
  const tilt = p.lowTiltDb ?? 1.5;
  const presence = p.presenceDb ?? 1;
  const g = EQ_HZ.map((hz) => {
    let db = 0;
    if (hz <= 62) db += tilt;
    if (hz === 125) db += tilt * 0.4;
    if (hz === 250) db += p.mudCutDb;
    if (hz === 500) db += p.mudCutDb * 0.35;
    if (hz === 2000) db += presence;
    if (hz === 4000) db += p.harshCutDb;
    if (hz === 8000) db += p.airDb * 0.6;
    if (hz === 16000) db += p.airDb;
    return r2(clamp(db, EQ_MIN, EQ_MAX));
  });
  return g;
}

/* ---------- RHYME-LOCK (offline) ---------- */

export interface RhymeLock {
  lines: string[];
  scheme: string;
  barsPerLine: number;
  verbatim: true;
}

function tail(line: string): string {
  const words = line
    .toLowerCase()
    .replace(/[^\p{L}\s]/gu, " ")
    .trim()
    .split(/\s+/);
  const w = words[words.length - 1] ?? "";
  const m = w.match(/[aeiouyõäöüаеёиоуыэюя][^aeiouyõäöüаеёиоуыэюя]*$/u);
  return m ? m[0] : w.slice(-2);
}

/** Seed stays locked verbatim; we only label the scheme and set bars per line from takt. */
export function rhymeLock(seed: string, takt: TaktHandoff): RhymeLock {
  const lines = seed
    .split("\n")
    .map((l) => l.trimEnd())
    .filter((l) => l.trim().length > 0);
  const tags: string[] = [];
  const letters = new Map<string, string>();
  for (const l of lines) {
    const t = tail(l);
    if (!letters.has(t)) letters.set(t, String.fromCharCode(65 + (letters.size % 26)));
    tags.push(letters.get(t) as string);
  }
  return { lines, scheme: tags.join(""), barsPerLine: takt.bpm >= 120 ? 2 : 1, verbatim: true };
}
