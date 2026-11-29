/**
 * Closed-loop unique-variant system (wave 413).
 * generate → score → feedback-correct → dedupe gate → accept. Deterministic for a given seed.
 */
import { EXTRA_IDS, type ExtraId } from "./extras.ts";

export type Intensities = Record<ExtraId, number>;

export interface Variant {
  index: number;
  seed: string;
  attempt: number;
  fingerprint: string;
  intensities: Intensities;
  energy: number;
  corrected: boolean;
}

export interface VariantRun {
  variants: Variant[];
  attempts: number;
  rejectedDupes: number;
  corrected: number;
}

/** FNV-1a 32-bit. */
export function hash32(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

/** mulberry32 PRNG. */
export function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const STEP = 0.5;
const q = (n: number) => Math.round(Math.max(0, Math.min(10, n)) / STEP) * STEP;

export function fingerprint(x: Intensities): string {
  return EXTRA_IDS.map((id) => q(x[id]).toFixed(1)).join("|");
}

/** Energy score of a variant: what ENERGY-MATCH/DIRT-COL/MI44OR push vs what CLEAR-COL/PRESHAPE pull. */
export function energyOf(x: Intensities): number {
  const push =
    x["ENERGY-MATCH"] * 0.35 + x["DIRT-COL"] * 0.25 + x["MI44OR-5GEM"] * 0.2 + x["STEREO-MX"] * 0.1;
  const pull = x["CLEAR-COL"] * 0.15 + x["PRESHAPE-SAT"] * 0.1;
  return Math.round((push - pull * 0.5) * 100) / 100;
}

export interface VariantOpts {
  seed: string;
  n: number;
  base?: Partial<Intensities>;
  /** ±spread around base per extra (0..10 scale). */
  spread?: number;
  /** Closed-loop energy window. Variants outside get corrected toward target. */
  energyWindow?: [number, number];
  maxAttempts?: number;
  /** Extras that may not move (e.g. THEORY-SPINE, TAKT-LOCK stay at base). */
  pinned?: readonly ExtraId[];
}

export const DEFAULT_BASE: Intensities = {
  "MI44OR-5GEM": 6.5,
  WHISP3RER: 4,
  "DIRT-COL": 3,
  "CLEAR-COL": 5.5,
  "THEORY-SPINE": 8,
  "ENERGY-MATCH": 6.5,
  "TAKT-LOCK": 8,
  "GYRATOR-AIR": 3.5,
  "PRESHAPE-SAT": 6.5,
  "STEREO-MX": 6,
};

export function generateVariants(opts: VariantOpts): VariantRun {
  const n = Math.max(0, Math.floor(opts.n));
  const base: Intensities = { ...DEFAULT_BASE, ...(opts.base ?? {}) } as Intensities;
  const spread = opts.spread ?? 2.5;
  const [lo, hi] = opts.energyWindow ?? [3, 6];
  const target = (lo + hi) / 2;
  const maxAttempts = opts.maxAttempts ?? Math.max(50, n * 40);
  const pinned = new Set<ExtraId>(opts.pinned ?? ["THEORY-SPINE", "TAKT-LOCK"]);
  const seen = new Set<string>();
  const out: Variant[] = [];
  let attempts = 0;
  let rejectedDupes = 0;
  let corrected = 0;

  while (out.length < n) {
    if (attempts >= maxAttempts) {
      throw new Error(
        `variant space exhausted: ${out.length}/${n} unique after ${attempts} attempts`,
      );
    }
    const r = rng(hash32(`${opts.seed}#${attempts}`));
    attempts += 1;
    const x = {} as Intensities;
    for (const id of EXTRA_IDS) {
      x[id] = pinned.has(id) ? q(base[id]) : q(base[id] + (r() * 2 - 1) * spread);
    }
    // closed loop: feed the energy error back into the movable push extras until inside the window
    let wasCorrected = false;
    for (let pass = 0; pass < 8; pass++) {
      const e = energyOf(x);
      if (e >= lo && e <= hi) break;
      const err = target - e;
      for (const id of ["ENERGY-MATCH", "DIRT-COL", "MI44OR-5GEM"] as const) {
        if (!pinned.has(id)) x[id] = q(x[id] + err * 0.8);
      }
      wasCorrected = true;
    }
    const energy = energyOf(x);
    if (energy < lo || energy > hi) continue; // loop could not close → reject
    const fp = fingerprint(x);
    if (seen.has(fp)) {
      rejectedDupes += 1;
      continue; // dedupe gate
    }
    seen.add(fp);
    if (wasCorrected) corrected += 1;
    out.push({
      index: out.length,
      seed: opts.seed,
      attempt: attempts - 1,
      fingerprint: fp,
      intensities: x,
      energy,
      corrected: wasCorrected,
    });
  }
  return { variants: out, attempts, rejectedDupes, corrected };
}
