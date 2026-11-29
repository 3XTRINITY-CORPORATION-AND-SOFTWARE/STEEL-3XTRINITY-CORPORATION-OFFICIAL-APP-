/**
 * Track Trio motor — the ten extras. Frozen. No 11th extra.
 * This is the single source of the ids; `../theory.ts` re-exports EXTRA_IDS from here.
 */

export const EXTRA_IDS = Object.freeze([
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
] as const);

export type ExtraId = (typeof EXTRA_IDS)[number];

export type MotorDoor = "theory-mirror" | "rhyme-lock" | "equalizer";

export interface ExtraSpec {
  readonly id: ExtraId;
  /** Which bus door renders this extra. Extras never own the geo door. */
  readonly door: MotorDoor;
  /** Order inside the theory-mirror pass (0-based, stable). */
  readonly stage: number;
  readonly role: string;
}

function spec(id: ExtraId, door: MotorDoor, stage: number, role: string): ExtraSpec {
  return Object.freeze({ id, door, stage, role });
}

export const EXTRA_REGISTRY: readonly ExtraSpec[] = Object.freeze([
  spec(
    "MI44OR-5GEM",
    "theory-mirror",
    0,
    "Five-generation analog mirror body (keep / even / odd / HF round / mid).",
  ),
  spec("WHISP3RER", "equalizer", 1, "Bit-aware TPDF dither in slack. No format change."),
  spec("DIRT-COL", "theory-mirror", 2, "Saturation topology from the dirt score."),
  spec("CLEAR-COL", "equalizer", 3, "Subtractive mud/harsh cuts before any boost."),
  spec("THEORY-SPINE", "theory-mirror", 4, "Pulse / takt / chroma recipe."),
  spec("ENERGY-MATCH", "theory-mirror", 5, "Crest + transient density aimed at the bank."),
  spec("TAKT-LOCK", "rhyme-lock", 6, "Bar grid handoff to transport, desk BPM and clips."),
  spec("GYRATOR-AIR", "equalizer", 7, "Circuit-like high shelf."),
  spec("PRESHAPE-SAT", "equalizer", 8, "Harsh band out before the saturator."),
  spec("STEREO-MX", "equalizer", 9, "EQUAL / MODERN L/R matrix."),
]);

export function isExtraId(id: string): id is ExtraId {
  return (EXTRA_IDS as readonly string[]).includes(id);
}

/** Throws if anyone mutated the registry into something other than the locked ten. */
export function assertExtras(): void {
  if (EXTRA_IDS.length !== 10) throw new Error("extras must stay 10");
  if (new Set(EXTRA_IDS).size !== 10) throw new Error("extra ids must be unique");
  if (EXTRA_REGISTRY.length !== 10) throw new Error("registry must stay 10");
  EXTRA_REGISTRY.forEach((s, i) => {
    if (s.id !== EXTRA_IDS[i] || s.stage !== i) throw new Error(`registry drift at ${i}`);
  });
}
