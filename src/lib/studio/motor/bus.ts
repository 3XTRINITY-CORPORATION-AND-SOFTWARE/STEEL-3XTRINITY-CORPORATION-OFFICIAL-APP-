/** Track Trio motor bus. One order, one geo door, no hidden port. */

export const MOTOR_BUS = Object.freeze([
  "addable-bus",
  "theory-mirror",
  "rhyme-lock",
  "equalizer",
  "ip-api-lookup",
] as const);

export type BusStage = (typeof MOTOR_BUS)[number];

/** The only geo door in STEEL. Live side is `src/lib/studio/geo.ts` (server fn). */
export const GEO_DOOR: BusStage = "ip-api-lookup";

/** The motor opens no ports of its own. Audio goes through desk/steel engines; geo through GEO_DOOR. */
export const MOTOR_PORTS: readonly string[] = Object.freeze([]);

export const MOTOR_ID = "track-trio" as const;

export function assertBusOrder(trace: readonly string[]): void {
  const want = MOTOR_BUS.join(">");
  const got = trace.join(">");
  if (got !== want) throw new Error(`bus order drift: ${got} != ${want}`);
}
