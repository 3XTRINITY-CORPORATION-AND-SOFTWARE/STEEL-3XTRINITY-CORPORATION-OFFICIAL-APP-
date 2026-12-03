/** Minimal demo hook for the Track Trio motor. Reads useRack only (never useStudio). No UI. */
import { useCallback } from "react";
import { runTrackTrioMotor } from "../rack";
import { useRack } from "../rack-store";

export function useTrackTrioMotor() {
  const result = useRack((s) => s.motor);
  const variant = useRack((s) => s.motorVariant);
  const run = useCallback((v?: number) => runTrackTrioMotor({ variant: v }), []);
  const next = useCallback(
    () => runTrackTrioMotor({ variant: (useRack.getState().motorVariant + 1) % 8 }),
    [],
  );
  return { result, variant, run, next };
}
