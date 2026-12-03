# Track Trio motor (`src/lib/studio/motor`)

The **single** STEEL music motor: theory-mirror backend + ten stable extras + the wave-413 closed-loop unique-variant system.

```
addable-bus → theory-mirror → rhyme-lock → equalizer → ip-api-lookup
```

| File           | What                                                                                                                                             |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `extras.ts`    | Frozen registry of the 10 extras. Single source of `EXTRA_IDS` (`../theory.ts` re-exports it).                                                   |
| `bus.ts`       | Frozen bus order, `GEO_DOOR = "ip-api-lookup"`, `MOTOR_PORTS = []` (no hidden port).                                                             |
| `dsp.ts`       | Pure math: spine, dirt/clear, energy match, takt-lock handoff, EQ curve, rhyme-lock, stereo MX, gyrator air, preshape sat, 5-gen mirror, dither. |
| `variants.ts`  | Closed loop: seeded PRNG → energy score → feedback correction → dedupe gate. Deterministic.                                                      |
| `geo.ts`       | Motor side of the one geo door. No network here; live lookup is injected, offline fallback always answers.                                       |
| `engine.ts`    | `runMotor()` runs the bus; `deskPatch()` maps a render to desk-bridge fields.                                                                    |
| `use-motor.ts` | Minimal React hook for the demo (reads `useRack`, never `useStudio`).                                                                            |
| `demo.ts`      | Offline CLI demo.                                                                                                                                |

Integration (outside this folder): `../rack.ts` → `runTrackTrioMotor()` (THEORY_EMIT / EQ_WRITE / GEO_LOOKUP in the night chain),
`../rack-store.ts` (`motor`, `motorVariant`, `motorBase`), `../../steel/midi.ts` (CC 20–29 → the ten extras).

Rules: no 11th extra, no second motor, no second geo door, no ports, no runtime skill. Extra ids never change.

```
node --experimental-strip-types --test src/lib/studio/motor/motor.test.ts
node --experimental-strip-types src/lib/studio/motor/demo.ts "my seed" hardstyle 150
```
