/**
 * Offline demo of the Track Trio motor (no network, no audio device).
 *   node --experimental-strip-types src/lib/studio/motor/demo.ts [seed] [genre] [bpm]
 */
import { EQ_HZ, labelHz } from "../../desk/eq.ts";
import type { Genre } from "../types.ts";
import { deskPatch, runMotor } from "./engine.ts";
import { generateVariants } from "./variants.ts";

const [seed = "DEMXNS & ANGELS", genre = "hardstyle", bpm = "150"] = process.argv.slice(2);
const lyrics =
  "In the sky, no ones watching us\nin the sky, no ones waiting\nthe angels, will fall down\nthe angels will fall";

const run = generateVariants({ seed, n: 8 });
console.log(
  `closed loop: ${run.variants.length} unique / ${run.attempts} attempts · dupes rejected ${run.rejectedDupes} · corrected ${run.corrected}`,
);
for (const v of run.variants)
  console.log(`  v${v.index}  E=${v.energy.toFixed(2)}  ${v.fingerprint}`);

const r = await runMotor({
  genre: genre as Genre,
  bpm: Number(bpm),
  seed,
  lyrics,
  variant: 2,
  offline: true,
});
console.log(`\nbus: ${r.trace.join(" → ")}`);
console.log(
  `spine: ${r.spine.pulse} · ${r.spine.takt} · dirt ${r.spine.dirt} / clear ${r.spine.clear}`,
);
console.log(
  `takt-lock: ${r.takt.bpm} BPM · bar ${r.takt.barSec.toFixed(3)}s · 1/16 ${r.takt.step16.toFixed(3)}s`,
);
console.log(`rhyme-lock: scheme ${r.rhyme.scheme} · ${r.rhyme.barsPerLine} bar/line · verbatim`);
console.log(`eq: ${EQ_HZ.map((hz, i) => `${labelHz(hz)}:${r.eq[i]}`).join("  ")}`);
console.log(
  `stereo ${r.stereo.mode} w=${r.stereo.width} · air +${r.air.shelfDb}dB@10k · preshape ${r.sat.harshCutDb}dB@3.5k`,
);
console.log(`geo: ${r.geo.line} (offline=${r.geo.offline})`);
console.log(`extras: ${r.extras.map((e) => `${e.id}=${e.intensity}`).join("  ")}`);
console.log(`desk patch: ${JSON.stringify(deskPatch(r))}`);
