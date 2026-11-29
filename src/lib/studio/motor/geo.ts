/**
 * Motor side of the single geo door (`ip-api-lookup`). This file makes NO network call.
 * The live lookup is injected (rack.ts passes `lookupHost` from ../geo.ts — the only ip-api caller).
 * When live is missing, fails, throws or times out, the offline fallback answers with the same field mask.
 */

export interface GeoAnswer {
  ok: true;
  offline: boolean;
  line: string;
  isp: string;
  tz: string;
  reason?: string;
}

export type LiveGeo = (
  query: string,
) => Promise<{ ok: true; line: string; isp: string; tz: string } | { ok: false; error: string }>;

export function offlineGeo(reason: string, tz?: string): GeoAnswer {
  let zone = tz ?? "";
  if (!zone) {
    try {
      zone = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
    } catch {
      zone = "UTC";
    }
  }
  return { ok: true, offline: true, line: `offline · ${zone}`, isp: "", tz: zone, reason };
}

export async function geoDoor(query: string, live?: LiveGeo, timeoutMs = 8000): Promise<GeoAnswer> {
  if (!live) return offlineGeo("no live door");
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const res = await Promise.race([
      live(query),
      new Promise<{ ok: false; error: string }>((resolve) => {
        timer = setTimeout(() => resolve({ ok: false, error: "timeout" }), timeoutMs);
      }),
    ]);
    if (res.ok) return { ok: true, offline: false, line: res.line, isp: res.isp, tz: res.tz };
    return offlineGeo(res.error);
  } catch (err) {
    return offlineGeo(err instanceof Error ? err.message : "throw");
  } finally {
    if (timer) clearTimeout(timer);
  }
}
