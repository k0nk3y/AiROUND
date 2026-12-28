// Cloudflare Worker: ADS-B relay for AiROUND (adds CORS headers, retries, short cache)
export default {
  async fetch(req, env, ctx) {
    const cors = { "access-control-allow-origin": "*", "access-control-allow-methods": "GET", "cache-control": "public, max-age=5" };
    if (req.method === "OPTIONS") return new Response(null, { headers: cors });
    const m = new URL(req.url).pathname.match(/^\/v2\/(callsign|reg|hex)\/([A-Za-z0-9\-]{2,12})$/);
    if (!m) return new Response("bad request", { status: 400, headers: cors });
    const cache = caches.default, key = new Request(req.url);
    const hit = await cache.match(key);
    if (hit) return new Response(hit.body, { headers: { ...cors, "content-type": "application/json" } });
    // adsb.lol first (retried: 429 is usually short-lived on shared addresses), then the others
    const tries = ["https://api.adsb.lol/v2", "https://api.adsb.lol/v2", "https://api.adsb.lol/v2",
      "https://opendata.adsb.fi/api/v2", "https://api.adsb.one/v2", "https://api.airplanes.live/v2"];
    const log = [];
    for (let i = 0; i < tries.length; i++) {
      const b = tries[i];
      try {
        const r = await fetch(b + "/" + m[1] + "/" + m[2], { headers: { "user-agent": "AiROUND/1.0 (+https://github.com/k0nk3y/AiROUND)", "accept": "application/json" } });
        if (r.ok) {
          const body = await r.text();
          ctx.waitUntil(cache.put(key, new Response(body, { headers: { "cache-control": "public, max-age=5", "content-type": "application/json" } })));
          return new Response(body, { headers: { ...cors, "content-type": "application/json" } });
        }
        log.push(new URL(b).host + ": HTTP " + r.status);
      } catch (e) { log.push(new URL(b).host + ": " + e.message); }
      if (i < 2) await new Promise(r => setTimeout(r, 700));
    }
    return new Response("upstream error\n" + log.join("\n"), { status: 502, headers: cors });
  }
};
