// Cloudflare Worker: ADS-B relay for AiROUND (adds CORS headers, tries several free sources)
export default {
  async fetch(req) {
    const cors = { "access-control-allow-origin": "*", "access-control-allow-methods": "GET", "cache-control": "public, max-age=5" };
    if (req.method === "OPTIONS") return new Response(null, { headers: cors });
    const m = new URL(req.url).pathname.match(/^\/v2\/(callsign|reg|hex)\/([A-Za-z0-9\-]{2,12})$/);
    if (!m) return new Response("bad request", { status: 400, headers: cors });
    const bases = ["https://api.adsb.lol/v2", "https://opendata.adsb.fi/api/v2", "https://api.adsb.one/v2", "https://api.airplanes.live/v2"];
    for (const b of bases) {
      try {
        const r = await fetch(b + "/" + m[1] + "/" + m[2], { headers: { "user-agent": "AiROUND" } });
        if (r.ok) return new Response(r.body, { headers: { ...cors, "content-type": "application/json" } });
      } catch (e) {}
    }
    return new Response("upstream error", { status: 502, headers: cors });
  }
};
