// AiROUND relay (Cloudflare Worker)
//  /v2/(callsign|reg|hex)/<id>   ADS-B lookup with CORS, parallel sources, short cache
//  /tts?v=<voice>&t=<text>       online neural voice (Microsoft Edge read-aloud service), mp3
// Sec-MS-GEC (v2) token generator, port of the reference implementation (verified against it)
const M = 0xFFFFFFFFn;
const SHA_INIT = [0x6A09E667,0xBB67AE85,0x3C6EF372,0xA54FF53A,0x510E527F,0x9B05688C,0x1F83D9AB,0x5BE0CD19];
const SHA_STATE = [0xFD9FBEA2,0x91243CE7,0xBE499094,0xCD2E1E0A,0x6C006F49,0x04BD35AB,0xFEB0A7E4,0x03EFFBD2];
const SHA_SCHED = [0xEB24BF9E,0x1558691F,0xA0C09EE2,0x0CFA32BA,0xA622EE8C,0xD1DD9491,0xC0DD25A0,0xF9E70AB6,0xF0C31573,0x7058CE4E,0x7188E606,0x00E5AB33,0xD258B060,0x72766564];
const RC = [0x428A2F98,0x71374491,0xB5C0FBCF,0xE9B5DBA5,0x3956C25B,0x59F111F1,0x923F82A4,0xAB1C5ED5,0xD807AA98,0x12835B01,0x243185BE,0x550C7DC3,0x72BE5D74,0x80DEB1FE,0x9BDC06A7,0xC19BF174,0xE49B69C1,0xEFBE4786,0x0FC19DC6,0x240CA1CC,0x2DE92C6F,0x4A7484AA,0x5CB0A9DC,0x76F988DA,0x983E5152,0xA831C66D,0xB00327C8,0xBF597FC7,0xC6E00BF3,0xD5A79147,0x06CA6351,0x14292967,0x27B70A85,0x2E1B2138,0x4D2C6DFC,0x53380D13,0x650A7354,0x766A0ABB,0x81C2C92E,0x92722C85,0xA2BFE8A1,0xA81A664B,0xC24B8B70,0xC76C51A3,0xD192E819,0xD6990624,0xF40E3585,0x106AA070,0x19A4C116,0x1E376C08,0x2748774C,0x34B0BCB5,0x391C0CB3,0x4ED8AA4A,0x5B9CCA4F,0x682E6FF3,0x748F82EE,0x78A5636F,0x84C87814,0x8CC70208,0x90BEFFFA,0xA4506CEB,0xBEF9A3F7,0xC67178F2];
const ADJ = 0xC9DC06A7;
const BC = RC.slice(); BC[14] = ADJ;
const S0ADJ_ = 0x059C0B80, S1ADJ_ = 0x000B92C0;
const CS = [[0xE82E91B1,0xB32700D0],[0x44DE24C6,0x88DFF51D],[0x3BEB65BC,0x29514038],[0xC89C5933,0xB328CBDF],[0x8D1EC211,0xD405B4D5],[0x314EF5D5,0x26E55F3C],[0xE92491B1,0x607801C6],[0xF0A5B9D5,0x82B2C1FB],[0x06064CF3,0xFA51A3DA],[0xDA79FA60,0x207CC464],[0xBED20560,0x3C3C74F3],[0x89F9C9F8,0xD2D14B61],[0x35FA38C6,0xBB04A2C1],[0xCB49E3C6,0xC5626167]];
const CS_F = 0x82893933n, CS_A0 = 0xF2F90B1An, CS_A1 = 0x0B1A0000n;
const rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
const sg0 = v => (((v >>> 7) ^ (v << 25) ^ (v >>> 18) ^ (v << 14) ^ (v >>> 3)) >>> 0);
const sg1 = v => (((v >>> 17) ^ (v << 15) ^ (v >>> 19) ^ (v << 13) ^ (v >>> 10)) >>> 0);
function expand(w, first) {
  for (let i = first; i < 64; i++) w.push((sg1(w[i - 2]) + w[i - 7] + sg0(w[i - 15]) + w[i - 16]) % 4294967296);
}
function rounds(state, w, first) {
  let [a, b, c, d, e, f, g, h] = state; const K = first === 14 ? BC : RC;
  for (let i = first; i < 64; i++) {
    const S1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0, ch = (g ^ (e & (f ^ g))) >>> 0;
    const t1 = (h + S1 + ch + K[i] + w[i]) % 4294967296;
    const S0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0, mj = ((a & b) | (c & (a | b))) >>> 0;
    const t2 = (S0 + mj) % 4294967296;
    h = g; g = f; f = e; e = (d + t1) % 4294967296; d = c; c = b; b = a; a = (t1 + t2) % 4294967296;
  }
  return [a, b, c, d, e, f, g, h];
}
function shaInit(d7) {
  const w = new Array(14).fill(0);
  w.push((d7[0] << 16 | d7[1] << 8 | d7[2]) >>> 0);
  w.push(((d7[3] << 24) | (d7[4] << 16) | (d7[5] << 8) | d7[6]) >>> 0);
  for (let i = 16; i < 30; i++) {
    let v = SHA_SCHED[i - 16];
    if (i - 2 >= 14) v += (i === 16) ? (sg1(w[i - 2]) ^ S1ADJ_) >>> 0 : sg1(w[i - 2]);
    if (i - 7 >= 14) v += w[i - 7];
    if (i - 15 >= 14) v += (i === 29) ? (sg0(w[i - 15]) ^ S0ADJ_) >>> 0 : sg0(w[i - 15]);
    w.push(v % 4294967296);
  }
  w.push((((sg1(w[28]) + w[23] + sg0(w[15]) + w[14] + ADJ - RC[14]) % 4294967296) + 4294967296) % 4294967296);
  expand(w, 31);
  const wk = rounds(SHA_STATE, w, 14);
  return SHA_INIT.map((x, i) => (x + wk[i]) % 4294967296);
}
function shaDigest(data) {
  const len = 57 + data.length, rest = data.slice(7), padN = (((55 - len) % 64) + 64) % 64;
  const p = new Uint8Array(rest.length + 1 + padN + 8); p.set(rest); p[rest.length] = 0x80;
  const bits = BigInt(len) * 8n; for (let i = 0; i < 8; i++) p[p.length - 1 - i] = Number((bits >> BigInt(8 * i)) & 0xFFn);
  let st = shaInit(data.slice(0, 7));
  for (let o = 0; o < p.length; o += 64) {
    const w = []; for (let i = 0; i < 16; i++) w.push(((p[o + 4 * i] << 24) | (p[o + 4 * i + 1] << 16) | (p[o + 4 * i + 2] << 8) | p[o + 4 * i + 3]) >>> 0);
    expand(w, 16); const wk = rounds(st, w, 0); st = st.map((x, i) => (x + wk[i]) % 4294967296);
  }
  const out = new Uint8Array(32); st.forEach((x, i) => { out[4 * i] = x >>> 24; out[4 * i + 1] = (x >>> 16) & 255; out[4 * i + 2] = (x >>> 8) & 255; out[4 * i + 3] = x & 255 });
  return out;
}
const rol16 = x => ((x << 16n) | (x >> 16n)) & M;
function cs64(data, digest) {
  const le = (arr, o) => BigInt(arr[o] | arr[o + 1] << 8 | arr[o + 2] << 16 | arr[o + 3] << 24) & M;
  let ka = le(digest, 0) | 1n, kb = le(digest, 4) | 1n;
  const fac = [(ka * CS_F) & M, (kb * CS_F) & M];
  const terms = CS.map((c, i) => (BigInt(c[0]) * fac[i % 2]) & M), offs = CS.map(c => BigInt(c[1]));
  const pre = new Uint8Array(data.length + 1); pre.set(data, 1);
  const padn = (4 - pre.length % 4) % 4, pd = new Uint8Array(pre.length + padn); pd.set(pre);
  const words = []; for (let i = 0; i < pd.length; i += 4) words.push(le(pd, i)); if (words.length % 2) words.push(0n);
  words.forEach((word, i) => {
    let term = word * (i % 2 === 0 ? ka : kb), off = rol16(word) * (i % 2 === 0 ? 0xEF0569FBn : 0xC31713DBn);
    if (i === 0) { term += CS_A0 * fac[0]; off += CS_A1 }
    terms.push(term & M); offs.push(off & M);
  });
  let swapAcc = 0n, swapLast = 0n, state = 0n, acc = 0n;
  for (let i = 0; i < terms.length; i += 2) {
    const x = terms[i], y = terms[i + 1];
    let t = rol16((offs[i] + x) & M), q = (t * 0x76F50F34n) & M;
    swapAcc += (rol16(q) * 0xC3EFEA97n + q) & M;
    t = rol16((offs[i + 1] + y) & M); q = (t * 0x1881CE3Cn) & M;
    swapLast = (rol16(q) * 0x35BD1EC9n + q) & M;
    swapAcc = (swapAcc + swapLast) & M;
    state = (state * ka + x) & M;
    state = (rol16(state) * 0xCF98B111n) & M; state = (rol16(state) * 0x87085B9Fn) & M;
    state = (rol16(state) * 0x12CEB96Dn) & M; state = (rol16(state) * 0x257E1D83n) & M;
    acc += state;
    t = (state * kb + y) & M; t = (rol16(t) * 0xA27416F5n) & M; t = (rol16(t) * 0xD38396FFn) & M;
    state = (rol16((rol16(t) * 0x7C932B89n) & M) * 0xBFA49F69n) & M;
    acc = (acc + state) & M;
  }
  return [swapLast ^ state, swapAcc ^ acc];
}
const hex = b => Array.from(b, x => x.toString(16).padStart(2, "0")).join("").toUpperCase();
const TRUSTED_CLIENT_TOKEN = "6A5AA1D4EAFF4E9FB37E23D68491D6F4";
function secMsGec(unixSeconds) {
  let ticks = BigInt(Math.floor(unixSeconds)) + 11644473600n; ticks -= ticks % 300n; ticks *= 10000000n;
  const data = new TextEncoder().encode(ticks.toString() + TRUSTED_CLIENT_TOKEN);
  const dg = shaDigest(data), [a, b] = cs64(data, dg);
  const le4 = v => { const o = []; for (let i = 0; i < 4; i++) o.push(Number((v >> BigInt(8 * i)) & 0xFFn)); return o };
  return hex(le4(a).concat(le4(b))) + "-" + hex(dg);
}

const CORS = { "access-control-allow-origin": "*", "access-control-allow-methods": "GET", "access-control-expose-headers": "x-tts-error" };
const CHROME = "143.0.3650.75";
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0";
const xml = s => s.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" }[c]));
const stamp = () => new Date().toUTCString().replace(/^(\w+), (\d+) (\w+) (\d+) (.*) GMT$/, "$1 $3 $2 $4 $5 GMT+0000 (Coordinated Universal Time)");
function rnd(n) { const a = new Uint8Array(n); crypto.getRandomValues(a); return Array.from(a, b => b.toString(16).padStart(2, "0")).join(""); }

async function edgeTts(text, voice) {
  const url = "https://speech.platform.bing.com/consumer/speech/synthesize/readaloud/edge/v1?TrustedClientToken=" + TRUSTED_CLIENT_TOKEN +
    "&ConnectionId=" + rnd(16) + "&Sec-MS-GEC=" + secMsGec(Date.now() / 1000) + "&Sec-MS-GEC-Version=2-" + CHROME;
  const resp = await fetch(url, { headers: {
    Upgrade: "websocket", Pragma: "no-cache", "Cache-Control": "no-cache",
    Origin: "chrome-extension://jdiccldimpdaibmpdkjnbmckianbfold", "User-Agent": UA,
    "Accept-Language": "en-US,en;q=0.9", Cookie: "muid=" + rnd(16).toUpperCase() + ";" } });
  const ws = resp.webSocket;
  if (!ws) throw new Error("connect " + resp.status);
  ws.accept();
  const lang = voice.slice(0, 5);
  return await new Promise((resolve, reject) => {
    const parts = []; let done = false;
    const finish = (err) => { if (done) return; done = true; clearTimeout(to); try { ws.close(); } catch (e) {}
      if (err) return reject(err);
      let n = 0; parts.forEach(p => n += p.length); const out = new Uint8Array(n); let o = 0; parts.forEach(p => { out.set(p, o); o += p.length; });
      n ? resolve(out) : reject(new Error("no audio")); };
    const to = setTimeout(() => finish(new Error("timeout")), 15000);
    ws.addEventListener("message", ev => {
      if (typeof ev.data === "string") { if (ev.data.indexOf("Path:turn.end") >= 0) finish(); return; }
      const b = new Uint8Array(ev.data), hl = (b[0] << 8) | b[1];
      if (new TextDecoder().decode(b.slice(2, 2 + hl)).indexOf("Path:audio") >= 0 && b.length > 2 + hl) parts.push(b.slice(2 + hl));
    });
    ws.addEventListener("error", () => finish(new Error("ws error")));
    ws.addEventListener("close", () => finish());
    ws.send("X-Timestamp:" + stamp() + "\r\nContent-Type:application/json; charset=utf-8\r\nPath:speech.config\r\n\r\n" +
      '{"context":{"synthesis":{"audio":{"metadataoptions":{"sentenceBoundaryEnabled":"false","wordBoundaryEnabled":"false"},"outputFormat":"audio-24khz-48kbitrate-mono-mp3"}}}}\r\n');
    ws.send("X-RequestId:" + rnd(16) + "\r\nContent-Type:application/ssml+xml\r\nX-Timestamp:" + stamp() + "Z\r\nPath:ssml\r\n\r\n" +
      "<speak version='1.0' xmlns='http://www.w3.org/2001/10/synthesis' xml:lang='" + lang + "'><voice name='" + voice + "'><prosody pitch='+0Hz' rate='+0%' volume='+0%'>" + xml(text) + "</prosody></voice></speak>");
  });
}

export default {
  async fetch(req, env, ctx) {
    const u = new URL(req.url), cors = { ...CORS, "cache-control": "public, max-age=5" };
    if (req.method === "OPTIONS") return new Response(null, { headers: CORS });
    const cache = caches.default, key = new Request(req.url);
    if (u.pathname === "/tts") {
      const voice = u.searchParams.get("v") || "", text = (u.searchParams.get("t") || "").trim();
      if (!/^[a-z]{2}-[A-Z]{2}-[A-Za-z]+Neural$/.test(voice) || !text || text.length > 600) return new Response("bad request", { status: 400, headers: CORS });
      const hit = await cache.match(key);
      if (hit) return new Response(hit.body, { headers: { ...CORS, "content-type": "audio/mpeg", "cache-control": "public, max-age=86400" } });
      try {
        const audio = await edgeTts(text, voice);
        const h = { "content-type": "audio/mpeg", "cache-control": "public, max-age=86400" };
        ctx.waitUntil(cache.put(key, new Response(audio, { headers: h })));
        return new Response(audio, { headers: { ...CORS, ...h } });
      } catch (e) { return new Response("tts error: " + e.message, { status: 502, headers: { ...CORS, "x-tts-error": String(e.message).slice(0, 120) } }); }
    }
    const m = u.pathname.match(/^\/v2\/(callsign|reg|hex)\/([A-Za-z0-9\-]{2,12})$/);
    if (!m) return new Response("bad request", { status: 400, headers: cors });
    const hit = await cache.match(key);
    if (hit) return new Response(hit.body, { headers: { ...cors, "content-type": "application/json" } });
    const bases = ["https://api.adsb.lol/v2", "https://opendata.adsb.fi/api/v2", "https://api.adsb.one/v2"], log = [];
    const one = async (b, tries) => {
      for (let i = 0; i < tries; i++) {
        try {
          const r = await fetch(b + "/" + m[1] + "/" + m[2], { headers: { "user-agent": "AiROUND/1.0 (+https://github.com/k0nk3y/AiROUND)", accept: "application/json" } });
          if (r.ok) return await r.text();
          log.push(new URL(b).host + ": HTTP " + r.status);
        } catch (e) { log.push(new URL(b).host + ": " + e.message); }
        if (i < tries - 1) await new Promise(r => setTimeout(r, 300));
      }
      throw new Error("fail");
    };
    try {
      const body = await Promise.any(bases.map((b, i) => one(b, i === 0 ? 3 : 1)));
      ctx.waitUntil(cache.put(key, new Response(body, { headers: { "cache-control": "public, max-age=5", "content-type": "application/json" } })));
      return new Response(body, { headers: { ...cors, "content-type": "application/json" } });
    } catch (e) { return new Response("upstream error\n" + log.join("\n"), { status: 502, headers: cors }); }
  }
};
