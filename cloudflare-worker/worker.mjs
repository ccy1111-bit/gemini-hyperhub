const TRYCF_RE = /^https:\/\/[a-z0-9-]{3,120}\.trycloudflare\.com$/i;
const LOOP_RE = /^http:\/\/127\.0\.0\.1:\d{2,5}$/;
const HOP = new Set(["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "host"]);
const CHUNK_BYTES = 522240;
let kvCache = { origin: "", ts: 0, at: 0 };

const okOrigin = (u, env) => Boolean(u && typeof u === "string" && (TRYCF_RE.test(u) || (env?.ALLOW_LOOPBACK_TEST === "1" && LOOP_RE.test(u))));
const jResp = (st, o, h = {}) => new Response(JSON.stringify(o), { status: st, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...h } });
const u8ToB64 = (u8) => { if (!u8?.length) return ""; let b = ""; for (let i = 0; i < u8.length; i += 0x4000) b += String.fromCharCode(...u8.subarray(i, i + 0x4000)); return btoa(b); };
const b64ToU8 = (b64) => { if (!b64) return new Uint8Array(0); const bin = atob(b64), out = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out; };

async function verifySig(secret, msg, hex) {
  if (!secret || typeof hex !== "string" || !/^[0-9a-f]{64}$/i.test(hex)) return false;
  const enc = new TextEncoder(), key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const sig = new Uint8Array(32); for (let i = 0; i < 32; i++) sig[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return crypto.subtle.verify("HMAC", key, sig, enc.encode(msg));
}

async function resolveOrigin(env, bypassMem = false) {
  const cands = [];
  if (okOrigin(env?.TARGET_ORIGIN, env)) cands.push({ origin: env.TARGET_ORIGIN.replace(/\/+$/, ""), ts: Number(env.TARGET_TS || 1) });
  const mem = globalThis.__HYPERHUB_RELAY_STATE;
  if (mem && okOrigin(mem.origin, env)) cands.push({ origin: mem.origin, ts: Number(mem.ts || 0) });
  if (env?.HUB_KV?.get) {
    const now = Date.now();
    if (bypassMem || now - kvCache.at > 5000 || !cands.length) {
      try { const v = await env.HUB_KV.get("relay_state", "json"); kvCache = (v && okOrigin(v.origin, env)) ? { origin: v.origin.replace(/\/+$/, ""), ts: Number(v.ts || 0), at: now } : { ...kvCache, at: now }; } catch {}
    }
    if (okOrigin(kvCache.origin, env)) cands.push({ origin: kvCache.origin, ts: kvCache.ts });
  }
  return cands.length ? cands.sort((a, b) => b.ts - a.ts)[0] : { origin: "", ts: 0 };
}

export class HyperHubTunnelDO {
  constructor(state, env) { this.state = state; this.env = env; this.pending = new Map(); this.activeWs = null; }
  _getWs() {
    if (typeof this.state.getWebSockets === "function") {
      const list = this.state.getWebSockets().filter((w) => w && w.readyState !== 2 && w.readyState !== 3);
      if (list.length) return list[list.length - 1];
    }
    return this.activeWs && this.activeWs.readyState !== 2 && this.activeWs.readyState !== 3 ? this.activeWs : null;
  }
  _rejectAllPending(reason) {
    for (const [id, ent] of this.pending.entries()) { clearTimeout(ent.timer); this.pending.delete(id); try { ent.resolve(jResp(503, { ok: false, error: reason || "HyperHub WS tunnel disconnected" }, { "Retry-After": "2" })); } catch {} }
  }
  async fetch(request) {
    const u = new URL(request.url);
    if (u.pathname === "/__hyperhub_ws") {
      if ((request.headers.get("upgrade") || "").toLowerCase() !== "websocket") return jResp(426, { ok: false, error: "WebSocket upgrade required" });
      const sec = String(this.env?.SYNC_SECRET || "").trim();
      if (sec.length < 16) return jResp(500, { ok: false, error: "SYNC_SECRET missing" });
      const ts = Number(u.searchParams.get("ts") || request.headers.get("x-hyperhub-ts") || 0), sig = String(u.searchParams.get("sig") || request.headers.get("x-hyperhub-sig") || "").trim();
      if (!ts || Math.abs(Date.now() - ts) > 300_000) return jResp(401, { ok: false, error: "Timestamp skew > 300s" });
      if (!(await verifySig(sec, `${ts}.ws`, sig))) return jResp(403, { ok: false, error: "Invalid HMAC signature" });
      if (typeof this.state.getWebSockets === "function") for (const old of this.state.getWebSockets()) { try { old.close(1000, "replaced"); } catch {} }
      if (this.activeWs) { try { this.activeWs.close(1000, "replaced"); } catch {} }
      const [client, server] = Object.values(new WebSocketPair());
      if (typeof this.state.acceptWebSocket === "function") this.state.acceptWebSocket(server);
      else { server.accept(); server.addEventListener("message", (ev) => this.webSocketMessage(server, ev.data)); server.addEventListener("close", () => this.webSocketClose(server)); server.addEventListener("error", () => this.webSocketError(server)); }
      this.activeWs = server;
      return new Response(null, { status: 101, webSocket: client });
    }
    if (u.pathname === "/__hyperhub_status" && request.method === "GET") {
      const ws = this._getWs(), cur = await resolveOrigin(this.env, false);
      return jResp(200, { ok: true, relay: "gemini-hyperhub-worker", version: "4.0.0", mode: ws ? "ws-direct" : (cur.origin ? "trycloudflare-fallback" : "disconnected"), connected: Boolean(ws || cur.origin), wsConnected: Boolean(ws), updatedAt: cur.ts || null });
    }
    const ws = this._getWs();
    if (!ws) return jResp(503, { ok: false, error: "HyperHub WS tunnel not connected" }, { "Retry-After": "2" });
    const hasBody = request.method !== "GET" && request.method !== "HEAD", bodyBytes = hasBody ? new Uint8Array(await request.arrayBuffer()) : new Uint8Array(0), hdrs = {};
    for (const [k, v] of request.headers.entries()) { const lk = k.toLowerCase(); if (!HOP.has(lk) && !lk.startsWith("cf-")) hdrs[lk] = v; }
    if (hasBody) hdrs["content-length"] = String(bodyBytes.byteLength);
    hdrs["x-hyperhub-public-host"] = u.host; hdrs["x-forwarded-proto"] = "https";
    const cip = request.headers.get("cf-connecting-ip"); if (cip) hdrs["x-real-client-ip"] = cip;
    const id = crypto.randomUUID();
    return new Promise((resolve) => {
      const timer = setTimeout(() => { if (this.pending.delete(id)) resolve(jResp(504, { ok: false, error: "HyperHub local tunnel response timeout" })); }, 55_000);
      this.pending.set(id, { resolve, timer, status: 200, headers: {}, isHead: request.method === "HEAD", chunks: [] });
      try {
        ws.send(JSON.stringify({ t: "req", id, m: request.method, p: `${u.pathname}${u.search}`, h: hdrs, b: u8ToB64(bodyBytes.subarray(0, Math.min(CHUNK_BYTES, bodyBytes.length))), eof: bodyBytes.length <= CHUNK_BYTES }));
        for (let off = CHUNK_BYTES; off < bodyBytes.length; off += CHUNK_BYTES) {
          const end = Math.min(off + CHUNK_BYTES, bodyBytes.length);
          ws.send(JSON.stringify({ t: "req_c", id, b: u8ToB64(bodyBytes.subarray(off, end)), eof: end >= bodyBytes.length }));
        }
      } catch (err) { clearTimeout(timer); this.pending.delete(id); resolve(jResp(502, { ok: false, error: "Failed to forward request over WS tunnel", detail: String(err?.message || err) })); }
    });
  }
  webSocketMessage(ws, raw) {
    let msg; try { msg = JSON.parse(typeof raw === "string" ? raw : new TextDecoder().decode(raw)); } catch { return; }
    if (!msg || typeof msg !== "object") return;
    if (msg.t === "ping") { try { ws.send(JSON.stringify({ t: "pong", ts: Date.now() })); } catch {} return; }
    const ent = msg.id ? this.pending.get(msg.id) : null; if (!ent) return;
    if (msg.t === "res_err") { clearTimeout(ent.timer); this.pending.delete(msg.id); ent.resolve(jResp(502, { ok: false, error: msg.e || "Local upstream error" })); return; }
    if (msg.t === "res") { ent.status = Number(msg.s) || 200; ent.headers = msg.h || {}; if (msg.isHead) ent.isHead = true; if (msg.b) ent.chunks.push(b64ToU8(msg.b)); }
    else if (msg.t === "res_c") { if (msg.b) ent.chunks.push(b64ToU8(msg.b)); }
    else return;
    if (msg.eof) {
      clearTimeout(ent.timer); this.pending.delete(msg.id);
      const oh = new Headers();
      for (const [k, v] of Object.entries(ent.headers)) { if (!HOP.has(k.toLowerCase()) && v != null) { if (Array.isArray(v)) for (const x of v) oh.append(k, String(x)); else oh.set(k, String(v)); } }
      if ([204, 205, 304].includes(ent.status) || ent.isHead) { ent.resolve(new Response(null, { status: ent.status, headers: oh })); return; }
      let total = 0; for (const c of ent.chunks) total += c.byteLength;
      const body = new Uint8Array(total); let off = 0; for (const c of ent.chunks) { body.set(c, off); off += c.byteLength; }
      ent.resolve(new Response(body, { status: ent.status, headers: oh }));
    }
  }
  webSocketClose(ws) { if (this.activeWs === ws) this.activeWs = null; if (!this._getWs()) this._rejectAllPending("HyperHub WS tunnel closed"); }
  webSocketError(ws) { if (this.activeWs === ws) this.activeWs = null; if (!this._getWs()) this._rejectAllPending("HyperHub WS tunnel error"); }
}

export default {
  async fetch(request, env) {
    const u = new URL(request.url);
    if (u.pathname === "/__hyperhub_sync" && request.method === "POST") {
      const sec = String(env?.SYNC_SECRET || "").trim();
      if (sec.length < 16) return jResp(500, { ok: false, error: "SYNC_SECRET missing" });
      const ts = Number(request.headers.get("x-hyperhub-ts") || 0), sig = String(request.headers.get("x-hyperhub-sig") || "").trim();
      if (!ts || Math.abs(Date.now() - ts) > 300_000) return jResp(401, { ok: false, error: "Timestamp skew > 300s" });
      let b; try { b = await request.json(); } catch { return jResp(400, { ok: false, error: "Bad JSON" }); }
      const orig = String(b?.origin || "").trim().replace(/\/+$/, "");
      if (!okOrigin(orig, env)) return jResp(400, { ok: false, error: "Origin must match https://*.trycloudflare.com" });
      if (!(await verifySig(sec, `${ts}.${orig}`, sig))) return jResp(403, { ok: false, error: "Invalid HMAC signature" });
      const st = { origin: orig, ts }; globalThis.__HYPERHUB_RELAY_STATE = st; kvCache = { ...st, at: Date.now() };
      if (env?.HUB_KV?.put) { try { await env.HUB_KV.put("relay_state", JSON.stringify(st)); } catch {} }
      return jResp(200, { ok: true, synced: true, ts });
    }
    if (u.pathname === "/__hyperhub_ws") return env?.HUB_TUNNEL ? env.HUB_TUNNEL.get(env.HUB_TUNNEL.idFromName("default")).fetch(request) : jResp(501, { ok: false, error: "HUB_TUNNEL binding missing" });
    if (u.pathname === "/__hyperhub_status" && request.method === "GET") {
      if (env?.HUB_TUNNEL) return env.HUB_TUNNEL.get(env.HUB_TUNNEL.idFromName("default")).fetch(request);
      const cur = await resolveOrigin(env, false);
      return jResp(200, { ok: true, relay: "gemini-hyperhub-worker", version: "3.2.0", connected: Boolean(cur.origin), updatedAt: cur.ts || null });
    }
    const hasBody = request.method !== "GET" && request.method !== "HEAD", bodyBuf = hasBody ? await request.arrayBuffer() : null;
    let doResp = null;
    if (env?.HUB_TUNNEL) {
      doResp = await env.HUB_TUNNEL.get(env.HUB_TUNNEL.idFromName("default")).fetch(new Request(request.url, { method: request.method, headers: request.headers, body: hasBody ? bodyBuf : undefined }));
      if (doResp.status !== 503) return doResp;
    }
    const cur = await resolveOrigin(env, false);
    if (!cur.origin) return doResp || jResp(503, { ok: false, error: "HyperHub local tunnel not synced yet." }, { "Retry-After": "3" });
    const fwd = async (orig) => {
      const h = new Headers();
      for (const [k, v] of request.headers.entries()) { const lk = k.toLowerCase(); if (!HOP.has(lk) && !lk.startsWith("cf-")) h.set(k, v); }
      if (hasBody && bodyBuf) h.set("Content-Length", String(bodyBuf.byteLength));
      h.set("X-HyperHub-Public-Host", u.host); h.set("X-Forwarded-Proto", u.protocol.replace(/:$/, ""));
      const cip = request.headers.get("cf-connecting-ip"); if (cip) h.set("X-Real-Client-Ip", cip);
      return fetch(`${orig}${u.pathname}${u.search}`, { method: request.method, headers: h, body: hasBody ? bodyBuf : undefined, redirect: "manual" });
    };
    const wrapOut = (up) => { const oh = new Headers(up.headers); oh.delete("transfer-encoding"); return new Response(up.body, { status: up.status, statusText: up.statusText, headers: oh }); };
    try {
      let up = await fwd(cur.origin);
      if (up.status === 530 || up.status === 502 || up.status === 504) { try { await up.body?.cancel(); } catch {} await new Promise((r) => setTimeout(r, 350)); up = await fwd((await resolveOrigin(env, true)).origin || cur.origin); }
      return wrapOut(up);
    } catch (e) {
      await new Promise((r) => setTimeout(r, 350)); const ref = await resolveOrigin(env, true);
      if (ref.origin) { try { return wrapOut(await fwd(ref.origin)); } catch {} }
      return doResp || jResp(502, { ok: false, error: "Local HyperHub tunnel unreachable", detail: String(e?.message || e) }, { "Retry-After": "3" });
    }
  }
};

