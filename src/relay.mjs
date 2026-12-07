import crypto from "node:crypto";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";

const IS_WIN = process.platform === "win32";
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

export const workerRelayHandler = {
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

// Self-contained ES Module string uploaded directly to Cloudflare Workers API (zero external imports)
export function getWorkerRelaySource() {
  const src = fs.readFileSync(new URL(import.meta.url), "utf8");
  return src.slice(src.indexOf("const TRYCF_RE ="), src.indexOf("\n// Self-contained ES Module string")).replace("export const workerRelayHandler =", "export default") + "\n";
}

export const signRelaySync = (sec, ts, orig) => crypto.createHmac("sha256", String(sec)).update(`${ts}.${orig}`, "utf8").digest("hex");
const escCurl = (v) => String(v ?? "").replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\r|\n/g, "");
const LOCAL_AGENT = new http.Agent({ keepAlive: true, maxSockets: 32, keepAliveMsecs: 30_000 });

function curlStdin({ url, method = "GET", headers = {}, bodyBuf = null, proxyUrl = "", tmpDir = os.tmpdir(), timeoutSec = 15 }) {
  return new Promise((resolve, reject) => {
    let bf = "";
    if (bodyBuf?.length) { fs.mkdirSync(tmpDir, { recursive: true }); bf = path.join(tmpDir, `hh_cf_${process.pid}_${Date.now()}_${crypto.randomBytes(3).toString("hex")}.bin`); fs.writeFileSync(bf, bodyBuf, { mode: 0o600 }); }
    const cfg = [`url = "${escCurl(url)}"`, `request = "${escCurl(method)}"`, `max-time = ${Math.max(5, Math.ceil(timeoutSec))}`, "silent", "show-error", 'write-out = "\\n__HH_ST__:%{http_code}"'];
    if (proxyUrl) cfg.push(`proxy = "${escCurl(proxyUrl)}"`);
    for (const [k, v] of Object.entries(headers || {})) if (v != null) cfg.push(`header = "${escCurl(`${k}: ${v}`)}"`);
    if (bf) cfg.push(`data-binary = "@${escCurl(bf)}"`);
    const ch = spawn(IS_WIN && fs.existsSync("C:\\Windows\\System32\\curl.exe") ? "C:\\Windows\\System32\\curl.exe" : "curl", ["-K", "-"], { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
    const out = [], err = [], clean = () => { if (bf) try { fs.rmSync(bf, { force: true }); } catch {} };
    ch.stdout.on("data", (c) => out.push(c)); ch.stderr.on("data", (c) => err.push(c));
    ch.on("error", (e) => { clean(); reject(e); });
    ch.on("close", (code) => {
      clean(); const raw = Buffer.concat(out).toString("utf8"), idx = raw.lastIndexOf("\n__HH_ST__:");
      if (code !== 0 || idx < 0) return reject(new Error(Buffer.concat(err).toString("utf8").trim() || `curl code ${code}`));
      const status = Number(raw.slice(idx + 11).trim()) || 0;
      resolve({ status, ok: status >= 200 && status < 300, text: raw.slice(0, idx) });
    });
    ch.stdin.end(cfg.join("\n") + "\n", "utf8");
  });
}

export async function cfHttpRequest({ url, method = "GET", headers = {}, body = null, proxyUrl = "", tmpDir = os.tmpdir(), timeoutMs = 10_000 }) {
  const bodyBuf = body == null ? null : Buffer.isBuffer(body) ? body : Buffer.from(String(body), "utf8");
  try { const r = await fetch(url, { method, headers, body: bodyBuf || undefined, signal: AbortSignal.timeout(timeoutMs) }); return { status: r.status, ok: r.ok, text: await r.text() }; }
  catch (e) {
    const px = proxyUrl || process.env.HTTPS_PROXY || process.env.HTTP_PROXY || process.env.ALL_PROXY || "";
    try { return await curlStdin({ url, method, headers, bodyBuf, proxyUrl: px, tmpDir, timeoutSec: Math.ceil(timeoutMs / 1000) + 4 }); } catch { throw e; }
  }
}

export async function deployOrUpdateWorkerApi({ apiToken, accountId, scriptName = "gemini-hyperhub", syncSecret, targetOrigin = "", targetTs = Date.now(), kvNamespaceId = "", proxyUrl = "", tmpDir = os.tmpdir() }) {
  const baseBindings = [
    { type: "plain_text", name: "TARGET_ORIGIN", text: String(targetOrigin || "").replace(/\/+$/, "") },
    { type: "plain_text", name: "TARGET_TS", text: String(targetTs || Date.now()) },
    { type: "secret_text", name: "SYNC_SECRET", text: String(syncSecret) },
    ...(kvNamespaceId ? [{ type: "kv_namespace", name: "HUB_KV", namespace_id: String(kvNamespaceId) }] : [])
  ];
  const workerSrc = getWorkerRelaySource();
  const putScript = async (bindings, withMig) => {
    const b = `----HHWorker${crypto.randomBytes(12).toString("hex")}`, meta = JSON.stringify({ main_module: "worker.mjs", compatibility_date: "2024-11-01", bindings, ...(withMig ? { migrations: { new_tag: "v1", new_sqlite_classes: ["HyperHubTunnelDO"] } } : {}) });
    const buf = Buffer.from(`--${b}\r\nContent-Disposition: form-data; name="metadata"\r\nContent-Type: application/json\r\n\r\n${meta}\r\n--${b}\r\nContent-Disposition: form-data; name="worker.mjs"; filename="worker.mjs"\r\nContent-Type: application/javascript+module\r\n\r\n${workerSrc}\r\n--${b}--\r\n`, "utf8");
    const r = await cfHttpRequest({ url: `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(accountId)}/workers/scripts/${encodeURIComponent(scriptName)}`, method: "PUT", headers: { Authorization: `Bearer ${apiToken}`, "Content-Type": `multipart/form-data; boundary=${b}` }, body: buf, proxyUrl, tmpDir, timeoutMs: 15_000 });
    let j = null; try { j = JSON.parse(r.text); } catch {}
    return { ok: Boolean(r.ok && j?.success), status: r.status, text: r.text, j };
  };
  let doExists = false;
  try {
    const ns = JSON.parse((await cfHttpRequest({ url: `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(accountId)}/workers/durable_objects/namespaces`, method: "GET", headers: { Authorization: `Bearer ${apiToken}` }, proxyUrl, tmpDir, timeoutMs: 10_000 })).text || "{}");
    if (ns?.success && Array.isArray(ns.result)) doExists = ns.result.some((n) => n.script === scriptName && n.class === "HyperHubTunnelDO");
  } catch {}
  const doBindings = [...baseBindings, { type: "durable_object_namespace", name: "HUB_TUNNEL", class_name: "HyperHubTunnelDO" }];
  let res = await putScript(doBindings, !doExists); if (!res.ok) res = await putScript(doBindings, doExists); if (!res.ok) res = await putScript(baseBindings, false);
  if (!res.ok) throw new Error(`Cloudflare API failed (${res.status}): ${res.j?.errors?.map((x) => x.message).join("; ") || res.text.slice(0, 200)}`);
  return res.j.result;
}

export async function syncWorkerRelayOrigin({ relayCfg, rawOrigin, detectProxy, tmpDir = os.tmpdir() }) {
  const orig = String(rawOrigin || "").trim().replace(/\/+$/, ""), base = String(relayCfg?.workerUrl || "").trim().replace(/\/+$/, ""), sec = String(relayCfg?.syncSecret || "").trim();
  if (!orig || !base || !sec) throw new Error("Incomplete workerRelay config");
  let px = ""; if (detectProxy) { try { px = await detectProxy(); } catch {} }
  const ts = Date.now(), jobs = [
    cfHttpRequest({ url: `${base}/__hyperhub_sync`, method: "POST", headers: { "Content-Type": "application/json", "X-HyperHub-Ts": String(ts), "X-HyperHub-Sig": signRelaySync(sec, ts, orig) }, body: JSON.stringify({ origin: orig }), proxyUrl: px, tmpDir, timeoutMs: 8000 }).then((r) => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return "edge"; })
  ];
  if (relayCfg.apiToken && relayCfg.accountId) jobs.push(deployOrUpdateWorkerApi({ apiToken: relayCfg.apiToken, accountId: relayCfg.accountId, scriptName: relayCfg.scriptName || "gemini-hyperhub", syncSecret: sec, targetOrigin: orig, targetTs: ts, kvNamespaceId: relayCfg.kvNamespaceId || "", proxyUrl: px, tmpDir }).then(() => "api"));
  const st = await Promise.allSettled(jobs), ch = st.filter((s) => s.status === "fulfilled").map((s) => s.value), errs = st.filter((s) => s.status === "rejected").map((s) => s.reason?.message || String(s.reason));
  return { ok: ch.length > 0, channels: ch, errors: errs, ts };
}

function openProxiedWs(wsUrl, proxyUrl) {
  const target = new URL(wsUrl), px = new URL(proxyUrl), ls = new Map();
  let sock = null, rx = Buffer.alloc(0), hs = false, frags = [], fragOp = 0;
  const emit = (ev, d) => { for (const f of ls.get(ev) || []) try { f(d); } catch {} };
  const api = {
    readyState: 0, addEventListener: (ev, fn) => { if (!ls.has(ev)) ls.set(ev, []); ls.get(ev).push(fn); },
    send: (str) => {
      if (api.readyState !== 1 || !sock) throw new Error("WS not open");
      const p = Buffer.from(String(str), "utf8"), mask = crypto.randomBytes(4), L = p.length;
      const hdr = Buffer.alloc(L < 126 ? 6 : L < 65536 ? 8 : 14); hdr[0] = 0x81;
      if (L < 126) { hdr[1] = 0x80 | L; mask.copy(hdr, 2); } else if (L < 65536) { hdr[1] = 0x80 | 126; hdr.writeUInt16BE(L, 2); mask.copy(hdr, 4); } else { hdr[1] = 0x80 | 127; hdr.writeUInt32BE(0, 2); hdr.writeUInt32BE(L, 6); mask.copy(hdr, 10); }
      const m = Buffer.allocUnsafe(L); for (let i = 0; i < L; i++) m[i] = p[i] ^ mask[i & 3];
      sock.write(Buffer.concat([hdr, m]));
    },
    close: (code = 1000) => {
      if (api.readyState >= 2) return; api.readyState = 2;
      if (sock) { try { const b = Buffer.alloc(8); b[0] = 0x88; b[1] = 0x82; crypto.randomBytes(4).copy(b, 2); b[6] = ((code >> 8) & 0xff) ^ b[2]; b[7] = (code & 0xff) ^ b[3]; sock.end(b); } catch { sock.destroy(); } }
    }
  };
  const sendPong = (p) => { if (api.readyState !== 1 || !sock || p.length > 125) return; const b = Buffer.alloc(6 + p.length); b[0] = 0x8a; b[1] = 0x80 | p.length; crypto.randomBytes(4).copy(b, 2); for (let i = 0; i < p.length; i++) b[6 + i] = p[i] ^ b[2 + (i & 3)]; sock.write(b); };
  const pump = () => {
    while (rx.length >= 2) {
      const fin = (rx[0] & 0x80) !== 0, op = rx[0] & 0x0f, msk = (rx[1] & 0x80) !== 0;
      let len = rx[1] & 0x7f, off = 2;
      if (len === 126) { if (rx.length < 4) return; len = rx.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (rx.length < 10) return; len = rx.readUInt32BE(2) * 4294967296 + rx.readUInt32BE(6); off = 10; }
      if (rx.length < off + (msk ? 4 : 0) + len) return;
      const m = msk ? rx.subarray(off, off + 4) : null; off += msk ? 4 : 0;
      const pay = Buffer.from(rx.subarray(off, off + len)); rx = rx.subarray(off + len);
      if (m) for (let i = 0; i < pay.length; i++) pay[i] ^= m[i & 3];
      if (op === 0x8) { api.readyState = 3; sock.destroy(); emit("close", { code: pay.length >= 2 ? pay.readUInt16BE(0) : 1000 }); return; }
      if (op === 0x9) { sendPong(pay); continue; }
      if (op === 0xA) continue;
      if (op === 0x1 || op === 0x2) { fragOp = op; frags = [pay]; } else if (op === 0x0) frags.push(pay);
      if (fin && (op === 0x0 || op === 0x1 || op === 0x2)) { const full = frags.length === 1 ? frags[0] : Buffer.concat(frags); frags = []; emit("message", { data: fragOp === 1 ? full.toString("utf8") : full }); }
    }
  };
  const port = target.port || 443, req = http.request({ host: px.hostname, port: px.port || 8080, method: "CONNECT", path: `${target.hostname}:${port}`, headers: { Host: `${target.hostname}:${port}` } });
  req.on("connect", (res, rawSock) => {
    if (res.statusCode !== 200) { rawSock.destroy(); api.readyState = 3; emit("error", {}); emit("close", { code: 1006 }); return; }
    sock = tls.connect({ socket: rawSock, servername: target.hostname }, () => {
      sock.write(`GET ${target.pathname}${target.search} HTTP/1.1\r\nHost: ${target.host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${crypto.randomBytes(16).toString("base64")}\r\nSec-WebSocket-Version: 13\r\n\r\n`);
    });
    sock.on("data", (c) => {
      rx = rx.length ? Buffer.concat([rx, c]) : c;
      if (!hs) {
        const end = rx.indexOf("\r\n\r\n"); if (end < 0) return;
        const head = rx.subarray(0, end).toString("latin1"); rx = rx.subarray(end + 4); hs = true;
        if (!/^HTTP\/1\.[01]\s+101\b/i.test(head)) { api.readyState = 3; sock.destroy(); emit("error", {}); emit("close", { code: 1006 }); return; }
        api.readyState = 1; emit("open", {});
      }
      pump();
    });
    sock.on("error", () => { if (api.readyState < 2) emit("error", {}); });
    sock.on("close", () => { if (api.readyState !== 3) { api.readyState = 3; emit("close", { code: 1006 }); } });
  });
  req.on("error", () => { api.readyState = 3; emit("error", {}); emit("close", { code: 1006 }); });
  req.setTimeout(10_000, () => req.destroy()); req.end();
  return api;
}

export class WorkerWsTunnelClient {
  constructor({ relayCfg, localPort = 28790, detectProxy, tmpDir = os.tmpdir(), onReady, onDisconnect, onLog, onUnsupported }) {
    Object.assign(this, { relayCfg, localPort, detectProxy, tmpDir, onReady, onDisconnect, onLog, onUnsupported });
    this.stopped = false; this.ws = null; this.retryTimer = null; this.pingTimer = null; this.watchdogTimer = null;
    this.backoffMs = 1000; this.failHandshakes = 0; this.everConnected = false; this.upgraded = false; this.useProxyNext = false;
    this.lastActivityAt = 0; this.incomingReqs = new Map();
  }
  _log(msg) { try { this.onLog?.(msg); } catch {} }
  _clearTimers() { if (this.retryTimer) clearTimeout(this.retryTimer); if (this.pingTimer) clearInterval(this.pingTimer); if (this.watchdogTimer) clearInterval(this.watchdogTimer); this.retryTimer = this.pingTimer = this.watchdogTimer = null; }
  stop() { this.stopped = true; this._clearTimers(); this.incomingReqs.clear(); if (this.ws) { const w = this.ws; this.ws = null; try { w.close(1000, "stopped"); } catch {} } }
  async _ensureWorkerV40(base, px) {
    if (this.upgraded) return true;
    try {
      const st = await cfHttpRequest({ url: `${base}/__hyperhub_status`, method: "GET", proxyUrl: px, tmpDir: this.tmpDir, timeoutMs: 8000 });
      if (st.ok && JSON.parse(st.text || "{}")?.version === "4.0.0") { this.upgraded = true; return true; }
      if (this.relayCfg.apiToken && this.relayCfg.accountId) {
        this._log("[WorkerWS] Upgrading Cloudflare Worker to v4.0.0 (Durable Object WebSocket tunnel)...");
        await deployOrUpdateWorkerApi({ apiToken: this.relayCfg.apiToken, accountId: this.relayCfg.accountId, scriptName: this.relayCfg.scriptName || "gemini-hyperhub", syncSecret: this.relayCfg.syncSecret, kvNamespaceId: this.relayCfg.kvNamespaceId || "", proxyUrl: px, tmpDir: this.tmpDir });
        this.upgraded = true; this._log("[WorkerWS] Worker upgraded to v4.0.0."); return true;
      }
      return false;
    } catch (e) { this._log(`[WorkerWS] Status/upgrade check error: ${e.message}`); return false; }
  }
  async start() {
    if (this.stopped) return;
    this._clearTimers();
    const base = String(this.relayCfg?.workerUrl || "").trim().replace(/\/+$/, ""), sec = String(this.relayCfg?.syncSecret || "").trim();
    if (!base || sec.length < 16) { this._log("[WorkerWS] Missing workerUrl or syncSecret."); this.onUnsupported?.(); return; }
    let px = ""; if (this.detectProxy) { try { px = await this.detectProxy(); } catch {} }
    if (this.stopped) return;
    await this._ensureWorkerV40(base, px);
    if (this.stopped) return;
    const u = new URL(base), ts = Date.now(), wsUrl = `wss://${u.host}/__hyperhub_ws?ts=${ts}&sig=${signRelaySync(sec, ts, "ws")}`;
    const viaProxy = Boolean(this.useProxyNext && px && /^http:/i.test(px));
    this._log(`[WorkerWS] Connecting to wss://${u.host}/__hyperhub_ws${viaProxy ? ` (via ${px})` : ""}...`);
    let ws;
    try { ws = viaProxy ? openProxiedWs(wsUrl, px) : new globalThis.WebSocket(wsUrl); }
    catch (e) { this._log(`[WorkerWS] WebSocket init error: ${e.message}`); this._scheduleReconnect(base, px); return; }
    this.ws = ws; let opened = false;
    ws.addEventListener("open", () => {
      if (this.stopped || this.ws !== ws) { try { ws.close(1000, "stale"); } catch {} return; }
      opened = true; this.everConnected = true; this.failHandshakes = 0; this.backoffMs = 1000; this.lastActivityAt = Date.now();
      this._log(`[WorkerWS] Persistent WebSocket tunnel active -> ${base}`);
      try { this.onReady?.(base); } catch {}
      this.pingTimer = setInterval(() => { if (this.ws === ws && ws.readyState === 1) try { ws.send(JSON.stringify({ t: "ping", ts: Date.now() })); } catch {} }, 25_000);
      this.pingTimer.unref?.();
      this.watchdogTimer = setInterval(() => { if (this.ws === ws && Date.now() - this.lastActivityAt > 50_000) { this._log("[WorkerWS] Heartbeat timeout (>50s); reconnecting..."); try { ws.close(4000, "heartbeat timeout"); } catch {} } }, 10_000);
      this.watchdogTimer.unref?.();
    });
    ws.addEventListener("message", (ev) => { if (this.ws === ws) { this.lastActivityAt = Date.now(); this._handleMessage(ws, ev.data); } });
    ws.addEventListener("close", (ev) => {
      if (this.ws !== ws) return;
      this.ws = null; this._clearTimers(); this.incomingReqs.clear();
      if (this.stopped) return;
      if (!opened) { this.failHandshakes++; if (px) this.useProxyNext = !this.useProxyNext; }
      this._log(`[WorkerWS] Disconnected (code=${ev?.code ?? "?"}${ev?.reason ? `, reason=${ev.reason}` : ""})`);
      try { this.onDisconnect?.(); } catch {}
      this._scheduleReconnect(base, px);
    });
    ws.addEventListener("error", () => { if (this.ws === ws && !this.stopped) this._log("[WorkerWS] Socket error"); });
  }
  async _scheduleReconnect(base, px) {
    if (this.stopped) return;
    if (!this.everConnected && this.failHandshakes >= 3) {
      try { const j = JSON.parse((await cfHttpRequest({ url: `${base}/__hyperhub_status`, method: "GET", proxyUrl: px, tmpDir: this.tmpDir, timeoutMs: 6000 })).text || "{}"); if (j?.version !== "4.0.0") { this._log("[WorkerWS] Remote Worker lacks v4.0.0 WS tunnel; falling back."); this.onUnsupported?.(); return; } } catch {}
    }
    const wait = this.backoffMs; this.backoffMs = Math.min(15_000, this.backoffMs * 2);
    this._log(`[WorkerWS] Reconnecting in ${Math.round(wait / 1000)}s...`);
    this.retryTimer = setTimeout(() => { this.start().catch(() => {}); }, wait);
    this.retryTimer.unref?.();
  }
  _handleMessage(ws, raw) {
    let msg; try { msg = JSON.parse(typeof raw === "string" ? raw : Buffer.from(raw).toString("utf8")); } catch { return; }
    if (!msg || typeof msg !== "object" || msg.t === "pong" || !msg.id) return;
    if (msg.t === "req") {
      const chunks = msg.b ? [Buffer.from(msg.b, "base64")] : [];
      if (msg.eof) this._dispatchLocal(ws, { id: msg.id, m: msg.m || "GET", p: msg.p || "/", h: msg.h || {}, body: Buffer.concat(chunks) });
      else this.incomingReqs.set(msg.id, { id: msg.id, m: msg.m || "GET", p: msg.p || "/", h: msg.h || {}, chunks });
    } else if (msg.t === "req_c") {
      const ent = this.incomingReqs.get(msg.id); if (!ent) return;
      if (msg.b) ent.chunks.push(Buffer.from(msg.b, "base64"));
      if (msg.eof) { this.incomingReqs.delete(msg.id); this._dispatchLocal(ws, { ...ent, body: Buffer.concat(ent.chunks) }); }
    }
  }
  _dispatchLocal(ws, entry) {
    const hdrs = { ...(entry.h || {}) }; delete hdrs.host;
    if (entry.body?.length) hdrs["content-length"] = String(entry.body.length);
    else if (entry.m !== "GET" && entry.m !== "HEAD") hdrs["content-length"] = "0";
    const req = http.request({ hostname: "127.0.0.1", port: this.localPort, path: entry.p, method: entry.m, headers: hdrs, agent: LOCAL_AGENT, timeout: 50_000 }, (res) => {
      const chunks = []; res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        if (this.ws !== ws || ws.readyState !== 1) return;
        const outH = {}; for (const [k, v] of Object.entries(res.headers || {})) if (!HOP.has(k.toLowerCase()) && v != null) outH[k] = v;
        const buf = Buffer.concat(chunks), firstEnd = Math.min(CHUNK_BYTES, buf.length);
        try {
          ws.send(JSON.stringify({ t: "res", id: entry.id, s: res.statusCode || 200, h: outH, isHead: entry.m === "HEAD", b: firstEnd ? buf.subarray(0, firstEnd).toString("base64") : "", eof: buf.length <= CHUNK_BYTES }));
          for (let off = CHUNK_BYTES; off < buf.length; off += CHUNK_BYTES) {
            const end = Math.min(off + CHUNK_BYTES, buf.length);
            ws.send(JSON.stringify({ t: "res_c", id: entry.id, b: buf.subarray(off, end).toString("base64"), eof: end >= buf.length }));
          }
        } catch {}
      });
    });
    req.on("timeout", () => req.destroy(new Error("Local server timeout")));
    req.on("error", (err) => { if (this.ws === ws && ws.readyState === 1) try { ws.send(JSON.stringify({ t: "res_err", id: entry.id, e: err?.message || "Local request error" })); } catch {} });
    if (entry.body?.length && entry.m !== "GET" && entry.m !== "HEAD") req.write(entry.body);
    req.end();
  }
}
