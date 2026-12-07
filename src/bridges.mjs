import crypto from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { StringDecoder } from "node:string_decoder";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { writeFileAtomicSync } from "./engine.mjs";
import { safeChildEnv } from "./security.mjs";
import { resolveSpawnTarget } from "./tasks.mjs";
import { syncWorkerRelayOrigin, WorkerWsTunnelClient } from "./relay.mjs";

const SRC_DIR = path.dirname(fileURLToPath(import.meta.url)), PKG_ROOT = path.resolve(SRC_DIR, "..");
const HOME_DIR = process.env.USERPROFILE || process.env.HOME || os.homedir();
const LOCAL_APPDATA = process.env.LOCALAPPDATA || path.join(HOME_DIR, "AppData", "Local");
const IS_WIN = process.platform === "win32";
const WORKER_PS1 = path.join(SRC_DIR, "win-vision-worker.ps1");
const BUNDLED_WIN_CUA = path.join(PKG_ROOT, "vendor", "win64", "cua-driver", "cua-driver.exe");
const BUNDLED_DEVTOOLS = path.join(PKG_ROOT, "node_modules", "chrome-devtools-mcp", "build", "src", "index.js");
const BUNDLED_DEVTOOLS_ALT = path.join(PKG_ROOT, "node_modules", "chrome-devtools-mcp", "out", "Default", "gen", "src", "bin", "chrome-devtools-mcp.js");

function defaultCuaBinary() {
  if (process.env.CUA_DRIVER_PATH) return process.env.CUA_DRIVER_PATH;
  return IS_WIN ? (fs.existsSync(BUNDLED_WIN_CUA) ? BUNDLED_WIN_CUA : path.join(LOCAL_APPDATA, "Programs", "Cua", "cua-driver", "bin", "cua-driver.exe")) : path.join(HOME_DIR, ".local", "bin", "cua-driver");
}
function defaultDevtoolsScript() {
  for (const c of [BUNDLED_DEVTOOLS, BUNDLED_DEVTOOLS_ALT, path.join(HOME_DIR, ".gemini", "config", "mcp-chrome-devtools", "node_modules", "chrome-devtools-mcp", "out", "Default", "gen", "src", "bin", "chrome-devtools-mcp.js")]) if (fs.existsSync(c)) return c;
  return "";
}
let cuaDaemonStarted = false;
async function ensureCuaDaemonOnWindows(cuaBin) {
  if (!IS_WIN || cuaDaemonStarted || !fs.existsSync(cuaBin)) return;
  cuaDaemonStarted = true;
  try { spawn(cuaBin, ["serve"], { detached: true, stdio: "ignore", windowsHide: true, env: safeChildEnv(PKG_ROOT) }).unref(); await new Promise((r) => setTimeout(r, 450)); } catch {}
}
async function probeChromeEndpoint(baseUrl, timeoutMs = 350) {
  const clean = String(baseUrl || "").replace(/\/+$/, "");
  if (!/^https?:\/\//i.test(clean)) return null;
  try { const r = await fetch(`${clean}/json/version`, { signal: AbortSignal.timeout(timeoutMs) }); if (!r.ok) return null; const j = await r.json(); return (j?.webSocketDebuggerUrl || j?.Browser) ? clean : null; } catch { return null; }
}

class ManagedUpstreamClient {
  constructor(name, resolveSpec) { Object.assign(this, { name, resolveSpec, client: null, transport: null, connecting: null, inFlight: 0, stderrTail: "", cachedTools: null }); }
  disconnect() { const old = this.transport; this.client = this.transport = this.cachedTools = null; if (old) old.close().catch(() => {}); }
  async connect() {
    if (this.client) return this.client; if (this.connecting) return this.connecting;
    this.connecting = (async () => {
      const raw = await this.resolveSpec(), wrapped = resolveSpawnTarget(raw.command, raw.args || []); this.stderrTail = "";
      const tr = new StdioClientTransport({ command: wrapped.exe, args: wrapped.args, env: safeChildEnv(PKG_ROOT, raw.env || {}), stderr: "pipe" });
      tr.stderr?.on("data", (c) => { this.stderrTail = (this.stderrTail + c.toString("utf8")).slice(-1600); });
      const cl = new Client({ name: `hyperhub-${this.name}`, version: "4.0.0" }, { capabilities: {} });
      tr.onclose = () => { if (this.transport === tr) this.client = this.transport = this.cachedTools = null; };
      try { await cl.connect(tr); } catch (err) { tr.close().catch(() => {}); throw new Error(`[${this.name}] connect failed: ${err.message}${this.stderrTail.trim() ? ` | stderr: ${this.stderrTail.trim().slice(-350)}` : ""}`); }
      this.client = cl; this.transport = tr; return cl;
    })();
    try { return await this.connecting; } catch (e) { this.disconnect(); throw e; } finally { this.connecting = null; }
  }
  async listTools() { return this.cachedTools || (this.cachedTools = ((await (await this.connect()).listTools()).tools || [])); }
  async call(toolName, rawArgs = {}, timeoutMs = 60000) {
    const args = Object.fromEntries(Object.entries(rawArgs || {}).filter(([, v]) => v !== undefined)); this.inFlight++;
    try {
      const res = await (await this.connect()).callTool({ name: toolName, arguments: args }, undefined, { timeout: timeoutMs });
      const content = Array.isArray(res.content) && res.content.length ? [...res.content] : [{ type: "text", text: JSON.stringify(res) }];
      if (res.structuredContent != null) { const s = JSON.stringify(res.structuredContent, null, 2); if (s.length <= 16000) content.push({ type: "text", text: s }); }
      return { content, ...(res.structuredContent !== undefined ? { structuredContent: res.structuredContent } : {}), isError: Boolean(res.isError) };
    } catch (err) {
      const msg = err?.message || String(err);
      if (/closed|EPIPE|EOF|not connected/i.test(msg) || (/timed?\s*out/i.test(msg) && this.inFlight <= 1)) this.disconnect();
      return { content: [{ type: "text", text: `[${this.name}:${toolName} error] ${msg}${this.stderrTail.trim() ? ` | stderr: ${this.stderrTail.trim().slice(-300)}` : ""}` }], isError: true };
    } finally { this.inFlight = Math.max(0, this.inFlight - 1); }
  }
}

export class McpFederation {
  constructor(config, sandbox) {
    this.config = config; this.sandbox = sandbox; this.upstreams = new Map(); this.devtoolsBrowserUrl = config.chromeDevtoolsBrowserUrl || "auto";
    this.upstreams.set("cua", new ManagedUpstreamClient("cua", async () => {
      const bin = config.cuaDriverPath || defaultCuaBinary();
      if (!fs.existsSync(bin)) throw new Error(`cua-driver binary not found at "${bin}".`);
      await ensureCuaDaemonOnWindows(bin); return { command: bin, args: ["mcp"] };
    }));
    this.upstreams.set("devtools", new ManagedUpstreamClient("devtools", async () => {
      const script = config.chromeDevtoolsScript || defaultDevtoolsScript(), args = script ? [script] : ["-y", "chrome-devtools-mcp@latest"];
      await this._appendDevtoolsFlags(args); return { command: script ? process.execPath : "npx", args };
    }));
    for (const [name, cfg] of Object.entries(config.mcpServers || {})) if (cfg?.command && !this.upstreams.has(name)) this.upstreams.set(name, new ManagedUpstreamClient(name, async () => ({ command: cfg.command, args: cfg.args || [], env: cfg.env || {} })));
  }
  async _appendDevtoolsFlags(args) {
    if (this.config.chromeDevtoolsWsEndpoint) { args.push("--wsEndpoint", this.config.chromeDevtoolsWsEndpoint); return; }
    const hit = this.devtoolsBrowserUrl === "auto" ? ((await probeChromeEndpoint("http://127.0.0.1:9222")) || (await probeChromeEndpoint("http://127.0.0.1:9223"))) : this.devtoolsBrowserUrl;
    if (hit) { args.push("--browserUrl", hit); return; }
    const profileDir = this.config.chromeDevtoolsUserDataDir || path.join(HOME_DIR, ".cache", "hyperhub-chrome-profile");
    fs.mkdirSync(profileDir, { recursive: true }); args.push(`--user-data-dir=${profileDir}`);
  }
  async callUpstream(name, tool, rawArgs = {}, timeoutMs = 60000) {
    const up = this.upstreams.get(name);
    return up ? await up.call(tool, this.sandbox.guardBridgeArgs(name, tool, rawArgs), timeoutMs) : { content: [{ type: "text", text: `Unknown upstream MCP: ${name}` }], isError: true };
  }
  async reconnectDevtools(browserUrl) { if (browserUrl) this.devtoolsBrowserUrl = browserUrl; const dt = this.upstreams.get("devtools"); dt?.disconnect(); await dt?.connect(); }
  closeAll() { for (const up of this.upstreams.values()) up.disconnect(); }
}

export class NativeWinWorker {
  constructor() { Object.assign(this, { child: null, pending: new Map(), starting: null, idleTimer: null, cachedProxy: { val: "", expiresAt: 0 } }); }
  _touchIdle() { if (this.idleTimer) clearTimeout(this.idleTimer); this.idleTimer = setTimeout(() => this.close(), 300_000); this.idleTimer.unref?.(); }
  async ensureStarted() {
    if (!IS_WIN) throw new Error("WinRT OCR / Native Vision Worker requires Windows.");
    if (this.child) { this._touchIdle(); return; } if (this.starting) return this.starting;
    this.starting = new Promise((resolve, reject) => {
      const child = spawn("powershell.exe", ["-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", WORKER_PS1], { windowsHide: true, stdio: ["pipe", "pipe", "pipe"], env: safeChildEnv(PKG_ROOT) });
      let booted = false;
      readline.createInterface({ input: child.stdout }).on("line", (line) => {
        try {
          const msg = JSON.parse(line);
          if (!booted && msg.ready) { booted = true; this.child = child; this._touchIdle(); resolve(); return; }
          const entry = this.pending.get(msg.id);
          if (entry) { clearTimeout(entry.timer); this.pending.delete(msg.id); msg.ok ? entry.resolve(msg.data) : entry.reject(new Error(msg.data?.error || "Worker error")); }
        } catch {}
      });
      child.on("exit", () => { this.child = null; for (const [, e] of this.pending) { clearTimeout(e.timer); e.reject(new Error("Vision worker exited.")); } this.pending.clear(); if (!booted) reject(new Error("Failed to boot win-vision-worker.ps1")); });
      child.on("error", (e) => { if (!booted) reject(e); });
    }).finally(() => { this.starting = null; });
    return this.starting;
  }
  async request(op, payload = {}, timeoutMs = 20000) {
    await this.ensureStarted(); const id = crypto.randomBytes(6).toString("hex");
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error(`Vision worker '${op}' timed out`)); }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer }); this.child.stdin.write(JSON.stringify({ id, op, ...payload }) + "\n");
    });
  }
  async detectProxyUrl() {
    if (process.env.HTTPS_PROXY || process.env.HTTP_PROXY) return process.env.HTTPS_PROXY || process.env.HTTP_PROXY;
    if (!IS_WIN) return ""; if (Date.now() < this.cachedProxy.expiresAt) return this.cachedProxy.val;
    try {
      const { proxy } = await this.request("proxy", {}, 4000); let resolved = "";
      if (proxy) {
        if (/^(https?|socks[45]h?):\/\//i.test(proxy)) resolved = proxy;
        else if (proxy.includes("=")) { const map = Object.fromEntries(proxy.split(";").map((s) => s.trim().split("=")).filter((a) => a.length === 2)); const t = map.https || map.http || Object.values(map)[0] || ""; resolved = t ? (/^https?:\/\//i.test(t) ? t : `http://${t}`) : ""; }
        else resolved = `http://${proxy}`;
      }
      this.cachedProxy = { val: resolved, expiresAt: Date.now() + 60_000 }; return resolved;
    } catch { return ""; }
  }
  close() { if (this.idleTimer) { clearTimeout(this.idleTimer); this.idleTimer = null; } if (this.child) { try { this.child.stdin.end(); this.child.kill(); } catch {} this.child = null; } }
}

export async function inspectVisionWithGemini({ worker, imagePath, prompt, tmpDir, model = "gemini-2.5-flash", maxDimension = 1280, crop = null, apiKey = "", fallbackUrl = "", fallbackModels = [] }) {
  const key = apiKey || process.env.GEMINI_API_KEY || ""; fs.mkdirSync(tmpDir, { recursive: true });
  let jpegPath = imagePath, meta = { origW: 1000, origH: 1000, rx: 0, ry: 0 }, tempCreated = false;
  try {
    if (IS_WIN) { jpegPath = path.join(tmpDir, `vis_${Date.now()}_${crypto.randomBytes(3).toString("hex")}.jpg`); tempCreated = true; meta = await worker.request("crop", { inPath: imagePath, outPath: jpegPath, maxDim: maxDimension, cx: crop?.x || 0, cy: crop?.y || 0, cw: crop?.width || 0, ch: crop?.height || 0 }); }
    const b64 = fs.readFileSync(jpegPath).toString("base64"), sysHint = `Image resolution: ${meta.origW}x${meta.origH}. When returning click coordinates, ALWAYS include JSON {"x": 0..1000, "y": 0..1000} normalized to 0..1000.`;
    let answer = "", usedModel = model, primaryErr = null;
    if (key) {
      try {
        const res = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`, { method: "POST", headers: { "Content-Type": "application/json", "x-goog-api-key": key }, body: JSON.stringify({ contents: [{ parts: [{ text: `${sysHint}\n\nRequest: ${prompt}` }, { inline_data: { mime_type: "image/jpeg", data: b64 } }] }], generationConfig: { temperature: 0.1 } }), signal: AbortSignal.timeout(40000) });
        const j = await res.json(); if (!res.ok || j.error) throw new Error(j.error?.message || `HTTP ${res.status}`);
        answer = (j.candidates?.[0]?.content?.parts || []).map((p) => p.text || "").join("\n").trim();
      } catch (err) { primaryErr = err; }
    } else primaryErr = new Error("GEMINI_API_KEY not configured (tip: use read_image instead for zero-API-key native Gemini multimodal vision!)");
    if (!answer && fallbackUrl) {
      for (const m of (fallbackModels.length ? fallbackModels : ["gemini-2.5-flash"])) {
        try { const r = await fetch(fallbackUrl, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ model: m, messages: [{ role: "user", content: [{ type: "text", text: `${sysHint}\n\n${prompt}` }, { type: "image_url", image_url: { url: `data:image/jpeg;base64,${b64}` } }] }] }), signal: AbortSignal.timeout(35000) }); if (!r.ok) continue; const txt = String((await r.json())?.choices?.[0]?.message?.content || "").trim(); if (txt) { answer = txt; usedModel = m; break; } } catch {}
      }
    }
    if (!answer) throw primaryErr || new Error("Empty vision response");
    const m = [...answer.matchAll(/\{\s*"x"\s*:\s*(-?\d+(?:\.\d+)?)\s*,\s*"y"\s*:\s*(-?\d+(?:\.\d+)?)\s*\}/g)];
    const pixelCoords = m.length ? { x: (meta.rx || 0) + Math.max(0, Math.min(meta.origW - 1, Math.round((Number(m[0][1]) * meta.origW) / 1000))), y: (meta.ry || 0) + Math.max(0, Math.min(meta.origH - 1, Math.round((Number(m[0][2]) * meta.origH) / 1000))) } : null;
    return { model: usedModel, originalSize: { width: meta.origW, height: meta.origH }, pixelCoords, answer };
  } finally { if (tempCreated) try { fs.rmSync(jpegPath, { force: true }); } catch {} }
}

export function detectTailscaleUrl() {
  try { const r = spawnSync("tailscale", ["status", "--json"], { encoding: "utf8", timeout: 3500, windowsHide: true }); if (r.status === 0 && r.stdout) { const dns = String(JSON.parse(r.stdout)?.Self?.DNSName || "").trim().replace(/\.$/, ""); if (dns.endsWith(".ts.net")) return `https://${dns}`; } } catch {}
  return "";
}

export class TunnelManager {
  constructor({ config, dataDir, detectProxy, onUrlReady }) {
    Object.assign(this, { config, dataDir, detectProxy, onUrlReady, child: null, wsClient: null, _forceCloudflared: false, stopped: false, attempt: 0, rlCount: 0, retryTimer: null, watchdog: null, syncTimer: null, lastRawOrigin: "", spawnGen: 0 });
    this.urlFile = path.join(dataDir, "current-public-url.txt"); this.logFile = path.join(dataDir, "tunnel.log");
    const relay = this._relayCfg(), initBase = relay ? relay.workerUrl.replace(/\/+$/, "") : (config.publicDomain ? `https://${config.publicDomain}` : "");
    this.state = { status: config.disableTunnel ? "disabled" : "starting", baseUrl: initBase, url: initBase ? `${initBase}${config.secretPath}` : "", oauthUrl: initBase ? `${initBase}/mcp` : "", rawTunnelUrl: "", isPermanent: Boolean(relay || config.publicDomain), strategy: relay ? "worker-ws-direct" : "http2-default", recentLogs: [] };
    if (initBase) try { writeFileAtomicSync(this.urlFile, this.state.url); } catch {}
  }
  _relayCfg() { const r = this.config?.workerRelay; return (this.config?.tunnelMode === "worker-relay" && r?.workerUrl && r?.syncSecret) ? r : null; }
  _log(line) {
    const clean = String(line || "").trim(); if (!clean) return;
    const stamped = `[${new Date().toISOString().slice(11, 19)}] ${clean}`;
    this.state.recentLogs.push(stamped); if (this.state.recentLogs.length > 35) this.state.recentLogs.shift();
    fs.promises.appendFile(this.logFile, stamped + "\n", "utf8").catch(() => {});
  }
  _setReady(baseUrl, isPermanent, strategy) {
    const base = baseUrl.replace(/\/+$/, "");
    Object.assign(this.state, { baseUrl: base, url: `${base}${this.config.secretPath}`, oauthUrl: `${base}/mcp`, isPermanent, status: "connected" });
    this.rlCount = 0; if (strategy) this.state.strategy = strategy;
    if (this.watchdog) { clearTimeout(this.watchdog); this.watchdog = null; }
    try { writeFileAtomicSync(this.urlFile, this.state.url); } catch {}
    try { this.onUrlReady?.(base); } catch {}
  }
  _syncRelayWithRetry(relay, rawOrigin, tryIdx = 0) {
    if (this.stopped || this.lastRawOrigin !== rawOrigin) return;
    if (this.syncTimer) { clearTimeout(this.syncTimer); this.syncTimer = null; }
    syncWorkerRelayOrigin({ relayCfg: relay, rawOrigin, detectProxy: this.detectProxy, tmpDir: path.join(this.dataDir, "tmp_captures") }).then((res) => {
      if (this.stopped || this.lastRawOrigin !== rawOrigin) return;
      if (res.ok) { this._setReady(relay.workerUrl, true, `worker-relay(${res.channels.join("+")})`); this._log(`[WorkerRelay] Auto-synced new tunnel -> ${relay.workerUrl} (${res.channels.join("+")})`); }
      else throw new Error(res.errors.join(" | ") || "sync failed");
    }).catch((err) => {
      if (this.stopped || this.lastRawOrigin !== rawOrigin) return;
      const delays = [1500, 3000, 6000, 12000, 20000];
      if (tryIdx < delays.length) { this._log(`[WorkerRelay] Sync retry ${tryIdx + 1}/${delays.length} (${err.message})`); this.syncTimer = setTimeout(() => this._syncRelayWithRetry(relay, rawOrigin, tryIdx + 1), delays[tryIdx]); this.syncTimer.unref?.(); }
      else this._log(`[WorkerRelay] Sync exhausted retries: ${err.message}`);
    });
  }
  _kill() {
    if (this.watchdog) { clearTimeout(this.watchdog); this.watchdog = null; }
    if (this.syncTimer) { clearTimeout(this.syncTimer); this.syncTimer = null; }
    if (this.wsClient) { this.wsClient.stop(); this.wsClient = null; }
    if (!this.child) return;
    const c = this.child; this.child = null;
    if (c.pid && IS_WIN) try { spawnSync("taskkill.exe", ["/PID", String(c.pid), "/T", "/F"], { windowsHide: true, timeout: 4000 }); } catch {}
    try { c.kill("SIGTERM"); } catch {}
  }
  async start() { if (this.config.disableTunnel) { this.state.status = "disabled"; return; } this.stopped = false; await this._spawn(); }
  async reconnect() {
    this.stopped = false; this._forceCloudflared = false; this.rlCount = 0;
    if (this.retryTimer) clearTimeout(this.retryTimer);
    this._kill(); this.lastRawOrigin = "";
    if (!this._relayCfg() && !this.config.publicDomain) this.state.url = "";
    this.state.status = "reconnecting"; this.attempt++; await this._spawn();
  }
  stop() { this.stopped = true; this.spawnGen++; if (this.retryTimer) clearTimeout(this.retryTimer); this._kill(); }
  async _spawn() {
    if (this.stopped) return;
    const gen = ++this.spawnGen; this._rateLimited = false;
    const port = this.config.port || 28790, relay = this._relayCfg();
    if (!relay && (this.config.tunnelMode === "tailscale" || String(this.config.publicDomain || "").endsWith(".ts.net"))) {
      const tsBase = this.config.publicDomain ? `https://${this.config.publicDomain}` : detectTailscaleUrl();
      if (tsBase) { try { spawnSync("tailscale", ["funnel", "--bg", String(port)], { windowsHide: true, timeout: 6000 }); } catch {} this._log(`Tailscale Funnel active -> ${tsBase}`); this._setReady(tsBase, true, "tailscale-funnel"); return; }
    }
    if (relay && typeof globalThis.WebSocket === "function" && !this._forceCloudflared) {
      const wBase = relay.workerUrl.replace(/\/+$/, "");
      Object.assign(this.state, { baseUrl: wBase, url: `${wBase}${this.config.secretPath}`, oauthUrl: `${wBase}/mcp`, isPermanent: true, status: "connecting", strategy: "worker-ws-direct" });
      try { writeFileAtomicSync(this.urlFile, this.state.url); } catch {}
      this.wsClient = new WorkerWsTunnelClient({
        relayCfg: relay, localPort: port, detectProxy: this.detectProxy, tmpDir: path.join(this.dataDir, "tmp_captures"),
        onReady: () => { if (!this.stopped) this._setReady(wBase, true, "worker-ws-direct"); },
        onDisconnect: () => { if (!this.stopped) this.state.status = "reconnecting"; },
        onLog: (line) => this._log(line),
        onUnsupported: () => { if (!this.stopped) { this._log("[WorkerWS] Falling back to cloudflared..."); this._forceCloudflared = true; this.wsClient = null; this._spawn().catch(() => {}); } }
      });
      await this.wsClient.start(); return;
    }
    const bin = [path.join(PKG_ROOT, "vendor", "win64", "cloudflared.exe"), this.config.cloudflaredPath || "", path.join(this.dataDir, "bin", "cloudflared.exe")].find((p) => p && fs.existsSync(p)) || "cloudflared";
    const tunnelYml = path.join(this.dataDir, "tunnel-config.yml"), useNamed = Boolean(this.config.publicDomain) && !relay && fs.existsSync(tunnelYml);
    this.lastRawOrigin = "";
    if (useNamed) this._setReady(`https://${this.config.publicDomain}`, true, "cloudflare-named");
    else if (relay) {
      const wBase = relay.workerUrl.replace(/\/+$/, "");
      Object.assign(this.state, { baseUrl: wBase, url: `${wBase}${this.config.secretPath}`, oauthUrl: `${wBase}/mcp`, isPermanent: true, status: "syncing-origin" });
      try { writeFileAtomicSync(this.urlFile, this.state.url); } catch {}
    } else { this.state.isPermanent = false; this.state.status = "connecting"; try { fs.rmSync(this.urlFile, { force: true }); } catch {} }
    const strat = this.attempt % 3, env = { ...safeChildEnv(PKG_ROOT), NO_PROXY: "127.0.0.1,localhost,::1", no_proxy: "127.0.0.1,localhost,::1" };
    let extra = [];
    if (strat === 1) {
      extra = ["--edge-ip-version", "4"]; const px = this.detectProxy ? await this.detectProxy().catch(() => "") : "";
      if (this.stopped || gen !== this.spawnGen) return;
      if (px && !env.HTTPS_PROXY) { env.HTTPS_PROXY = px; env.HTTP_PROXY = px; }
      this.state.strategy = px ? `http2+ipv4+proxy(${px})` : "http2+ipv4";
    } else if (strat === 2) {
      extra = ["--edge-ip-version", "4"]; for (const k of ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"]) delete env[k];
      this.state.strategy = "http2+ipv4+direct";
    } else this.state.strategy = "http2-default";
    const args = useNamed ? ["tunnel", "--config", tunnelYml, "--protocol", "http2", ...extra, "--no-autoupdate", "run", this.config.tunnelName || "gemini-hub"] : ["tunnel", "--url", `http://127.0.0.1:${port}`, "--protocol", "http2", ...extra, "--no-autoupdate"];
    this._log(`Starting cloudflared (${this.state.strategy})`);
    let child; try { child = spawn(bin, args, { env, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] }); } catch (e) { this.state.status = "error"; this._log(`Spawn error: ${e.message}`); return; }
    this.child = child; const dec1 = new StringDecoder("utf8"), dec2 = new StringDecoder("utf8"); let rolling = "";
    const onOut = (txt) => {
      if (!txt) return;
      if (txt.includes("status 429")) { this._rateLimited = true; this.rlCount++; }
      for (const l of txt.split(/\r?\n/)) if (l.trim()) this._log(l);
      rolling = (rolling + txt).slice(-6000);
      if (!useNamed) {
        const m = rolling.match(/https:\/\/[a-z0-9-]+\.trycloudflare\.com/i);
        if (m) {
          this.rlCount = 0;
          if (relay) { if (this.lastRawOrigin !== m[0]) { this.lastRawOrigin = m[0]; this.state.rawTunnelUrl = m[0]; if (this.watchdog) { clearTimeout(this.watchdog); this.watchdog = null; } this._log(`Origin tunnel ready (${m[0]}), syncing to permanent Worker...`); this._syncRelayWithRetry(relay, m[0], 0); } }
          else if (this.state.baseUrl !== m[0]) { this._setReady(m[0], false, this.state.strategy); this._log(`READY -> ${m[0]}`); }
        }
      }
    };
    child.stdout.on("data", (b) => onOut(dec1.write(b))); child.stderr.on("data", (b) => onOut(dec2.write(b)));
    child.on("error", (e) => { if (this.child === child) { this._log(`Tunnel error: ${e.message}`); this._retry(4000); } });
    child.on("exit", (code) => { if (this.child === child && !this.stopped) { this.child = null; this.attempt++; const d = this._rateLimited ? Math.min(120_000, 30_000 * Math.pow(2, Math.min(2, Math.max(0, this.rlCount - 1)))) + Math.floor(Math.random() * 5000) : 3500; this._log(`cloudflared exited (${code}); retrying in ${Math.round(d / 1000)}s...`); this._retry(d); } });
    if (!useNamed) {
      this.watchdog = setTimeout(() => { const gotOrigin = relay ? Boolean(this.lastRawOrigin) : Boolean(this.state.url); if (!this.stopped && !gotOrigin && this.child === child) { this._log("Handshake >16s; switching network strategy..."); this.reconnect().catch(() => {}); } }, 16_000);
      this.watchdog.unref?.();
    }
  }
  _retry(ms) { if (!this.stopped) { this.retryTimer = setTimeout(() => this._spawn().catch(() => {}), ms); this.retryTimer.unref?.(); } }
}
