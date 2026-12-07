import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const IS_WIN = process.platform === "win32";
const WIN_RESERVED = new Set(["CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"]);
const DENIED_DIRS = new Set([".git", ".gemini-hyperhub", ".local-agent-gateway", ".cloudflared", ".ssh", ".aws", ".kube", ".gnupg"]);
const GOV_FILES = new Set(["agents.md", "claude.md", "active_sessions.md"]);
const SENSITIVE_RE = /^(?:\.env(?:\..+)?|.*\.env|\.envrc|.*\.(?:pem|key|ppk|p12|pfx)|id_(?:rsa|ed25519|ecdsa).*|\.(?:npmrc|pypirc|netrc|git-credentials)|_netrc|mcp_config\.json)$/i;
const SECRET_HINT_RE = /PRIVATE KEY|[Bb]earer\s|eyJ|AIza|gh[pousr]_|github_pat_|sk-|rk_|AKIA|ASIA|xox|hh_[ar]t_|:\/\/|TOKEN=/;
const MASTER_SECRET_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|\bBearer\s+[A-Za-z0-9._\-+/=]{20,}|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b|\bAIza[0-9A-Za-z_-]{20,}\b|\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b|\bsk-(?:proj-|ant-|svcacct-|live-|test-)?[A-Za-z0-9_-]{20,}\b|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bxox[baprs]-[0-9A-Za-z-]{10,}\b|\bhh_(?:at|rt)_[0-9a-f]{32,}\b|\b(?:TASK_GATEWAY_TOKEN|GEMINI_HUB_[A-Z_]*TOKEN)=\S+/gi;
const URI_CRED_RE = /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|https?):\/\/[^:\s/@"'<>]+:)([^@\s"'<>]{4,})(@)/gi;
const SECRET_ENV_RE = /(?:^|_)(?:TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY|AUTH_SOCK)$/i;
const URL_KEYS = new Set(["url", "pageUrl", "targetUrl"]);
const PATH_KEYS = new Set(["image_path", "file_path", "screenshot_out_file", "download_dir", "path"]);

export const sha256Hex = (s) => crypto.createHash("sha256").update(String(s ?? ""), "utf8").digest("hex");
export const constantTimeEqual = (a, b) => crypto.timingSafeEqual(crypto.createHash("sha256").update(String(a ?? ""), "utf8").digest(), crypto.createHash("sha256").update(String(b ?? ""), "utf8").digest());
export function redactSecrets(text, extra = []) {
  if (!text || typeof text !== "string") return "";
  let out = text;
  for (const s of extra) if (s && s.length >= 12 && out.includes(s)) out = out.split(s).join("[REDACTED_TOKEN]");
  return SECRET_HINT_RE.test(out) ? out.replace(URI_CRED_RE, "$1[REDACTED_SECRET]$3").replace(MASTER_SECRET_RE, "[REDACTED_SECRET]") : out;
}
export function safeChildEnv(cwd, extra = {}, stripSecrets = true) {
  const env = {};
  for (const [k, v] of Object.entries(process.env)) if (v != null && !/^(?:GEMINI_HUB_|TASK_GATEWAY_|LAGK_)/i.test(k) && (!stripSecrets || !SECRET_ENV_RE.test(k))) env[k] = v;
  const absCwd = cwd ? path.resolve(cwd) : "", parent = absCwd ? path.dirname(absCwd) : "";
  return Object.assign(env, {
    PYTHONUTF8: "1", PYTHONIOENCODING: "utf-8", GIT_TERMINAL_PROMPT: "0", NoDefaultCurrentDirectoryInExePath: "1",
    ...(parent && parent !== absCwd ? { GIT_CEILING_DIRECTORIES: parent } : {}),
    ...(IS_WIN ? { POWERSHELL_UPDATECHECK: "Off", POWERSHELL_TELEMETRY_OPTOUT: "1" } : { BASH_ENV: "" }), ...extra
  });
}

export const stripWinExtendedPrefix = (p) => (!IS_WIN || typeof p !== "string") ? p : (p.startsWith("\\\\?\\UNC\\") ? "\\" + p.slice(7) : (p.startsWith("\\\\?\\") ? p.slice(4) : p));
export const normalizeFold = (p) => { const c = path.resolve(stripWinExtendedPrefix(p)); return IS_WIN ? c.toLowerCase() : c; };
const isSubOrSame = (c, r) => c === r || c.startsWith(r.endsWith(path.sep) ? r : r + path.sep);

export class PathSandbox {
  constructor({ allowedRoots = [], allowAllPaths = false, allowSensitiveFiles = false, internalDirs = [], blockedDirs = [] } = {}) {
    this.allowAllPaths = Boolean(allowAllPaths);
    this.allowSensitiveFiles = Boolean(allowSensitiveFiles);
    this.defaultRoot = null;
    this._readCache = new Map();
    const normDirs = (ds) => [...new Set((ds || []).filter(Boolean).flatMap((d) => {
      const a = stripWinExtendedPrefix(path.resolve(d)), res = [normalizeFold(a)];
      try { res.push(normalizeFold(fs.realpathSync.native(a))); } catch {}
      return res;
    }))];
    this.internalRoots = normDirs(internalDirs);
    this.blockedRoots = normDirs(blockedDirs);
    this.setRoots(allowedRoots);
  }
  setRoots(allowedRoots = []) {
    const list = Array.isArray(allowedRoots) ? allowedRoots : (allowedRoots ? [String(allowedRoots)] : []);
    const homeNorm = normalizeFold(os.homedir()), next = [];
    this.defaultRoot = null;
    for (const r of list) {
      if (!r || typeof r !== "string") continue;
      const resolved = stripWinExtendedPrefix(path.resolve(r)), norm = normalizeFold(resolved);
      if (!this.allowAllPaths && (norm === normalizeFold(path.parse(resolved).root) || norm === homeNorm)) throw new Error(`Security guardrail: refusing to expose filesystem root or user home directory (${resolved}).`);
      if (!this.allowAllPaths && this.blockedRoots.some((b) => isSubOrSame(norm, b) || isSubOrSame(b, norm))) throw new Error(`Security guardrail: workspace root (${resolved}) cannot overlap control-plane dataDir.`);
      if (!this.defaultRoot) this.defaultRoot = resolved;
      next.push(norm);
      try { const real = normalizeFold(fs.realpathSync.native(resolved)); if (real !== norm) next.push(real); } catch {}
    }
    this.roots = [...new Set(next)];
    this._readCache?.clear();
  }
  isInside(p) { const n = normalizeFold(p); return !this.blockedRoots.some((b) => isSubOrSame(n, b)) && (this.allowAllPaths || this.roots.some((r) => isSubOrSame(n, r))); }
  isSensitivePath(absPath) {
    if (this.allowAllPaths || this.allowSensitiveFiles) return false;
    const norm = normalizeFold(absPath);
    for (const r of this.roots) {
      if (!isSubOrSame(norm, r)) continue;
      const rel = norm.slice(r.length).replace(/^[\\/]+/, "");
      if (!rel) return false;
      const parts = rel.split(/[\\/]+/);
      return parts.some((p) => DENIED_DIRS.has(p.toLowerCase())) || SENSITIVE_RE.test(parts[parts.length - 1]);
    }
    return SENSITIVE_RE.test(path.basename(absPath));
  }
  invalidateCache() { this._readCache.clear(); }
  resolve(rawPath, { forWrite = false, allowGovernanceWrite = false } = {}) {
    if (!rawPath || typeof rawPath !== "string" || rawPath.includes("\0")) throw new Error("Valid non-empty path is required.");
    const now = Date.now(), cacheKey = !forWrite ? `${this.defaultRoot || process.cwd()}|${rawPath}` : "";
    if (cacheKey) { const hit = this._readCache.get(cacheKey); if (hit && hit.exp > now) return hit.val; }
    else if (this._readCache.size) this._readCache.clear();
    const trimmed = rawPath.trim();
    if (IS_WIN && /^[a-zA-Z]:(?![\\/])/.test(trimmed)) throw new Error(`Drive-relative path rejected: "${rawPath}"`);
    const stripped = stripWinExtendedPrefix(trimmed), afterDrive = /^[a-zA-Z]:/.test(stripped) ? stripped.slice(2) : stripped;
    if (IS_WIN && afterDrive.includes(":")) throw new Error(`NTFS Alternate Data Stream rejected: "${rawPath}"`);
    for (const seg of afterDrive.split(/[\\/]+/)) {
      if (!seg || seg === "." || seg === "..") continue;
      if (seg.endsWith(".") || seg.endsWith(" ")) throw new Error(`Forbidden trailing dot/space in path: "${rawPath}"`);
      if (WIN_RESERVED.has(seg.split(".")[0].toUpperCase())) throw new Error(`Forbidden Windows reserved device name: "${rawPath}"`);
    }
    const base = (!path.isAbsolute(trimmed) && this.defaultRoot) ? this.defaultRoot : process.cwd();
    const abs = stripWinExtendedPrefix(path.resolve(base, trimmed));
    if (!this.isInside(abs)) throw new Error(`Access denied: "${abs}" is outside allowedRoots.`);
    const tail = [];
    let probe = abs, canonical = abs;
    while (true) {
      if (fs.existsSync(probe)) {
        let realAnc; try { realAnc = stripWinExtendedPrefix(fs.realpathSync.native(probe)); } catch { throw new Error(`Access denied: unresolvable path "${abs}".`); }
        canonical = tail.length ? path.join(realAnc, ...tail.reverse()) : realAnc;
        if (!this.isInside(canonical)) throw new Error(`Access denied: symlink/junction "${abs}" escapes allowedRoots -> "${canonical}".`);
        break;
      }
      const parent = path.dirname(probe); if (parent === probe) break;
      tail.push(path.basename(probe)); probe = parent;
    }
    if (this.isSensitivePath(canonical)) { const e = new Error(`Access denied: sensitive file or .git internal blocked ("${rawPath}").`); e.hint = "Direct access to .env, private keys, credentials, and .git internals is blocked."; throw e; }
    if (!this.allowAllPaths) {
      const cNorm = normalizeFold(canonical);
      if (forWrite && !allowGovernanceWrite && (this.roots.includes(cNorm) || this.roots.some((r) => path.dirname(cNorm) === r && GOV_FILES.has(path.basename(cNorm).toLowerCase())))) {
        const e = new Error(`Write protected governance path: "${rawPath}".`); e.hint = "AGENTS.md, CLAUDE.md, and ACTIVE_SESSIONS.md are write-protected; use session_sync for ACTIVE_SESSIONS.md."; throw e;
      }
      let st = null; try { st = fs.lstatSync(canonical); } catch {}
      if (st?.isFile() && st.nlink > 1) throw new Error(`Access denied: hardlinked file (nlink=${st.nlink}) blocked: "${rawPath}".`);
    }
    if (cacheKey) { if (this._readCache.size >= 256) this._readCache.delete(this._readCache.keys().next().value); this._readCache.set(cacheKey, { val: canonical, exp: now + 1500 }); }
    return canonical;
  }
  assertTreeNoEscape(rootDir, maxNodes = 10000) {
    if (this.allowAllPaths) return;
    const stack = [this.resolve(rootDir)]; let visited = 0;
    while (stack.length && visited++ < maxNodes) {
      const cur = stack.pop(); let st; try { st = fs.lstatSync(cur); } catch { continue; }
      if (st.isSymbolicLink()) {
        let real; try { real = stripWinExtendedPrefix(fs.realpathSync.native(cur)); } catch { throw new Error(`Broken symlink: "${cur}"`); }
        if (!this.isInside(real)) throw new Error(`Access denied: nested symlink "${cur}" points outside allowedRoots -> "${real}".`);
      } else if (st.isFile() && st.nlink > 1) throw new Error(`Access denied: hardlinked file inside tree: "${cur}".`);
      else if (st.isDirectory()) { let ents = []; try { ents = fs.readdirSync(cur); } catch {} for (const n of ents) if (!DENIED_DIRS.has(n.toLowerCase())) stack.push(path.join(cur, n)); }
    }
  }
  guardBridgeArgs(serverName, toolName, args = {}, depth = 0) {
    if (this.allowAllPaths || !args || typeof args !== "object" || depth > 6) return args;
    if (Array.isArray(args)) return args.map((v) => (v && typeof v === "object") ? this.guardBridgeArgs(serverName, toolName, v, depth + 1) : v);
    const out = { ...args };
    for (const [k, v] of Object.entries(out)) {
      if (URL_KEYS.has(k) && typeof v === "string" && /^(?:file|javascript|vbscript):/i.test(v.trim())) {
        throw new Error(`Security policy: file:///script URLs are blocked in ${serverName}.${toolName}.`);
      } else if (PATH_KEYS.has(k) && typeof v === "string" && v.trim()) {
        if (k === "path" && !/[\\/]/.test(v) && !/^[a-zA-Z]:/.test(v)) continue;
        out[k] = (k === "screenshot_out_file" && this.internalRoots.some((ir) => isSubOrSame(normalizeFold(v), ir))) ? stripWinExtendedPrefix(path.resolve(v)) : this.resolve(v);
      } else if (v && typeof v === "object") {
        out[k] = this.guardBridgeArgs(serverName, toolName, v, depth + 1);
      }
    }
    return out;
  }
}

export class AuthAndOAuthGuard {
  constructor({ secretPath, bearerToken = "", requireBearerHeader = false, enableLocalSse = true, allowedHosts = [], oauthFile = "", windowMs = 300_000, maxFails = 15 }) {
    Object.assign(this, { secretPath, bearerToken, tokenFp: sha256Hex(bearerToken), requireBearerHeader: Boolean(requireBearerHeader), enableLocalSse: Boolean(enableLocalSse), oauthFile, windowMs, maxFails, _saveSeq: 0 });
    this.fails = new Map(); this.recoveryAt = new Map(); this.dcrHits = new Map();
    this.clients = new Map(); this.csrf = new Map(); this.codes = new Map(); this.tokens = new Map(); this.refreshIdx = new Map();
    this.allowedHosts = new Set(["127.0.0.1", "localhost", "[::1]", ...allowedHosts.map((h) => String(h || "").toLowerCase().trim()).filter(Boolean)]);
    if (oauthFile && fs.existsSync(oauthFile)) {
      try {
        const j = JSON.parse(fs.readFileSync(oauthFile, "utf8")), now = Date.now();
        for (const c of j.clients || []) this.clients.set(c.client_id, c);
        for (const t of j.tokens || []) if (t.api_token_fp === this.tokenFp && t.refresh_expires_at > now) { this.tokens.set(t.access_hash, t); this.refreshIdx.set(t.refresh_hash, t.access_hash); }
      } catch {}
    }
  }
  _saveOAuth() {
    if (!this.oauthFile) return;
    const tmp = `${this.oauthFile}.${process.pid}.${++this._saveSeq}.tmp`;
    fs.promises.writeFile(tmp, JSON.stringify({ clients: [...this.clients.values()].slice(-200), tokens: [...this.tokens.values()].slice(-500) }), { mode: 0o600 }).then(() => fs.promises.rename(tmp, this.oauthFile)).catch(() => { try { fs.rmSync(tmp, { force: true }); } catch {} });
  }
  extractClientKey(req) {
    const rem = req.socket?.remoteAddress || "unknown", loop = rem === "127.0.0.1" || rem === "::1" || rem === "::ffff:127.0.0.1";
    const xhh = String(req.headers["x-hyperhub-public-host"] || "").split(",")[0].trim().toLowerCase();
    if (loop && xhh && this.allowedHosts.has(xhh) && typeof req.headers["x-real-client-ip"] === "string" && req.headers["x-real-client-ip"].trim()) return `wkr:${req.headers["x-real-client-ip"].trim().slice(0, 64)}`;
    if (loop && req.headers["cf-ray"] && typeof req.headers["cf-connecting-ip"] === "string") return `cf:${req.headers["cf-connecting-ip"].trim().slice(0, 64)}`;
    if (loop && typeof req.headers["x-forwarded-for"] === "string" && (req.headers["tailscale-user-login"] || String(req.headers["x-forwarded-host"] || "").endsWith(".ts.net"))) {
      const p = req.headers["x-forwarded-for"].split(",").map((s) => s.trim()).filter(Boolean);
      if (p.length) return `ts:${p[p.length - 1].slice(0, 64)}`;
    }
    return loop ? "loopback" : rem;
  }
  isHostAllowed(rawHost) { const h = String(rawHost || "").split(":")[0].toLowerCase().trim(); return !h || this.allowedHosts.has(h) || h.endsWith(".trycloudflare.com") || h.endsWith(".ts.net"); }
  checkHostAndOrigin(req) {
    if (!this.isHostAllowed(req.headers.host)) return { ok: false, reason: `Disallowed Host header: ${req.headers.host}` };
    const o = req.headers.origin;
    if (o) {
      let parsed = null; try { parsed = new URL(o); } catch {}
      const oh = parsed ? parsed.hostname.toLowerCase() : "", isHttps = parsed?.protocol === "https:";
      const reqHost = String(req.headers.host || "").split(":")[0].toLowerCase().trim(), pubHost = String(req.headers["x-hyperhub-public-host"] || "").split(",")[0].split(":")[0].toLowerCase().trim();
      const sameSelfHttps = isHttps && Boolean(oh) && ((reqHost && oh === reqHost && this.isHostAllowed(reqHost)) || (pubHost && oh === pubHost && this.allowedHosts.has(pubHost)) || this.allowedHosts.has(oh));
      const trustedPlatform = /^(?:chrome-extension:\/\/|moz-extension:\/\/|https:\/\/([a-z0-9-]+\.)?(?:google\.com|googleapis\.com|claude\.ai|anthropic\.com)$|http:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?$)/i.test(o);
      if (!sameSelfHttps && !trustedPlatform) return { ok: false, reason: `Blocked Origin: ${o}` };
    }
    return { ok: true };
  }
  publicBaseUrl(req, configuredDomain = "", tunnelUrl = "", port = 28790) {
    const rem = req.socket?.remoteAddress || "", loop = rem === "127.0.0.1" || rem === "::1" || rem === "::ffff:127.0.0.1";
    if (loop) {
      const xhh = String(req.headers["x-hyperhub-public-host"] || "").split(",")[0].trim().toLowerCase();
      if (xhh && this.allowedHosts.has(xhh)) return `https://${xhh}`;
      const xfh = String(req.headers["x-forwarded-host"] || req.headers.host || "").split(",")[0].trim(), xfp = String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim().toLowerCase();
      if ((xfp === "https" || xfp === "http") && xfh && /^[A-Za-z0-9.\-:\[\]]{1,253}$/.test(xfh) && this.isHostAllowed(xfh)) return `${xfp}://${xfh}`;
    }
    if (configuredDomain) return `https://${configuredDomain}`;
    if (tunnelUrl) { try { return new URL(tunnelUrl).origin; } catch {} }
    const host = String(req.headers.host || `127.0.0.1:${port}`).trim();
    return `http://${this.isHostAllowed(host) ? host : `127.0.0.1:${port}`}`;
  }
  isValidBearer(tok) {
    if (!tok) return false;
    if (this.bearerToken && constantTimeEqual(tok, this.bearerToken)) return true;
    const rec = tok.startsWith("hh_at_") ? this.tokens.get(sha256Hex(tok)) : null;
    return Boolean(rec && rec.api_token_fp === this.tokenFp && rec.access_expires_at >= Date.now());
  }
  isRateLimited(key) {
    const now = Date.now(), arr = this.fails.get(key);
    if (!arr) return false;
    while (arr.length && now - arr[0] > this.windowMs) arr.shift();
    if (!arr.length) { this.fails.delete(key); this.recoveryAt.delete(key); return false; }
    return arr.length >= this.maxFails;
  }
  recordFailure(key) {
    if (this.fails.size >= 512 && !this.fails.has(key)) this.fails.delete(this.fails.keys().next().value);
    const arr = this.fails.get(key) || [], now = Date.now();
    arr.push(now); this.fails.set(key, arr);
    const lim = arr.length >= this.maxFails;
    if (lim && !this.recoveryAt.has(key)) this.recoveryAt.set(key, now);
    return lim;
  }
  verifyRequest(req, pathname, { allowSecretPath = false } = {}) {
    const key = this.extractClientKey(req), now = Date.now();
    const auth = String(req.headers.authorization || ""), bearer = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    const pathOk = allowSecretPath && this.secretPath && constantTimeEqual(pathname, this.secretPath);
    const valid = pathOk ? (!this.requireBearerHeader || this.isValidBearer(bearer)) : this.isValidBearer(bearer);
    if (this.isRateLimited(key)) {
      if (now - (this.recoveryAt.get(key) || 0) >= 2000) {
        if (valid) { this.fails.delete(key); this.recoveryAt.delete(key); return { ok: true, key }; }
        if (bearer || pathOk) this.recoveryAt.set(key, now);
      }
      return { ok: false, status: 429, key, error: "Too many failed auth attempts", hint: "Wait 2s and retry with a valid Bearer token." };
    }
    if (valid) return { ok: true, key };
    const lim = this.recordFailure(key);
    return { ok: false, status: lim ? 429 : 401, key, error: lim ? "Too many failed auth attempts" : "Unauthorized", hint: "Pass a valid Authorization: Bearer <token> or OAuth 2.1 access token." };
  }
  authorizeLocalSse(req, url) {
    const rem = req.socket?.remoteAddress || "";
    if (!this.enableLocalSse || !(rem === "127.0.0.1" || rem === "::1" || rem === "::ffff:127.0.0.1") || req.headers["cf-ray"] || req.headers["cf-connecting-ip"] || req.headers["x-forwarded-for"] || req.headers["x-hyperhub-public-host"]) return false;
    return !this.requireBearerHeader || this.isValidBearer(String(req.headers.authorization || "").replace(/^Bearer\s+/i, "").trim()) || this.isValidBearer(url.searchParams.get("token") || "");
  }
  static validateRedirectUri(uri) {
    if (typeof uri !== "string" || !uri.trim() || uri.length > 512 || /[\r\n\0\s]/.test(uri)) return false;
    let u; try { u = new URL(uri.trim()); } catch { return false; }
    const sc = u.protocol.replace(/:$/, "").toLowerCase();
    if (u.hash || ["javascript", "data", "vbscript", "file", "blob", "about"].includes(sc)) return false;
    return sc === "https" ? Boolean(u.host) : sc === "http" ? ["localhost", "127.0.0.1", "[::1]", "::1"].includes(u.hostname.toLowerCase()) : /^[a-z][a-z0-9+.-]{1,31}$/.test(sc);
  }
  registerClient(ip, clientName, redirectUris) {
    const now = Date.now(), hits = (this.dcrHits.get(ip) || []).filter((t) => now - t < 300_000);
    if (hits.length >= 20) return { error: "rate_limited" };
    hits.push(now); this.dcrHits.set(ip, hits);
    const id = `hh_cli_${crypto.randomBytes(12).toString("hex")}`;
    const rec = { client_id: id, client_name: String(clientName || "Remote MCP Client").slice(0, 120), client_id_issued_at: Math.floor(now / 1000), redirect_uris: redirectUris, grant_types: ["authorization_code", "refresh_token"], response_types: ["code"], token_endpoint_auth_method: "none" };
    this.clients.set(id, rec); this._saveOAuth();
    return rec;
  }
  createCsrf(cid, uri, chal) { const raw = crypto.randomBytes(24).toString("base64url"); this.csrf.set(sha256Hex(raw), { bind: sha256Hex(`${cid}\n${uri}\n${chal}`), exp: Date.now() + 600_000 }); return raw; }
  consumeCsrf(raw, cid, uri, chal) { if (!raw) return false; const h = sha256Hex(raw), r = this.csrf.get(h); this.csrf.delete(h); return Boolean(r && r.exp >= Date.now() && constantTimeEqual(r.bind, sha256Hex(`${cid}\n${uri}\n${chal}`))); }
  createCode({ clientId, redirectUri, codeChallenge, scope = "mcp:tools", resource = "" }) { const raw = crypto.randomBytes(32).toString("base64url"); this.codes.set(sha256Hex(raw), { clientId, redirectUri, codeChallenge, scope, resource, fp: this.tokenFp, exp: Date.now() + 300_000 }); return raw; }
  exchangeCode({ code, clientId, redirectUri, codeVerifier }) {
    if (!code || !codeVerifier || codeVerifier.length < 43 || codeVerifier.length > 128 || /[^\x20-\x7e]/.test(codeVerifier)) return null;
    const h = sha256Hex(code), r = this.codes.get(h); this.codes.delete(h);
    if (!r || r.exp < Date.now() || r.fp !== this.tokenFp || r.clientId !== clientId || (redirectUri && r.redirectUri !== redirectUri)) return null;
    if (!constantTimeEqual(crypto.createHash("sha256").update(codeVerifier, "ascii").digest("base64url"), r.codeChallenge)) return null;
    return this._issue(r.clientId, r.scope, r.resource);
  }
  refresh({ refreshToken, clientId = "" }) {
    const rh = refreshToken ? sha256Hex(refreshToken) : "", ah = rh ? this.refreshIdx.get(rh) : "";
    if (!ah) return null;
    const r = this.tokens.get(ah); this.tokens.delete(ah); this.refreshIdx.delete(rh);
    if (!r || r.refresh_expires_at < Date.now() || r.api_token_fp !== this.tokenFp || (clientId && r.client_id !== clientId)) { this._saveOAuth(); return null; }
    return this._issue(r.client_id, r.scope, r.resource);
  }
  _issue(clientId, scope, resource) {
    const now = Date.now(), at = `hh_at_${crypto.randomBytes(24).toString("hex")}`, rt = `hh_rt_${crypto.randomBytes(24).toString("hex")}`, ah = sha256Hex(at), rh = sha256Hex(rt);
    this.tokens.set(ah, { access_hash: ah, refresh_hash: rh, client_id: clientId, scope: scope || "mcp:tools", resource, api_token_fp: this.tokenFp, access_expires_at: now + 86_400_000, refresh_expires_at: now + 30 * 86_400_000 });
    this.refreshIdx.set(rh, ah); this._saveOAuth();
    return { access_token: at, token_type: "Bearer", expires_in: 86400, refresh_token: rt, scope: scope || "mcp:tools" };
  }
}

export function pickSafeDefaultRoot(baseDir, repoRoot = "") {
  const home = normalizeFold(os.homedir()), cwd = normalizeFold(process.cwd()), rootDrive = normalizeFold(path.parse(cwd).root), selfNorm = repoRoot ? normalizeFold(repoRoot) : "";
  if (cwd !== home && cwd !== rootDrive && (!selfNorm || !isSubOrSame(cwd, selfNorm))) return process.cwd();
  const safeWorkspace = path.join(baseDir, "workspace"); fs.mkdirSync(safeWorkspace, { recursive: true });
  return safeWorkspace;
}
