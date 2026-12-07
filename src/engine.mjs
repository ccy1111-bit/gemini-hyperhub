import crypto from "node:crypto";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { redactSecrets, safeChildEnv } from "./security.mjs";

const BUNDLED_WIN_RG = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "vendor", "win64", "rg.exe");
const PEM_BEGIN_BYTES = Buffer.from("-----BEGIN "), PEM_BEGIN_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/, PEM_END_RE = /-----END [A-Z0-9 ]*PRIVATE KEY-----/;
export const DEFAULT_EXCLUDES = [".git", ".worktrees", "node_modules", "library", "temp", "build", "dist", "target", ".next", ".nuxt", "__pycache__", ".venv", "venv", "tmp_captures", "_backup", "trash"];
const DENY_GLOBS = [".env", ".env.*", "*.env", ".envrc", "*.pem", "*.key", "*.ppk", "*.p12", "*.pfx", "id_rsa*", "id_ed25519*", ".npmrc", ".pypirc", ".netrc", ".git-credentials", "mcp_config.json"];
const DENY_FILE_RE = /^(?:\.env(?:\..+)?|.*\.env|\.envrc|.*\.(?:pem|key|ppk|p12|pfx)|id_(?:rsa|ed25519|ecdsa).*|\.(?:npmrc|pypirc|netrc|git-credentials)|mcp_config\.json)$/i;
const OUTLINE_PATS = [
  ["class", /^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?(?:public\s+|private\s+)?class\s+([A-Za-z_$][\w$]*)/],
  ["interface", /^\s*(?:export\s+)?(?:interface|type|enum|struct|trait)\s+([A-Za-z_$][\w$]*)/],
  ["function", /^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s+([A-Za-z_$][\w$]*)\s*\(/],
  ["def", /^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/], ["func", /^\s*func\s+(?:\([^)]+\)\s+)?([A-Za-z_]\w*)\s*\(/],
  ["const_fn", /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>/],
  ["method", /^\s*(?:public|private|protected|static|async|override|readonly|\s){0,3}(?:get\s+|set\s+)?([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*(?::\s*[^={]+)?\s*\{/],
  ["ps_fn", /^\s*function\s+([A-Za-z_-][\w-]*)/i]
];
const OUTLINE_SKIP = new Set(["if", "for", "while", "switch", "catch", "constructor", "return", "else", "try"]);

let cachedRg;
async function getRgBinary() {
  if (cachedRg !== undefined) return cachedRg;
  if (process.env.RIPGREP_PATH && fs.existsSync(process.env.RIPGREP_PATH)) return (cachedRg = process.env.RIPGREP_PATH);
  if (process.platform === "win32" && fs.existsSync(BUNDLED_WIN_RG)) return (cachedRg = BUNDLED_WIN_RG);
  try { const m = await import("@vscode/ripgrep"); if (m?.rgPath && fs.existsSync(m.rgPath)) return (cachedRg = m.rgPath); } catch {}
  return (cachedRg = "rg");
}

export function writeFileAtomicSync(targetPath, data) {
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  const tmp = `${targetPath}.hh_${process.pid}_${crypto.randomBytes(4).toString("hex")}.tmp`;
  try { fs.writeFileSync(tmp, data); fs.renameSync(tmp, targetPath); } catch (e) { try { fs.rmSync(tmp, { force: true }); } catch {} throw e; }
}

export function spawnCollect(exe, args, { cwd, env, timeoutMs = 15000, maxBytes = 4 * 1024 * 1024 } = {}) {
  return new Promise((resolve, reject) => {
    let settled = false, timedOut = false, outLen = 0, errLen = 0;
    const out = [], err = [], d1 = new StringDecoder("utf8"), d2 = new StringDecoder("utf8");
    const child = spawn(exe, args, { cwd, env: env || safeChildEnv(cwd), windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    const done = (e, code) => {
      if (settled) return; settled = true; if (timer) clearTimeout(timer);
      const stdout = out.join("") + d1.end(), stderr = err.join("") + d2.end();
      if (timedOut || e) { const ex = e || new Error(`Timed out after ${timeoutMs}ms`); ex.code = timedOut ? 124 : 1; ex.stdout = stdout; ex.stderr = stderr; return reject(ex); }
      resolve({ code: code ?? 0, stdout, stderr });
    };
    const timer = timeoutMs > 0 ? setTimeout(() => { timedOut = true; try { child.kill("SIGKILL"); } catch {} done(null, 124); }, timeoutMs) : null;
    timer?.unref?.();
    child.stdout.on("data", (b) => { if (outLen < maxBytes) { const s = b.subarray(0, Math.min(b.length, maxBytes - outLen)); out.push(d1.write(s)); outLen += s.length; } else try { child.kill("SIGTERM"); } catch {} });
    child.stderr.on("data", (b) => { if (errLen < maxBytes) { const s = b.subarray(0, Math.min(b.length, maxBytes - errLen)); err.push(d2.write(s)); errLen += s.length; } });
    child.on("error", (e) => done(e, 1)); child.on("close", (c) => done(null, c));
  });
}

function streamRgLines(rg, args, { cwd, timeoutMs = 10000, onLine }) {
  return new Promise((resolve, reject) => {
    let settled = false, aborted = false, errStr = "", chunks = [], len = 0, overHead = null, overTail = Buffer.alloc(0);
    const child = spawn(rg, args, { cwd, env: safeChildEnv(cwd, {}, false), windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    const done = (e, code) => { if (settled) return; settled = true; clearTimeout(timer); if (e) return reject(e); if (!aborted && (code ?? 0) >= 2) return reject(new Error(errStr.trim() || `ripgrep error (code=${code})`)); resolve(); };
    const timer = setTimeout(() => { try { child.kill("SIGKILL"); } catch {} done(new Error("ripgrep timed out"), 124); }, timeoutMs); timer.unref?.();
    const emit = () => {
      if (aborted) return;
      const go = overHead ? onLine(overHead.toString("utf8"), true, overTail.toString("utf8")) : len > 0 ? onLine((chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, len)).toString("utf8").replace(/\r$/, ""), false, "") : true;
      chunks = []; len = 0; overHead = null; overTail = Buffer.alloc(0);
      if (go === false) { aborted = true; try { child.kill(); } catch {} done(null, 0); }
    };
    const feed = (s) => {
      if (!s.length || aborted) return;
      if (overHead) { overTail = s.length >= 1024 ? Buffer.from(s.subarray(s.length - 1024)) : Buffer.concat([overTail, s]).subarray(-1024); return; }
      if (len + s.length > 32768) { overHead = Buffer.concat([...chunks, s.subarray(0, Math.max(0, 4096 - len))]).subarray(0, 4096); overTail = Buffer.from(s.subarray(-Math.min(1024, s.length))); chunks = []; len = 0; }
      else { chunks.push(Buffer.from(s)); len += s.length; }
    };
    child.stdout.on("data", (buf) => { let off = 0; while (!aborted && off < buf.length) { const nl = buf.indexOf(0x0a, off); if (nl === -1) { feed(buf.subarray(off)); break; } feed(buf.subarray(off, nl)); emit(); off = nl + 1; } });
    child.stderr.on("data", (b) => { if (errStr.length < 4096) errStr += b.toString("utf8"); });
    child.on("error", (e) => done(e, 1)); child.on("close", (c) => { if (!aborted && (len > 0 || overHead)) emit(); done(null, c); });
  });
}

export function waterFillQuota(items, getLen, maxTotal, minFloor = 80) {
  const alloc = new Map(), total = items.reduce((s, it) => s + getLen(it), 0);
  if (total <= maxTotal) { for (const it of items) alloc.set(it, getLen(it)); return alloc; }
  const sorted = [...items].sort((a, b) => getLen(a) - getLen(b)); let rem = maxTotal;
  for (let i = 0; i < sorted.length; i++) { const g = Math.min(getLen(sorted[i]), Math.max(minFloor, Math.floor(rem / (sorted.length - i)))); alloc.set(sorted[i], g); rem = Math.max(0, rem - g); }
  return alloc;
}

export function detectTextEncodingMeta(buf) {
  const hasBom = buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf, body = hasBom ? buf.subarray(3) : buf;
  const sample = body.subarray(0, Math.min(body.length, 65536)); let crlf = 0, bareLf = 0, pos = 0;
  while ((pos = sample.indexOf(0x0a, pos)) !== -1) { (pos > 0 && sample[pos - 1] === 0x0d) ? crlf++ : bareLf++; pos++; }
  return { hasBom, dominantCrlf: crlf > 0 && crlf >= bareLf, mixedEol: crlf > 0 && bareLf > 0, rawText: body.toString("utf8") };
}

function applyHunks(rawText, dominantCrlf, edits, label = "") {
  const planned = [];
  for (let i = 0; i < edits.length; i++) {
    const e = edits[i]; if (!e?.target) throw new Error(`Edit #${i + 1}: target required.`);
    let matched = null, offsets = [];
    for (const c of new Set([e.target, e.target.replace(/\r\n/g, "\n").replace(/\n/g, "\r\n"), e.target.replace(/\r\n/g, "\n")])) {
      let pos = 0; const found = []; while ((pos = rawText.indexOf(c, pos)) !== -1) { found.push(pos); pos += c.length; }
      if (found.length) { matched = c; offsets = found; break; }
    }
    if (!offsets.length) return { ok: false, error: `Edit #${i + 1}${label}: target text not found.`, matchCount: 0 };
    if (offsets.length > 1 && !e.replaceAll) return { ok: false, error: `Edit #${i + 1}${label}: target matched ${offsets.length} times; set replaceAll=true.`, matchCount: offsets.length };
    const useCrlf = matched.includes("\r\n") || (!matched.includes("\n") && dominantCrlf), rep = String(e.replacement ?? "").replace(/\r\n/g, "\n"), finalRep = useCrlf ? rep.replace(/\n/g, "\r\n") : rep;
    for (const start of (e.replaceAll ? offsets : [offsets[0]])) planned.push({ idx: i + 1, start, end: start + matched.length, replacement: finalRep });
  }
  planned.sort((a, b) => a.start - b.start || a.end - b.end);
  for (let i = 1; i < planned.length; i++) if (planned[i].start < planned[i - 1].end) return { ok: false, error: `Conflicting overlapping edits (#${planned[i - 1].idx} and #${planned[i].idx})${label}.`, matchCount: 0 };
  let out = "", cur = 0; for (const h of planned) { out += rawText.slice(cur, h.start) + h.replacement; cur = h.end; }
  return { ok: true, text: out + rawText.slice(cur), replacedCount: planned.length, eol: dominantCrlf ? "CRLF" : "LF" };
}

export function editFileSafe({ filePath, target, replacement, replaceAll = false, dryRun = false }) {
  if (!fs.existsSync(filePath)) throw new Error(`File not found: ${filePath}`);
  const buf = fs.readFileSync(filePath), meta = detectTextEncodingMeta(buf), app = applyHunks(meta.rawText, meta.dominantCrlf, [{ target, replacement, replaceAll }]);
  if (!app.ok) return app;
  const body = Buffer.from(app.text, "utf8"), outBuf = meta.hasBom ? Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), body]) : body;
  if (!dryRun) writeFileAtomicSync(filePath, outBuf);
  return { ok: true, dryRun, filePath, replacedCount: app.replacedCount, preservedEol: meta.mixedEol ? "MIXED_PRESERVED" : app.eol, preservedBom: meta.hasBom, bytesBefore: buf.length, bytesAfter: outBuf.length };
}

export function batchEditSafe(edits, resolvePath, { dryRun = false } = {}) {
  if (!Array.isArray(edits) || !edits.length || edits.length > 30) throw new Error("edits must contain 1..30 items.");
  const isWin = process.platform === "win32", grouped = new Map();
  for (const it of edits) { const res = resolvePath(it.filePath, { forWrite: true }), k = isWin ? res.toLowerCase() : res; if (!grouped.has(k)) grouped.set(k, { filePath: res, items: [] }); grouped.get(k).items.push(it); }
  const staged = [];
  for (const g of grouped.values()) {
    const origBuf = fs.readFileSync(g.filePath), meta = detectTextEncodingMeta(origBuf), app = applyHunks(meta.rawText, meta.dominantCrlf, g.items, ` (${g.filePath})`);
    if (!app.ok) throw new Error(`${app.error} Atomic batch aborted.`);
    const body = Buffer.from(app.text, "utf8"), outBuf = meta.hasBom ? Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), body]) : body;
    staged.push({ filePath: g.filePath, origBuf, outBuf, editsApplied: app.replacedCount, preservedEol: meta.mixedEol ? "MIXED_PRESERVED" : app.eol, preservedBom: meta.hasBom });
  }
  const committed = [];
  try { if (!dryRun) for (const s of staged) { writeFileAtomicSync(s.filePath, s.outBuf); committed.push(s); } }
  catch (e) { for (let i = committed.length - 1; i >= 0; i--) try { writeFileAtomicSync(committed[i].filePath, committed[i].origBuf); } catch {} throw new Error(`Batch commit failed (${e.message}); rolled back.`); }
  return { ok: true, dryRun, totalEdits: edits.length, files: staged.map((s) => ({ filePath: s.filePath, editsApplied: s.editsApplied, preservedEol: s.preservedEol, preservedBom: s.preservedBom, bytesBefore: s.origBuf.length, bytesAfter: s.outBuf.length })) };
}

const READ_SLAB = Buffer.allocUnsafe(65536);
export function readFileRangeSafe(filePath, startLine = 1, endLine = 250, { redact = true, extraSecrets = [] } = {}) {
  const st = fs.statSync(filePath);
  if (!st.isFile()) throw new Error(`Not a regular file: ${filePath}`);
  if (st.size === 0) return { startLine: 1, endLine: 0, totalLines: 0, hasMore: false, nextStartLine: null, lines: [] };
  const s = Math.max(1, startLine), e = Math.max(s, endLine), dec = new StringDecoder("utf8"), collected = [];
  let pos = 0, lineNo = 1, leftover = "", inPem = false, hasMore = false, rawSkipped = false;
  const fd = fs.openSync(filePath, "r");
  try {
    while (pos < st.size) {
      const n = fs.readSync(fd, READ_SLAB, 0, Math.min(READ_SLAB.length, st.size - pos), pos); if (n <= 0) break;
      if (pos === 0 && READ_SLAB.subarray(0, Math.min(n, 4096)).includes(0)) throw new Error("Binary file refused (use read_image for images).");
      let cur = (pos === 0 && n >= 3 && READ_SLAB[0] === 0xef && READ_SLAB[1] === 0xbb && READ_SLAB[2] === 0xbf) ? 3 : 0; pos += n;
      if (lineNo < s && !inPem && !READ_SLAB.subarray(cur, n).includes(PEM_BEGIN_BYTES)) {
        leftover = ""; dec.end();
        while (lineNo < s && cur < n) { const nl = READ_SLAB.indexOf(0x0a, cur); if (nl === -1 || nl >= n) { cur = n; break; } lineNo++; cur = nl + 1; }
        if (cur >= n) { rawSkipped = true; continue; } rawSkipped = false;
      } else if (rawSkipped) { while (cur < n && (READ_SLAB[cur] & 0xc0) === 0x80) cur++; rawSkipped = false; }
      const parts = (leftover + dec.write(READ_SLAB.subarray(cur, n))).split(/\r?\n/); leftover = parts.pop() ?? "";
      for (const ln of parts) {
        const b = PEM_BEGIN_RE.test(ln), f = PEM_END_RE.test(ln); if (b) inPem = true;
        if (lineNo >= s && lineNo <= e) collected.push((redact && (inPem || b || f)) ? "[REDACTED_SECRET]" : (redact ? redactSecrets(ln, extraSecrets) : ln));
        if (f) inPem = false;
        if (++lineNo > e) { hasMore = true; break; }
      }
      if (lineNo > e) break;
    }
    if (lineNo <= e) {
      const tail = leftover + dec.end();
      if (tail.length > 0) { const b = PEM_BEGIN_RE.test(tail), f = PEM_END_RE.test(tail); collected.push((redact && (inPem || b || f)) ? "[REDACTED_SECRET]" : (redact ? redactSecrets(tail, extraSecrets) : tail)); lineNo++; }
    }
  } finally { fs.closeSync(fd); }
  const actualEnd = collected.length ? s + collected.length - 1 : s;
  return { startLine: s, endLine: actualEnd, totalLines: hasMore ? `>${actualEnd}` : lineNo - 1, hasMore, nextStartLine: hasMore ? actualEnd + 1 : null, lines: collected };
}

export function readImageSafe(filePath, maxBytes = 4 * 1024 * 1024) {
  const st = fs.statSync(filePath);
  if (!st.isFile() || st.size <= 0 || st.size > maxBytes) throw new Error("Invalid or oversized image file (limit 4 MiB).");
  const b = fs.readFileSync(filePath), ext = path.extname(filePath).toLowerCase();
  const mimeType = (ext === ".png" && b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) ? "image/png"
    : ((ext === ".jpg" || ext === ".jpeg") && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) ? "image/jpeg"
    : (ext === ".gif" && /^GIF8[79]a$/.test(b.subarray(0, 6).toString())) ? "image/gif"
    : (ext === ".webp" && b.length >= 12 && b.subarray(0, 4).toString() === "RIFF" && b.subarray(8, 12).toString() === "WEBP") ? "image/webp" : null;
  if (!mimeType) throw new Error("Unsupported or signature-mismatched image (expected PNG, JPEG, WebP, or GIF).");
  return { filePath, mimeType, bytes: b.length, dataBase64: b.toString("base64") };
}

export function readTailLinesSafe(filePath, tailLines = 20, maxWin = 512 * 1024) {
  const st = fs.statSync(filePath); if (st.size === 0) return [];
  const rb = Math.min(st.size, maxWin), sp = st.size - rb, buf = Buffer.allocUnsafe(rb), fd = fs.openSync(filePath, "r");
  try { fs.readSync(fd, buf, 0, rb, sp); } finally { fs.closeSync(fd); }
  let off = 0; if (sp > 0) while (off < buf.length && (buf[off] & 0xc0) === 0x80) off++;
  let txt = buf.subarray(off).toString("utf8");
  if (sp > 0) { const nl = txt.indexOf("\n"); if (nl >= 0) txt = txt.slice(nl + 1); }
  return txt.trim().split(/\r?\n/).filter(Boolean).slice(-tailLines);
}

const globRe = (g) => new RegExp(`^${g.replace(/\\/g, "/").replace(/^\.\//, "").replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*\*\//g, "(?:.+/)?").replace(/\*/g, "[^/]*").replace(/\?/g, "[^/]")}$`, "i");
function walkFallback(rootDir, exSet, fileRe, onFile) {
  const stack = [rootDir]; let vis = 0;
  while (stack.length && vis < 10000) {
    const cur = stack.pop(); let ents = []; try { ents = fs.readdirSync(cur, { withFileTypes: true }); } catch { continue; }
    for (let i = ents.length - 1; i >= 0; i--) {
      const e = ents[i]; if (e.isSymbolicLink()) continue;
      const full = path.join(cur, e.name);
      if (e.isDirectory()) { if (!exSet.has(e.name.toLowerCase())) stack.push(full); }
      else if (e.isFile() && !DENY_FILE_RE.test(e.name)) { const rel = path.relative(rootDir, full).replace(/\\/g, "/"); if ((!fileRe || fileRe.test(e.name) || fileRe.test(rel)) && (++vis, onFile(full, rel) === false)) return true; }
    }
  }
  return false;
}

export async function findFilesFast({ rootDir, pattern = "*", maxResults = 100, excludeDirs = [] }) {
  if (!fs.existsSync(rootDir)) throw new Error(`Directory not found: ${rootDir}`);
  const rg = await getRgBinary(), exSet = new Set([...DEFAULT_EXCLUDES, ...excludeDirs].map((s) => s.toLowerCase()));
  const args = ["--files", "--hidden", "--color", "never", ...[...exSet].flatMap((ex) => ["-g", `!**/${ex}/**`]), ...DENY_GLOBS.flatMap((d) => ["--iglob", `!${d}`])];
  if (pattern && pattern !== "*") args.push("-g", pattern.includes("/") ? pattern : `**/${pattern}`);
  const files = []; let truncated = false;
  try {
    await streamRgLines(rg, args, { cwd: rootDir, onLine: (ln) => { if (!ln) return true; if (files.length >= maxResults) { truncated = true; return false; } files.push(ln.replace(/\\/g, "/")); return true; } });
    return { rootDir, engine: "ripgrep", pattern, count: files.length, truncated, files };
  } catch (e) {
    if (e?.code !== "ENOENT") throw e;
    truncated = walkFallback(rootDir, exSet, pattern !== "*" ? globRe(pattern.includes("/") ? pattern : `**/${pattern}`) : null, (_, rel) => files.length >= maxResults ? false : (files.push(rel), true));
    return { rootDir, engine: "js-fallback", pattern, count: files.length, truncated, files };
  }
}

function parseRgJson(raw, isOver, tail, secrets) {
  if (isOver) {
    const pm = raw.match(/"path":\{"text":"((?:\\.|[^"\\])*)"/), lm = (tail || raw).match(/"line_number":(\d+)/), tm = raw.match(/"lines":\{"text":"((?:\\.|[^"\\]){0,220})/);
    return pm ? `${JSON.parse(`"${pm[1]}"`).replace(/\\/g, "/")}:${lm ? lm[1] : 1}: ${redactSecrets(tm ? tm[1].replace(/\\n|\\r/g, " ").trim() : "", secrets)} ...[>32KiB truncated]` : null;
  }
  let evt; try { evt = JSON.parse(raw); } catch { return null; }
  if (evt.type !== "match" && evt.type !== "context") return null;
  const sep = evt.type === "match" ? ":" : "-";
  return `${(evt.data?.path?.text || "").replace(/\\/g, "/")}${sep}${evt.data?.line_number ?? 0}${sep} ${redactSecrets((evt.data?.lines?.text || "").replace(/\r?\n$/, "").trim().slice(0, 220), secrets)}`;
}

export async function grepSearchFast({ rootDir, query, isRegex = false, caseSensitive = false, fileGlob = "*", maxResults = 80, excludeDirs = [], contextLines = 0, filesOnly = false, extraSecrets = [] }) {
  if (!fs.existsSync(rootDir)) throw new Error(`Directory not found: ${rootDir}`);
  if (!query || typeof query !== "string") throw new Error("query required.");
  const rg = await getRgBinary(), ctx = Math.max(0, Math.min(5, Number(contextLines) || 0)), exSet = new Set([...DEFAULT_EXCLUDES, ...excludeDirs].map((s) => s.toLowerCase()));
  const args = ["--hidden", "--no-heading", "--color", "never", "--max-filesize", "2M", ...(isRegex ? [] : ["-F"]), ...(caseSensitive ? [] : ["-i"]), ...[...exSet].flatMap((ex) => ["-g", `!**/${ex}/**`]), ...DENY_GLOBS.flatMap((d) => ["--iglob", `!${d}`])];
  if (fileGlob && fileGlob !== "*") args.push("-g", fileGlob.includes("/") ? fileGlob : `**/${fileGlob}`);
  args.push(...(filesOnly ? ["-l"] : ["--json", ...(ctx > 0 ? ["-C", String(ctx)] : [])]), "--", query);
  const matches = []; let truncated = false;
  try {
    await streamRgLines(rg, args, { cwd: rootDir, onLine: (ln, ov, tail) => { const f = filesOnly ? ln.replace(/\\/g, "/") : parseRgJson(ln, ov, tail, extraSecrets); if (!f) return true; if (matches.length >= maxResults) { truncated = true; return false; } matches.push(f); return true; } });
    return { rootDir, engine: "ripgrep", query, matchCount: matches.length, truncated, matches };
  } catch (e) {
    if (e?.code !== "ENOENT") throw e;
    const re = new RegExp(isRegex ? query : query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), caseSensitive ? "" : "i");
    truncated = walkFallback(rootDir, exSet, fileGlob !== "*" ? globRe(fileGlob.includes("/") ? fileGlob : `**/${fileGlob}`) : null, (full, rel) => {
      const b = fs.readFileSync(full); if (b.length > 2097152 || b.subarray(0, 4096).includes(0)) return true;
      const lines = b.toString("utf8").split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) if (re.test(lines[i].slice(0, 4096))) { if (matches.length >= maxResults) return false; matches.push(filesOnly ? rel : `${rel}:${i + 1}: ${redactSecrets(lines[i].trim().slice(0, 220), extraSecrets)}`); if (filesOnly) break; }
      return true;
    });
    return { rootDir, engine: "js-fallback", query, matchCount: matches.length, truncated, matches };
  }
}

export function codeOutlineFast(filePath, { maxItems = 200, maxChars = 12000 } = {}) {
  const raw = fs.readFileSync(filePath, "utf8").replace(/^\uFEFF/, ""), lines = raw.split(/\r?\n/), ext = path.extname(filePath).toLowerCase(), items = [];
  if (ext === ".json") {
    try { const obj = JSON.parse(raw); if (obj && typeof obj === "object" && !Array.isArray(obj)) { const kl = new Map(); lines.forEach((l, i) => { const m = l.match(/^\s*"([^"\\]+)"\s*:/); if (m && !kl.has(m[1])) kl.set(m[1], i + 1); }); for (const k of Object.keys(obj).slice(0, maxItems)) { const v = obj[k]; items.push({ line: kl.get(k) ?? 1, kind: "key", text: `${k}: ${Array.isArray(v) ? `array(${v.length})` : (v === null ? "null" : typeof v)}` }); } } } catch {}
  } else if (ext === ".md" || ext === ".markdown") {
    for (let i = 0; i < lines.length && items.length < maxItems; i++) { const m = lines[i].match(/^(#{1,4})\s+(.+?)\s*$/); if (m) items.push({ line: i + 1, kind: `h${m[1].length}`, text: m[0].slice(0, 120) }); }
  } else {
    for (let i = 0; i < lines.length && items.length < maxItems; i++) { const t = lines[i].trim(); if (!t || t.startsWith("//") || t.startsWith("*")) continue; for (const [kind, re] of OUTLINE_PATS) { const m = lines[i].match(re); if (m) { if (kind !== "method" || !OUTLINE_SKIP.has(m[1])) items.push({ line: i + 1, kind, text: t.slice(0, 120) }); break; } } }
  }
  const full = items.map((it) => `L${it.line} [${it.kind}] ${it.text}`).join("\n");
  return { filePath, totalLines: lines.length, symbolCount: items.length, truncated: full.length > maxChars, outline: (full.length > maxChars ? full.slice(0, maxChars) + "\n... [outline truncated]" : full) || "(no structural symbols detected)" };
}

export function batchReadFast(items, resolvePath, { maxTotalChars = 16000, extraSecrets = [] } = {}) {
  const prep = items.slice(0, 15).map((it) => { const s = Math.max(1, it.startLine || 1), e = Math.max(s, it.endLine || s + 120); try { const p = resolvePath(it.filePath), r = readFileRangeSafe(p, s, e, { extraSecrets }); return { ok: true, filePath: p, startLine: r.startLine, endLine: r.endLine, totalLines: r.totalLines, body: r.lines.map((l, i) => `${r.startLine + i}: ${l}`).join("\n") }; } catch (err) { return { ok: false, filePath: it.filePath, error: err.message }; } });
  const quotas = waterFillQuota(prep.filter((p) => p.ok), (p) => p.body.length, maxTotalChars, 80); let totalReturnedChars = 0;
  const results = prep.map((p) => { if (!p.ok) return p; const q = quotas.get(p) ?? 0, tr = p.body.length > q; let content = p.body; if (tr) { let cut = content.slice(0, q); const nl = cut.lastIndexOf("\n"); if (nl > q * 0.7) cut = cut.slice(0, nl); content = `${cut}\n... [fair-quota truncated]`; } totalReturnedChars += content.length; return { ok: true, filePath: p.filePath, startLine: p.startLine, endLine: p.endLine, totalLines: p.totalLines, truncated: tr, content }; });
  return { count: results.length, maxTotalChars, totalReturnedChars, results };
}

export function batchOutlineFast(filePaths, resolvePath, { maxItemsPerFile = 60, maxTotalChars = 16000 } = {}) {
  const prep = filePaths.slice(0, 40).map((raw) => { try { return { ok: true, res: codeOutlineFast(resolvePath(raw), { maxItems: maxItemsPerFile, maxChars: maxTotalChars }) }; } catch (e) { return { ok: false, filePath: raw, error: e.message }; } });
  const quotas = waterFillQuota(prep.filter((p) => p.ok), (p) => p.res.outline.length, maxTotalChars, 80); let usedChars = 0;
  const results = prep.map((p) => { if (!p.ok) return p; const q = quotas.get(p) ?? 0, tr = p.res.outline.length > q, outline = tr ? p.res.outline.slice(0, q) + "\n... [fair-quota truncated]" : p.res.outline; usedChars += outline.length; return { ok: true, ...p.res, truncated: p.res.truncated || tr, outline }; });
  return { count: results.length, usedChars, maxTotalChars, results };
}

export async function batchSearchFast(queries, resolvePath, { maxTotalChars = 16000, extraSecrets = [] } = {}) {
  const sliced = queries.slice(0, 10), pre = new Map(), groups = new Map();
  sliced.forEach((q, idx) => { if (q.kind === "grep" && q.query && !q.isRegex && !q.contextLines && !q.filesOnly) { try { const rootDir = resolvePath(q.rootDir), k = `${rootDir}|${Boolean(q.caseSensitive)}|${q.fileGlob || "*"}`; if (!groups.has(k)) groups.set(k, { rootDir, caseSensitive: Boolean(q.caseSensitive), fileGlob: q.fileGlob || "*", items: [] }); groups.get(k).items.push({ idx, query: q.query, maxResults: q.maxResults || 40 }); } catch {} } });
  const rg = await getRgBinary();
  await Promise.all([...groups.values()].filter((g) => g.items.length >= 2).map(async (g) => {
    const args = ["--hidden", "--no-heading", "--color", "never", "--max-filesize", "2M", "-F", "--json", ...(g.caseSensitive ? [] : ["-i"]), ...DEFAULT_EXCLUDES.flatMap((ex) => ["-g", `!**/${ex}/**`]), ...DENY_GLOBS.flatMap((d) => ["--iglob", `!${d}`]), ...(g.fileGlob !== "*" ? ["-g", g.fileGlob.includes("/") ? g.fileGlob : `**/${g.fileGlob}`] : []), ...g.items.flatMap((it) => ["-e", it.query])];
    const buckets = new Map(g.items.map((it) => [it.idx, []]));
    try {
      await streamRgLines(rg, args, { cwd: g.rootDir, onLine: (raw, ov) => {
        if (!raw || ov) return true; let evt; try { evt = JSON.parse(raw); } catch { return true; }
        if (evt.type !== "match") return true;
        const txt = evt.data?.lines?.text || "", hay = g.caseSensitive ? txt : txt.toLowerCase(), fmt = `${(evt.data?.path?.text || "").replace(/\\/g, "/")}:${evt.data?.line_number ?? 0}: ${redactSecrets(txt.replace(/\r?\n$/, "").trim().slice(0, 220), extraSecrets)}`;
        for (const it of g.items) { const b = buckets.get(it.idx); if (b.length < it.maxResults && hay.includes(g.caseSensitive ? it.query : it.query.toLowerCase())) b.push(fmt); }
        return !g.items.every((it) => buckets.get(it.idx).length >= it.maxResults);
      } });
      for (const it of g.items) { const m = buckets.get(it.idx), d = { rootDir: g.rootDir, engine: "ripgrep-coalesced", query: it.query, matchCount: m.length, truncated: m.length >= it.maxResults, matches: m }; pre.set(it.idx, { ok: true, kind: "grep", data: d, rawLen: JSON.stringify(d).length + 32 }); }
    } catch {}
  }));
  const prep = await Promise.all(sliced.map(async (q, idx) => {
    if (pre.has(idx)) return pre.get(idx);
    try {
      const rootDir = resolvePath(q.rootDir);
      const data = q.kind === "grep" ? await grepSearchFast({ rootDir, query: q.query, isRegex: Boolean(q.isRegex), caseSensitive: Boolean(q.caseSensitive), fileGlob: q.fileGlob || "*", maxResults: q.maxResults || 40, contextLines: q.contextLines || 0, filesOnly: Boolean(q.filesOnly), extraSecrets })
        : q.kind === "find" ? await findFilesFast({ rootDir, pattern: q.pattern || "*", maxResults: q.maxResults || 60 })
        : q.kind === "git" ? { rootDir, mode: q.mode || "status", output: redactSecrets((await spawnCollect("git", ["-C", rootDir, "--no-pager", ...(q.mode === "diff_stat" ? ["diff", "--stat"] : q.mode === "log" ? ["log", `-n${Math.min(20, q.maxResults || 10)}`, "--oneline"] : ["status", "--short", "-b"])], { cwd: rootDir, timeoutMs: 8000 })).stdout.trim(), extraSecrets) }
        : (() => { throw new Error(`Unsupported kind: ${q.kind}`); })();
      return { ok: true, kind: q.kind, data, rawLen: JSON.stringify(data).length + 32 };
    } catch (e) { return { ok: false, kind: q.kind, error: e.message, rawLen: 120 }; }
  }));
  const quotas = waterFillQuota(prep.filter((p) => p.ok), (p) => p.rawLen, maxTotalChars, 300); let usedChars = 0;
  const results = prep.map((p) => {
    if (!p.ok) return { kind: p.kind, ok: false, error: p.error };
    const q = quotas.get(p) ?? maxTotalChars, it = { kind: p.kind, ok: true, ...p.data };
    if (JSON.stringify(it).length > q) { it.truncated = true; if (Array.isArray(it.matches)) it.matches = it.matches.slice(0, Math.max(1, Math.floor(q / 100))); if (Array.isArray(it.files)) it.files = it.files.slice(0, Math.max(1, Math.floor(q / 60))); if (typeof it.output === "string") it.output = it.output.slice(0, Math.max(100, q - 160)) + "\n...[truncated]"; }
    usedChars += JSON.stringify(it).length; return it;
  });
  return { count: results.length, usedChars, maxTotalChars, results };
}

export async function runProjectDiagnosticsFast({ projectDir, kind = "auto", timeoutMs = 45000 }) {
  if (!fs.existsSync(projectDir)) throw new Error(`Directory not found: ${projectDir}`);
  const k = kind === "auto" ? (fs.existsSync(path.join(projectDir, "tsconfig.json")) ? "tsc" : "node_syntax") : kind;
  if (k === "node_syntax") {
    const jsFiles = (await findFilesFast({ rootDir: projectDir, pattern: "*.*js", maxResults: 200 })).files.filter((f) => /\.(m?js|cjs)$/i.test(f)), errors = [], esm = [];
    for (const rel of jsFiles) {
      const src = fs.readFileSync(path.join(projectDir, rel), "utf8").replace(/^\uFEFF/, "").replace(/^#!.*\r?\n/, "\n");
      if (/\.mjs$/i.test(rel)) { esm.push({ rel, src }); continue; }
      try { new vm.Script(`(function (exports, require, module, __filename, __dirname) {\n${src}\n})`, { filename: rel }); }
      catch (e) { (!/\.cjs$/i.test(rel) && /\b(?:import|export)\b/.test(e.message)) ? esm.push({ rel, src }) : errors.push({ file: rel, error: e.message }); }
    }
    if (esm.length) {
      if (typeof vm.SourceTextModule === "function") for (const { rel, src } of esm) { try { new vm.SourceTextModule(src, { identifier: rel }); } catch (e) { errors.push({ file: rel, error: e.message }); } }
      else await new Promise((res) => {
        let out = "", err = "";
        const c = spawn(process.execPath, ["--experimental-vm-modules", "--no-warnings", "--input-type=module", "-e", "import vm from 'node:vm';let d='';process.stdin.on('data',c=>d+=c);process.stdin.on('end',()=>{const es=[];for(const{rel,src}of JSON.parse(d)){try{new vm.SourceTextModule(src,{identifier:rel})}catch(e){es.push({file:rel,error:e.message})}}process.stdout.write(JSON.stringify(es))});"], { cwd: projectDir, windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
        c.stdout.on("data", (b) => { if (out.length < 32768) out += b.toString("utf8"); }); c.stderr.on("data", (b) => { if (err.length < 2048) err += b.toString("utf8"); });
        c.on("close", () => { try { errors.push(...JSON.parse(out || "[]")); } catch { if (err.trim()) errors.push({ file: esm[0].rel, error: err.trim().slice(0, 300) }); } res(); });
        c.stdin.end(JSON.stringify(esm));
      });
    }
    return { ok: errors.length === 0, kind: k, filesChecked: jsFiles.length, errorCount: errors.length, diagnostics: errors.slice(0, 40) };
  }
  const isWin = process.platform === "win32", tool = k === "eslint" ? "eslint" : "tsc", tArgs = k === "eslint" ? [".", "--format", "compact"] : ["--noEmit", "--pretty", "false"];
  const lb = path.join(projectDir, "node_modules", ".bin", isWin ? `${tool}.cmd` : tool), hl = fs.existsSync(lb);
  const r = await spawnCollect(hl ? (isWin ? (process.env.ComSpec || "cmd.exe") : lb) : (isWin ? (process.env.ComSpec || "cmd.exe") : "npx"), hl ? (isWin ? ["/d", "/c", lb, ...tArgs] : tArgs) : (isWin ? ["/d", "/c", "npx", "--no-install", tool, ...tArgs] : ["--no-install", tool, ...tArgs]), { cwd: projectDir, timeoutMs });
  const lines = `${r.stdout}\n${r.stderr}`.trim().split(/\r?\n/).filter(Boolean);
  return r.code === 0 ? { ok: true, kind: k, errorCount: 0, output: (r.stdout || "0 errors").trim().slice(0, 4000) } : { ok: false, kind: k, errorCount: lines.length, diagnostics: lines.slice(0, 60) };
}

export function compactLog(raw, { maxChars = 6000, headLines = 25, tailLines = 40 } = {}) {
  if (!raw || raw.length <= maxChars) return { compacted: false, text: raw || "" };
  const lines = raw.split(/\r?\n/), keep = new Set(), errRe = /\b(error|err!|exception|fatal|failed|failure|traceback|syntaxerror|typeerror|enoent|exit code [1-9])\b|报错|失败|异常/i;
  for (let i = 0; i < Math.min(headLines, lines.length); i++) keep.add(i);
  for (let i = Math.max(0, lines.length - tailLines); i < lines.length; i++) keep.add(i);
  for (let i = headLines, hits = 0; i < lines.length - tailLines && hits < 35; i++) if (errRe.test(lines[i])) { hits++; keep.add(Math.max(0, i - 1)); keep.add(i); keep.add(Math.min(lines.length - 1, i + 1)); }
  const out = []; let prev = -1;
  for (const idx of [...keep].sort((a, b) => a - b)) { if (prev !== -1 && idx > prev + 1) out.push(`... [omitted ${idx - prev - 1} lines] ...`); out.push(`${idx + 1}: ${lines[idx]}`); prev = idx; }
  const text = out.join("\n"), h = Math.max(100, Math.floor(maxChars / 2) - 30);
  return { compacted: true, text: text.length > maxChars ? `${text.slice(0, h)}\n... [trimmed] ...\n${text.slice(-h)}` : text };
}

export function fsManageSafe({ action, sourcePath, destPath, overwrite = false, backupOnDelete = true, trashDir, sandbox }) {
  const src = sandbox.resolve(sourcePath, { forWrite: true });
  if (action === "mkdir") { fs.mkdirSync(src, { recursive: true }); return { ok: true, action, path: src }; }
  if (!fs.existsSync(src)) throw new Error(`Source not found: ${src}`);
  if (action === "delete") {
    const lst = fs.lstatSync(src);
    if (!lst.isSymbolicLink() && lst.isDirectory()) sandbox.assertTreeNoEscape(src);
    if (backupOnDelete && trashDir) {
      fs.mkdirSync(trashDir, { recursive: true });
      const t = path.join(trashDir, `${Date.now()}_${crypto.randomBytes(3).toString("hex")}_${path.basename(src)}`);
      try { fs.renameSync(src, t); } catch { fs.cpSync(src, t, { recursive: true, verbatimSymlinks: true }); fs.rmSync(src, { recursive: true, force: true }); }
      return { ok: true, action, deleted: src, trashBackup: t };
    }
    fs.rmSync(src, { recursive: true, force: true }); return { ok: true, action, deleted: src, permanent: true };
  }
  if (!destPath) throw new Error("destPath required");
  sandbox.assertTreeNoEscape(src);
  const dst = sandbox.resolve(destPath, { forWrite: true }), isWin = process.platform === "win32", same = isWin ? src.toLowerCase() === dst.toLowerCase() : src === dst;
  if (src === dst) return { ok: true, action, source: src, destination: dst, noop: true };
  if ((isWin ? dst.toLowerCase() : dst).startsWith((isWin ? src.toLowerCase() : src).replace(/[\\/]?$/, path.sep))) throw new Error(`Cannot ${action} directory into itself.`);
  if (!same && fs.existsSync(dst) && !overwrite) throw new Error(`Destination exists (set overwrite=true): ${dst}`);
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  if (action === "copy") { if (same) throw new Error("Cannot copy onto itself"); fs.cpSync(src, dst, { recursive: true, force: overwrite, verbatimSymlinks: true }); return { ok: true, action, source: src, destination: dst }; }
  if (action === "move") {
    const bak = (!same && fs.existsSync(dst) && overwrite) ? `${dst}.hh_bak_${Date.now()}` : null;
    if (bak) fs.renameSync(dst, bak);
    try { try { fs.renameSync(src, dst); } catch { fs.cpSync(src, dst, { recursive: true, force: true, verbatimSymlinks: true }); fs.rmSync(src, { recursive: true, force: true }); } if (bak) fs.rmSync(bak, { recursive: true, force: true }); }
    catch (e) { if (bak && fs.existsSync(bak) && !fs.existsSync(dst)) try { fs.renameSync(bak, dst); } catch {} throw e; }
    return { ok: true, action, source: src, destination: dst };
  }
  throw new Error(`Unsupported action: ${action}`);
}

export function localMemoryOp({ action = "read", query = "", entry = "", memoryPath, sidecarPath, maxMainLines = 100 }) {
  const rd = (p) => (p && fs.existsSync(p) ? fs.readFileSync(p, "utf8") : "");
  if (action === "read") return { ok: true, memoryPath, mainContent: rd(memoryPath) || "(empty)", sidecarContent: rd(sidecarPath) };
  if (action === "search") { const q = String(query || "").trim().toLowerCase(); if (!q) throw new Error("query required"); const hits = []; for (const [l, p] of [["MEMORY.md", memoryPath], ["MEMORY.gemini.md", sidecarPath]]) rd(p).split(/\r?\n/).forEach((ln, i) => { if (ln.toLowerCase().includes(q)) hits.push(`${l}:${i + 1}: ${ln}`); }); return { ok: true, matchCount: hits.length, matches: hits.slice(0, 60) }; }
  if (action === "append") { const c = String(entry || "").trim(); if (!c) throw new Error("entry required"); const ls = c.split(/\r?\n/); if (ls.length > 10) throw new Error("Max 10 lines per memory append."); const main = rd(memoryPath), useSide = Boolean(sidecarPath) && (main ? main.split(/\r?\n/).length : 0) + ls.length + 2 > maxMainLines, target = useSide ? sidecarPath : memoryPath; fs.mkdirSync(path.dirname(target), { recursive: true }); fs.appendFileSync(target, c.startsWith("## ") || c.startsWith("- ") ? `\n${c}\n` : `\n## [${new Date().toISOString().slice(0, 10)}] Note\n- ${c}\n`, "utf8"); return { ok: true, targetPath: target, routedToSidecar: useSide }; }
  throw new Error(`Unsupported memory action: ${action}`);
}

export async function projectBootstrapFast(projectDir, { memoryPath, sidecarPath, maxChars = 14000, extraSecrets = [] } = {}) {
  if (!fs.existsSync(projectDir)) throw new Error(`Directory not found: ${projectDir}`);
  const projectName = path.basename(projectDir), topLevel = fs.readdirSync(projectDir, { withFileTypes: true }).slice(0, 50).map((e) => (e.isDirectory() ? `${e.name}/` : e.name));
  let git = null, packageJson = null, memoryHits = [];
  if (fs.existsSync(path.join(projectDir, ".git"))) {
    const [st, lg] = await Promise.all([spawnCollect("git", ["-C", projectDir, "status", "--short", "-b"], { cwd: projectDir, timeoutMs: 5000 }).catch(() => ({ stdout: "" })), spawnCollect("git", ["-C", projectDir, "log", "-n5", "--oneline"], { cwd: projectDir, timeoutMs: 5000 }).catch(() => ({ stdout: "" }))]);
    git = { status: st.stdout.trim().split(/\r?\n/).filter(Boolean).slice(0, 25), recentCommits: lg.stdout.trim().split(/\r?\n/).filter(Boolean) };
  }
  const pkgPath = path.join(projectDir, "package.json");
  if (fs.existsSync(pkgPath)) try { const j = JSON.parse(fs.readFileSync(pkgPath, "utf8").replace(/^\uFEFF/, "")); packageJson = { name: j.name, version: j.version, type: j.type, scripts: j.scripts || {} }; } catch {}
  const docs = {}; for (const n of ["AGENTS.md", "README.md", "CLAUDE.md", "ACTIVE_SESSIONS.md"]) { const p = path.join(projectDir, n); if (fs.existsSync(p)) docs[n] = readFileRangeSafe(p, 1, 45, { extraSecrets }).lines.join("\n").slice(0, 2000); }
  try { memoryHits = localMemoryOp({ action: "search", query: projectName, memoryPath, sidecarPath }).matches.slice(0, 15); } catch {}
  const out = { projectDir, projectName, topLevel, git, packageJson, docs, memoryHits };
  if (JSON.stringify(out).length > maxChars) for (const k of Object.keys(docs)) docs[k] = docs[k].slice(0, 700);
  return out;
}

export class SessionStore {
  constructor(dataDir, getWorkspaceRoot, extraSecrets = []) {
    this.dbFile = path.join(dataDir, "sessions.json"); this.getWorkspaceRoot = getWorkspaceRoot; this.extraSecrets = extraSecrets; this.sessions = new Map();
    if (fs.existsSync(this.dbFile)) try { for (const s of JSON.parse(fs.readFileSync(this.dbFile, "utf8"))) this.sessions.set(s.sessionId, s); } catch {}
  }
  _render() {
    const all = [...this.sessions.values()].sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)); writeFileAtomicSync(this.dbFile, JSON.stringify(all, null, 2));
    const ws = this.getWorkspaceRoot(); if (!ws || !fs.existsSync(ws)) return "";
    const bp = path.join(ws, "ACTIVE_SESSIONS.md"), esc = (v) => String(v || "-").trim().replace(/\|/g, "\\|").replace(/\r?\n+/g, "<br>") || "-";
    const act = all.filter((s) => s.status === "active"), arc = all.filter((s) => s.status !== "active").slice(0, 30);
    writeFileAtomicSync(bp, [
      "<!-- AUTO-GENERATED BY Gemini HyperHub session_sync - DO NOT EDIT MANUALLY -->", "# Active Sessions Handoff Board", "",
      `- Updated: \`${new Date().toISOString()}\` | Active: \`${act.length}\` | Archived: \`${arc.length}\``, "", "## Active", "",
      "| session_id | Branch / Project | Worktree | Progress | Next Step | Actor | Updated |", "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
      ...(act.length ? act.map((s) => `| \`${s.sessionId}\` | \`${esc(s.branch || s.projectDir)}\` | \`${esc(s.worktreePath)}\` | ${esc(s.summary || s.objective)} | ${esc(s.nextStep)} | ${esc(s.actor)} | \`${s.updatedAt.slice(0, 19)}\` |`) : ["| - | - | - | No active sessions | - | - | - |"]),
      "", "## Archived", "", "| session_id | Summary | Actor | Completed |", "| :--- | :--- | :--- | :--- |",
      ...(arc.length ? arc.map((s) => `| \`${s.sessionId}\` | ${esc(s.summary || s.objective)} | ${esc(s.actor)} | \`${s.updatedAt.slice(0, 19)}\` |`) : ["| - | - | - | - |"]), ""
    ].join("\n"));
    return bp;
  }
  async op({ action = "list", sessionId = "", objective = "", summary = "", nextStep = "", blockers = "", projectDir = "", branch, worktreePath, actor = "gemini", status = "all" } = {}) {
    const cl = (s) => redactSecrets(String(s || "").trim(), this.extraSecrets), now = new Date().toISOString();
    if (action === "start") {
      if (!objective.trim()) throw new Error("objective required.");
      const sid = `s_${crypto.randomBytes(8).toString("hex")}`, rec = { sessionId: sid, status: "active", objective: cl(objective), summary: "", nextStep: cl(nextStep), blockers: cl(blockers), projectDir: projectDir || this.getWorkspaceRoot(), branch: branch || "", worktreePath: worktreePath || "", actor, createdAt: now, updatedAt: now };
      this.sessions.set(sid, rec); return { ok: true, sessionId: sid, session: rec, boardPath: this._render() };
    }
    if (action === "report" || action === "finish" || action === "bind_worktree") {
      if (!/^s_[a-zA-Z0-9_-]{4,64}$/.test(sessionId)) throw new Error("Valid sessionId required.");
      const cur = this.sessions.get(sessionId) || { sessionId, status: "active", objective: "", summary: "", nextStep: "", blockers: "", projectDir: this.getWorkspaceRoot(), branch: "", worktreePath: "", actor, createdAt: now };
      if (action === "finish") cur.status = "completed"; if (summary) cur.summary = cl(summary);
      if (nextStep || action === "finish") cur.nextStep = action === "finish" ? "" : cl(nextStep);
      if (blockers || action === "finish") cur.blockers = action === "finish" ? "" : cl(blockers);
      if (projectDir) cur.projectDir = projectDir; if (branch !== undefined) cur.branch = branch; if (worktreePath !== undefined) cur.worktreePath = worktreePath;
      cur.actor = actor || cur.actor; cur.updatedAt = now; this.sessions.set(sessionId, cur); return { ok: true, sessionId, session: cur, boardPath: this._render() };
    }
    if (action === "resume") {
      const rec = sessionId ? this.sessions.get(sessionId) : [...this.sessions.values()].sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)).find((s) => s.status === "active");
      if (!rec) throw new Error("No active session found.");
      const t = rec.worktreePath || rec.projectDir; let git = null;
      if (t && fs.existsSync(t)) { const [st, df] = await Promise.all([spawnCollect("git", ["-C", t, "status", "--short", "-b"], { cwd: t, timeoutMs: 4000 }).catch(() => ({ stdout: "" })), spawnCollect("git", ["-C", t, "diff", "--stat"], { cwd: t, timeoutMs: 4000 }).catch(() => ({ stdout: "" }))]); git = { status: st.stdout.trim(), diffStat: df.stdout.trim() }; }
      return { ok: true, sessionId: rec.sessionId, session: rec, git };
    }
    if (action === "render") return { ok: true, boardPath: this._render(), count: this.sessions.size };
    const list = [...this.sessions.values()].filter((s) => status === "all" || (status === "active" ? s.status === "active" : s.status !== "active")).sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
    return { ok: true, count: list.length, sessions: list };
  }
}

export async function worktreeOp({ action, repoDir, task = "", baseBranch = "", sessionId = "", abortOnConflict = true, force = false, sandbox, sessions }) {
  const rDir = sandbox.resolve(repoDir), git = async (cwd, gArgs, chk = true) => { const r = await spawnCollect("git", ["--no-pager", "-c", "core.quotepath=false", "-c", "protocol.ext.allow=never", "-C", cwd, ...gArgs], { cwd, timeoutMs: 25000 }); if (chk && r.code !== 0) throw new Error(`git ${gArgs[0]} failed: ${(r.stderr || r.stdout).trim()}`); return r; };
  const repoRoot = sandbox.resolve((await git(rDir, ["rev-parse", "--show-toplevel"])).stdout.trim());
  if (action === "list") { const items = (await git(repoRoot, ["worktree", "list", "--porcelain"])).stdout.trim().split(/\n\n+/).filter(Boolean).map((b) => Object.fromEntries(b.split(/\r?\n/).map((l) => { const i = l.indexOf(" "); return i > 0 ? [l.slice(0, i), l.slice(i + 1)] : [l, true]; }))); return { ok: true, repoRoot, count: items.length, worktrees: items }; }
  const raw = String(task || "").trim();
  if (!raw || raw.startsWith(".") || raw.includes("..") || /\.lock$/i.test(raw)) throw new Error(`Invalid task name: "${raw}"`);
  let slug = raw.toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/-{2,}/g, "-").replace(/^-|-$/g, "");
  if (/[^\x00-\x7f]/.test(raw) || slug !== raw.toLowerCase()) { const h = crypto.createHash("sha1").update(raw, "utf8").digest("hex").slice(0, 6); slug = slug ? `${slug.slice(0, 50)}-${h}` : `task-${h}`; }
  const branch = `wt/${slug}`, sib = path.join(path.dirname(repoRoot), `${path.basename(repoRoot)}-worktrees`, slug), wtDir = sandbox.isInside(sib) ? sib : path.join(repoRoot, ".worktrees", slug);
  if (action === "create") {
    if (!fs.existsSync(wtDir)) {
      fs.mkdirSync(path.dirname(wtDir), { recursive: true });
      if (wtDir.startsWith(path.join(repoRoot, ".worktrees"))) { const ex = path.resolve(repoRoot, (await git(repoRoot, ["rev-parse", "--git-path", "info/exclude"], false)).stdout.trim() || ".git/info/exclude"); try { const c = fs.existsSync(ex) ? fs.readFileSync(ex, "utf8") : ""; if (!c.split(/\r?\n/).some((l) => l.trim().replace(/^\/|\/$/g, "") === ".worktrees")) fs.appendFileSync(ex, `${c && !c.endsWith("\n") ? "\n" : ""}.worktrees/\n`, "utf8"); } catch {} }
      if (baseBranch && baseBranch.startsWith("-")) throw new Error("Invalid baseBranch.");
      const base = baseBranch || (await git(repoRoot, ["rev-parse", "--abbrev-ref", "HEAD"])).stdout.trim(), hasBr = (await git(repoRoot, ["show-ref", "--verify", `refs/heads/${branch}`], false)).code === 0;
      await git(repoRoot, hasBr ? ["worktree", "add", wtDir, branch] : ["worktree", "add", "-b", branch, wtDir, base]);
    }
    if (sessionId && sessions) await sessions.op({ action: "bind_worktree", sessionId, projectDir: repoRoot, branch, worktreePath: wtDir });
    return { ok: true, repoRoot, branch, worktreePath: wtDir };
  }
  if (action === "diff") { const cur = (await git(repoRoot, ["rev-parse", "--abbrev-ref", "HEAD"])).stdout.trim(); return { ok: true, base: cur, branch, diffStat: (await git(repoRoot, ["diff", "--stat", `${cur}...${branch}`], false)).stdout.trim() || "(no committed diff)", uncommitted: fs.existsSync(wtDir) ? (await git(wtDir, ["status", "--short"], false)).stdout.trim() : "" }; }
  if (action === "merge") {
    const cur = (await git(repoRoot, ["rev-parse", "--abbrev-ref", "HEAD"])).stdout.trim();
    if (cur === "HEAD" || (fs.existsSync(wtDir) && (await git(wtDir, ["status", "--short"])).stdout.trim()) || (await git(repoRoot, ["status", "--short"])).stdout.trim()) throw new Error("Clean working tree & active branch required before merge.");
    const m = await git(repoRoot, ["merge", "--no-ff", branch, "-m", `Merge ${branch} into ${cur}`], false);
    if (m.code !== 0) { if (abortOnConflict) await git(repoRoot, ["merge", "--abort"], false); throw new Error(`Merge conflict: ${(m.stderr || m.stdout).trim()}`); }
    if (sessionId && sessions) await sessions.op({ action: "bind_worktree", sessionId, projectDir: repoRoot, branch: cur, worktreePath: "" });
    return { ok: true, merged: branch, into: cur };
  }
  if (action === "clean") { await git(repoRoot, ["worktree", "prune"], false); if (fs.existsSync(wtDir)) await git(repoRoot, ["worktree", "remove", ...(force ? ["--force"] : []), wtDir]); const bRes = await git(repoRoot, ["branch", force ? "-D" : "-d", branch], false); if (sessionId && sessions) await sessions.op({ action: "bind_worktree", sessionId, projectDir: repoRoot, branch: "", worktreePath: "" }); return { ok: true, removedWorktree: wtDir, branchDeleted: bRes.code === 0 }; }
  throw new Error(`Unsupported worktree action: ${action}`);
}

function previewArgs(val) {
  if (typeof val === "string") return val.length > 180 ? `${val.slice(0, 180)}...(${val.length}c)` : val;
  if (Array.isArray(val)) return val.slice(0, 6).map((x) => (typeof x === "string" && x.length > 120) ? `${x.slice(0, 120)}...` : (x && typeof x === "object" ? "[obj]" : x));
  if (!val || typeof val !== "object") return val;
  const out = {}; let n = 0;
  for (const [k, v] of Object.entries(val)) { if (++n > 12) { out._more = "+"; break; } out[k] = typeof v === "string" ? (v.length > 180 ? `${v.slice(0, 180)}...(${v.length}c)` : v) : Array.isArray(v) ? `arr(${v.length})` : (v && typeof v === "object" ? "{...}" : v); }
  return out;
}

export class AuditLogger {
  constructor(filePath, extraSecrets = [], maxBytes = 5 * 1024 * 1024) { Object.assign(this, { filePath, extraSecrets, maxBytes, buf: [], flushing: false }); this.timer = setInterval(() => this.flush(), 1000); this.timer.unref?.(); }
  log(tool, detail) { const s = typeof detail === "string" ? (detail.length > 400 ? `${detail.slice(0, 400)}...` : detail) : JSON.stringify(previewArgs(detail)); this.buf.push(`[${new Date().toISOString()}] ${tool}: ${redactSecrets(s.slice(0, 600), this.extraSecrets)}\n`); if (this.buf.length >= 32) this.flush(); }
  async flush() {
    if (this.flushing || !this.buf.length) return;
    this.flushing = true; const batch = this.buf.splice(0, this.buf.length).join("");
    try { await fs.promises.appendFile(this.filePath, batch, "utf8"); const st = await fs.promises.stat(this.filePath).catch(() => null); if (st && st.size > this.maxBytes) { const b = await fs.promises.readFile(this.filePath); let s = b.subarray(Math.floor(b.length * 0.6)); const nl = s.indexOf(0x0a); writeFileAtomicSync(this.filePath, nl >= 0 && nl + 1 < s.length ? s.subarray(nl + 1) : s); } } catch {} finally { this.flushing = false; }
  }
  stop() { clearInterval(this.timer); return this.flush(); }
}
