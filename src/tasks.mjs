import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import { execFile, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";
import { compactLog, writeFileAtomicSync } from "./engine.mjs";
import { redactSecrets, safeChildEnv } from "./security.mjs";

const IS_WIN = process.platform === "win32";

export function buildShellCommand(command, { tmpDir, prefix = "hh_sh", allowStdin = false } = {}) {
  if (!IS_WIN) return { exe: "bash", args: ["-c", String(command || "")], cleanup: () => {} };
  const wrapped = "$OutputEncoding = [System.Text.UTF8Encoding]::new($false); try { [Console]::InputEncoding = [Console]::OutputEncoding = $OutputEncoding } catch { $Error.Clear() }\r\n" + String(command || "");
  const baseFlags = ["-NoLogo", "-NoProfile", ...(allowStdin ? [] : ["-NonInteractive", "-InputFormat", "None"]), "-ExecutionPolicy", "Bypass"];
  const encoded = Buffer.from(wrapped, "utf16le").toString("base64");
  if (encoded.length <= 28000) return { exe: "powershell.exe", args: [...baseFlags, "-EncodedCommand", encoded], cleanup: () => {} };
  const dir = tmpDir || os.tmpdir(); fs.mkdirSync(dir, { recursive: true });
  const tmpFile = path.join(dir, `${prefix}_${Date.now()}_${crypto.randomBytes(4).toString("hex")}.ps1`);
  fs.writeFileSync(tmpFile, Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(wrapped, "utf8")]));
  return { exe: "powershell.exe", args: [...baseFlags, "-File", tmpFile], cleanup: () => { try { fs.rmSync(tmpFile, { force: true }); } catch {} } };
}

export function resolveSpawnTarget(exe, args = []) {
  if (IS_WIN && (/\.(cmd|bat)$/i.test(String(exe || "")) || /^(npx|npm|pnpm|yarn)$/i.test(String(exe || "")))) return { exe: process.env.ComSpec || "cmd.exe", args: ["/d", "/c", exe, ...args] };
  return { exe, args };
}

export async function killProcessTree(pid, child = null) {
  if (!pid && !child) return false;
  if (IS_WIN && pid && await new Promise((r) => execFile("taskkill.exe", ["/PID", String(pid), "/T", "/F"], { windowsHide: true, timeout: 8000 }, (e) => r(!e)))) return true;
  if (!IS_WIN && pid) { try { process.kill(-pid, "SIGKILL"); return true; } catch {} try { process.kill(pid, "SIGKILL"); return true; } catch {} }
  try { child?.kill("SIGKILL"); return true; } catch {}
  return false;
}

const isPidAlive = (pid) => { if (!pid || typeof pid !== "number" || pid <= 0) return false; try { process.kill(pid, 0); return true; } catch (e) { return e?.code === "EPERM"; } };

class StreamRingBuffer {
  constructor(maxTailChars = 32000, extraSecrets = []) { Object.assign(this, { maxTailChars, extraSecrets, tailChunks: [], tailLen: 0, totalChars: 0, decoder: new StringDecoder("utf8") }); }
  push(bufOrStr) {
    const raw = Buffer.isBuffer(bufOrStr) ? this.decoder.write(bufOrStr) : String(bufOrStr);
    if (!raw) return "";
    const str = redactSecrets(raw, this.extraSecrets);
    this.totalChars += str.length; this.tailChunks.push(str); this.tailLen += str.length;
    while (this.tailLen > this.maxTailChars * 1.5 && this.tailChunks.length > 1) this.tailLen -= this.tailChunks.shift().length;
    return str;
  }
  flush() { const rem = this.decoder.end(); if (rem) this.push(rem); }
  getTail() { const j = this.tailChunks.join(""); return j.length > this.maxTailChars ? j.slice(-this.maxTailChars) : j; }
  sliceFrom(offset = 0) {
    const tail = this.getTail(), tailStart = Math.max(0, this.totalChars - tail.length), req = Math.max(0, Number(offset) || 0);
    if (req <= 0) return { text: tail, nextOffset: this.totalChars };
    if (req >= this.totalChars) return { text: "", nextOffset: this.totalChars };
    if (req < tailStart) return { text: tail, nextOffset: this.totalChars, droppedBeforeTail: true };
    return { text: tail.slice(req - tailStart), nextOffset: this.totalChars };
  }
}

export async function runSyncProcess({ exe, args, cwd, env, timeoutMs = 45000, maxOutputChars = 32000, extraSecrets = [] }) {
  const target = resolveSpawnTarget(exe, args);
  return new Promise((resolve) => {
    let settled = false, timedOut = false;
    const outBuf = new StreamRingBuffer(maxOutputChars, extraSecrets), errBuf = new StreamRingBuffer(Math.min(12000, maxOutputChars), extraSecrets);
    const child = spawn(target.exe, target.args, { cwd, env: safeChildEnv(cwd, env || {}), windowsHide: true, detached: !IS_WIN, stdio: ["ignore", "pipe", "pipe"] });
    const finish = (code, spawnErr = null) => {
      if (settled) return; settled = true; if (timer) clearTimeout(timer);
      outBuf.flush(); errBuf.flush();
      if (spawnErr) errBuf.push(`\nSpawn error: ${spawnErr.message}`);
      if (timedOut) errBuf.push(`\n[Timed out after ${Math.round(timeoutMs / 1000)}s; process tree terminated]`);
      const exitCode = timedOut ? 124 : (code ?? (spawnErr ? 1 : 0));
      resolve({ exitCode, timedOut, isError: timedOut || Boolean(spawnErr) || exitCode !== 0, stdout: outBuf.getTail(), stderr: errBuf.getTail() });
    };
    const timer = timeoutMs > 0 ? setTimeout(async () => { if (settled) return; timedOut = true; await killProcessTree(child.pid, child); try { child.stdout?.destroy(); child.stderr?.destroy(); } catch {} finish(124); }, timeoutMs) : null;
    timer?.unref?.();
    child.stdout.on("data", (c) => outBuf.push(c)); child.stderr.on("data", (c) => errBuf.push(c));
    child.on("error", (err) => finish(1, err)); child.on("close", (code) => finish(code ?? 0));
  });
}

export class TaskManager extends EventEmitter {
  constructor({ tasksDir, maxOutputChars = 32000, extraSecrets = [] }) {
    super(); this.setMaxListeners(200);
    Object.assign(this, { tasksDir, maxOutputChars, extraSecrets, tasks: new Map(), liveChildren: new Map(), cancels: new Map(), projectLocks: new Map() });
    fs.mkdirSync(tasksDir, { recursive: true }); this._reconcileOrphans();
  }
  _pruneDisk() {
    try {
      const files = fs.readdirSync(this.tasksDir).filter((f) => f.endsWith(".json"));
      if (files.length <= 200) return;
      const withMtime = files.map((f) => { const p = path.join(this.tasksDir, f); return { p, m: fs.statSync(p).mtimeMs }; }).sort((a, b) => b.m - a.m);
      for (const x of withMtime.slice(200)) try { fs.rmSync(x.p, { force: true }); } catch {}
    } catch {}
  }
  _reconcileOrphans() {
    try {
      for (const f of fs.readdirSync(this.tasksDir)) {
        if (!f.endsWith(".json")) continue;
        const full = path.join(this.tasksDir, f);
        try { const t = JSON.parse(fs.readFileSync(full, "utf8")); if (t.status === "running" && !isPidAlive(t.pid)) { t.status = "orphaned"; t.finishedAt = new Date().toISOString(); writeFileAtomicSync(full, JSON.stringify(t, null, 2)); } } catch {}
      }
    } catch {}
  }
  persist(task) {
    const snap = {
      id: task.id, status: task.status, pid: task.pid, cwd: task.cwd, label: task.label, tool: task.tool || task.id.split("_")[0],
      startedAt: task.startedAt, finishedAt: task.finishedAt, exitCode: task.exitCode, timedOut: Boolean(task.timedOut),
      stdoutTail: task._out ? task._out.getTail() : (task.stdoutTail || ""), stderrTail: task._err ? task._err.getTail() : (task.stderrTail || ""),
      stdoutTotalChars: task._out ? task._out.totalChars : (task.stdoutTotalChars || 0), stderrTotalChars: task._err ? task._err.totalChars : (task.stderrTotalChars || 0)
    };
    writeFileAtomicSync(path.join(this.tasksDir, `${task.id}.json`), JSON.stringify(snap, null, 2));
    return snap;
  }
  get(taskId) {
    if (!taskId || !/^[a-zA-Z0-9_-]{1,80}$/.test(taskId)) return null;
    if (this.tasks.has(taskId)) return this.tasks.get(taskId);
    const full = path.join(this.tasksDir, `${taskId}.json`);
    if (!fs.existsSync(full)) return null;
    try {
      const t = JSON.parse(fs.readFileSync(full, "utf8"));
      if (t.status === "running" && !isPidAlive(t.pid)) { t.status = "orphaned"; t.finishedAt = new Date().toISOString(); writeFileAtomicSync(full, JSON.stringify(t, null, 2)); }
      return t;
    } catch { return null; }
  }
  spawnJob({ prefix, exe, args = [], cwd, label, env, stripSecrets = true, timeoutMs = 0, allowStdin = false, onFinish }) {
    const id = `${prefix}_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`;
    const task = { id, tool: prefix, status: "running", pid: null, cwd, label: redactSecrets(label || "", this.extraSecrets), startedAt: new Date().toISOString(), finishedAt: null, exitCode: null, _out: new StreamRingBuffer(this.maxOutputChars, this.extraSecrets), _err: new StreamRingBuffer(Math.min(16000, this.maxOutputChars), this.extraSecrets) };
    this.tasks.set(id, task);
    const target = resolveSpawnTarget(exe, args), child = spawn(target.exe, target.args, { cwd, env: safeChildEnv(cwd, env || {}, stripSecrets), windowsHide: true, detached: !IS_WIN, stdio: [allowStdin ? "pipe" : "ignore", "pipe", "pipe"] });
    child.stdin?.on("error", () => {}); task.pid = child.pid || null; this.liveChildren.set(id, child); this.persist(task);
    let done = false;
    const finalize = (status, code) => {
      if (done) return; done = true; if (timer) clearTimeout(timer);
      task._out.flush(); task._err.flush(); task.status = status; task.exitCode = code; task.finishedAt = new Date().toISOString();
      this.liveChildren.delete(id); this.cancels.delete(id);
      const snap = this.persist(task); delete task._out; delete task._err; Object.assign(task, snap);
      if (this.tasks.size > 128) for (const [k, v] of this.tasks) if (v.status !== "running") { this.tasks.delete(k); if (this.tasks.size <= 128) break; }
      this._pruneDisk(); try { onFinish?.(task); } catch {} this.emit("any_done", task);
    };
    const timer = timeoutMs > 0 ? setTimeout(async () => { if (done) return; task.timedOut = true; task._err.push(`\n[Timed out after ${Math.round(timeoutMs / 1000)}s; killing tree]`); await killProcessTree(child.pid, child); finalize("timeout", 124); }, timeoutMs) : null;
    timer?.unref?.();
    this.cancels.set(id, async () => { if (timer) clearTimeout(timer); task._err.push("\n[Cancelled]"); const killed = await killProcessTree(child.pid, child); finalize("cancelled", 130); return { pid: child.pid, killed }; });
    child.stdout.on("data", (c) => task._out.push(c)); child.stderr.on("data", (c) => task._err.push(c));
    child.on("error", (e) => { task._err.push(`\nSpawn error: ${e.message}`); finalize("failed", 1); });
    child.on("close", (code) => finalize(code === 0 ? "done" : "failed", code ?? 0));
    return task;
  }
  async waitTasks({ taskIds, waitMode = "any", maxWaitMs = 45000, sendInput }) {
    const started = Date.now();
    if (taskIds.length === 1 && typeof sendInput === "string" && sendInput.length > 0) { const child = this.liveChildren.get(taskIds[0]); if (child?.stdin?.writable) try { child.stdin.write(sendInput); } catch {} }
    const check = () => {
      const snaps = taskIds.map((id) => ({ id, task: this.get(id) })), valid = snaps.filter((s) => s.task);
      if (!valid.length) return snaps;
      return (waitMode === "all" ? valid.every((s) => s.task.status !== "running") : valid.some((s) => s.task.status !== "running")) ? snaps : null;
    };
    let ready = check();
    if (!ready && maxWaitMs > 0) {
      await new Promise((resolve) => {
        const timer = setTimeout(() => { cleanup(); resolve(); }, maxWaitMs);
        const onDone = () => { if (check()) { cleanup(); resolve(); } };
        const cleanup = () => { clearTimeout(timer); this.off("any_done", onDone); };
        this.on("any_done", onDone);
      });
      ready = taskIds.map((id) => ({ id, task: this.get(id) }));
    }
    return { waitedMs: Date.now() - started, snapshots: ready || taskIds.map((id) => ({ id, task: this.get(id) })) };
  }
  async cancel(taskId) { const fn = this.cancels.get(taskId); if (fn) return await fn(); const t = this.get(taskId); if (!t) throw new Error(`Task not found: ${taskId}`); return { pid: t.pid, killed: false, status: t.status }; }
  list({ limit = 20, status = "all", prefix = "" } = {}) {
    const pfx = prefix.trim().toLowerCase(), out = [];
    for (const f of fs.readdirSync(this.tasksDir)) { if (!f.endsWith(".json")) continue; const t = this.get(f.slice(0, -5)); if (t && (status === "all" || t.status === status) && (!pfx || t.id.toLowerCase().startsWith(pfx))) out.push(t); }
    out.sort((a, b) => Date.parse(b.startedAt || 0) - Date.parse(a.startedAt || 0));
    return out.slice(0, limit).map((t) => ({ id: t.id, status: t.status, exitCode: t.exitCode, startedAt: t.startedAt, finishedAt: t.finishedAt, cwd: t.cwd, label: t.label }));
  }
  formatStatus(task, { raw = false, stdoutOffset = 0, stderrOffset = 0 } = {}) {
    const outSlice = task._out ? task._out.sliceFrom(stdoutOffset) : { text: stdoutOffset > 0 ? "" : (task.stdoutTail || ""), nextOffset: task.stdoutTotalChars || 0 };
    const errSlice = task._err ? task._err.sliceFrom(stderrOffset) : { text: stderrOffset > 0 ? "" : (task.stderrTail || ""), nextOffset: task.stderrTotalChars || 0 };
    const outC = raw || stdoutOffset > 0 ? { compacted: false, text: outSlice.text } : compactLog(outSlice.text, { maxChars: 6000 });
    const errC = raw || stderrOffset > 0 ? { compacted: false, text: errSlice.text } : compactLog(errSlice.text, { maxChars: 3000 });
    return { id: task.id, status: task.status, cwd: task.cwd, startedAt: task.startedAt, finishedAt: task.finishedAt, exitCode: task.exitCode, nextStdoutOffset: outSlice.nextOffset, nextStderrOffset: errSlice.nextOffset, compacted: outC.compacted || errC.compacted, output: outC.text || (stdoutOffset > 0 ? "" : "(no stdout yet)"), errors: errC.text };
  }
}
