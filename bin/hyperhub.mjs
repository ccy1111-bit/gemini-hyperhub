#!/usr/bin/env node
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SELF = fileURLToPath(import.meta.url), SERVER_MJS = path.resolve(path.dirname(SELF), "..", "src", "server.mjs");
const dataDir = path.resolve(process.env.GEMINI_HUB_DATA_DIR || path.join(process.env.USERPROFILE || process.env.HOME || os.homedir(), ".gemini-hyperhub"));
const cfgPath = path.join(dataDir, "config.json");
const readCfg = () => { try { return fs.existsSync(cfgPath) ? JSON.parse(fs.readFileSync(cfgPath, "utf8").replace(/^\uFEFF/, "")) : {}; } catch { return {}; } };

if (process.argv.includes("--open-dashboard")) {
  const c = readCfg(), url = `http://127.0.0.1:${c.port || 28790}/dashboard?token=${c.uiToken || ""}`;
  if (process.platform === "win32") spawnSync("cmd.exe", ["/c", "start", "", url], { windowsHide: true });
  process.exit(0);
}

if (!process.argv.includes("--daemon")) {
  await import(SERVER_MJS);
} else {
  fs.mkdirSync(dataDir, { recursive: true });
  const port = readCfg().port || 28790;
  try { const r = await fetch(`http://127.0.0.1:${port}/health`, { signal: AbortSignal.timeout(800) }); if (r.ok) process.exit(0); } catch {}
  if (process.platform === "win32" && process.env.HH_DETACHED !== "1" && !process.argv.includes("--foreground-daemon")) {
    spawn(process.execPath, [SELF, "--daemon"], { detached: true, windowsHide: true, stdio: "ignore", env: { ...process.env, HH_DETACHED: "1" } }).unref();
    setTimeout(() => process.exit(0), 30);
  } else {
    const logPath = path.join(dataDir, "daemon.log");
    try { if (fs.existsSync(logPath) && fs.statSync(logPath).size > 2 * 1024 * 1024) fs.renameSync(logPath, `${logPath}.1`); } catch {}
    const logStream = fs.createWriteStream(logPath, { flags: "a" });
    const nodeFlags = ["--experimental-vm-modules", "--no-warnings", ...(process.allowedNodeEnvironmentFlags?.has("--use-env-proxy") ? ["--use-env-proxy"] : [])];
    const childEnv = { ...process.env, NO_PROXY: "127.0.0.1,localhost,::1", no_proxy: "127.0.0.1,localhost,::1" };
    let shuttingDown = false, child = null, delay = 3000, crashes = 0;
    const launch = () => {
      if (shuttingDown) return;
      const t0 = Date.now();
      child = spawn(process.execPath, [...nodeFlags, SERVER_MJS], { stdio: ["ignore", "pipe", "pipe"], windowsHide: true, env: childEnv });
      child.stdout.on("data", (c) => { try { logStream.write(c); } catch {} });
      child.stderr.on("data", (c) => { try { logStream.write(c); } catch {} });
      child.on("exit", () => {
        if (shuttingDown) return;
        if (Date.now() - t0 >= 60_000) { delay = 3000; crashes = 0; }
        else if (++crashes >= 6) { logStream.end(() => process.exit(1)); return; }
        const d = delay; delay = Math.min(60_000, delay * 2); setTimeout(launch, d);
      });
    };
    const shutdown = () => {
      if (shuttingDown) return; shuttingDown = true;
      if (child?.pid) {
        if (process.platform === "win32") { try { spawnSync("taskkill.exe", ["/PID", String(child.pid), "/T", "/F"], { windowsHide: true }); } catch {} }
        else { try { child.kill("SIGTERM"); } catch {} }
      }
      logStream.end(() => process.exit(0));
    };
    process.on("SIGINT", shutdown); process.on("SIGTERM", shutdown);
    launch();
  }
}
