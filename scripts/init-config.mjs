import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createHubRuntime } from "../src/server.mjs";

const rt = createHubRuntime();
const cfgPath = path.join(rt.dataDir, "config.json");
const cfg = rt.config;

if (process.env.HH_LOCALE) cfg.locale = process.env.HH_LOCALE;
if (!cfg.uiToken) cfg.uiToken = crypto.randomBytes(16).toString("hex");
if (!cfg.bearerToken || cfg.bearerToken.length < 32) cfg.bearerToken = crypto.randomBytes(32).toString("hex");
cfg.disableTunnel = false;

if (process.env.HH_CF_BIN && fs.existsSync(process.env.HH_CF_BIN)) cfg.cloudflaredPath = process.env.HH_CF_BIN;
if (process.env.HH_CUA_BIN && fs.existsSync(process.env.HH_CUA_BIN)) cfg.cuaDriverPath = process.env.HH_CUA_BIN;

let roots = Array.isArray(cfg.allowedRoots) ? [...cfg.allowedRoots] : [];
const sel = (process.env.HH_SELECTED_DIR || "").trim();
if (sel) {
  fs.mkdirSync(sel, { recursive: true });
  roots = [sel];
  cfg.defaultWorkspaceDir = sel;
  cfg.defaultCwd = sel;
}
if (process.env.HH_ADD_DESKTOP === "1") {
  const desk = path.join(process.env.USERPROFILE || process.env.HOME || os.homedir(), "Desktop");
  if (fs.existsSync(desk) && !roots.some((r) => r.toLowerCase() === desk.toLowerCase())) roots.push(desk);
}
if (roots.length) {
  rt.sandbox.setRoots(roots);
  cfg.allowedRoots = roots;
}

fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2), "utf8");
rt.writeSkillFile(cfg.workerRelay?.workerUrl || (cfg.publicDomain ? `https://${cfg.publicDomain}` : ""));
process.stdout.write(`HH_CFG|${cfg.port || 28790}|${cfg.uiToken}|${cfg.allowedRoots.join(", ")}\n`);
rt.close();
