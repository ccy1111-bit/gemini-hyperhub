#!/usr/bin/env node
import crypto from "node:crypto";
if (!globalThis.crypto) globalThis.crypto = crypto.webcrypto;
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import {
  AuditLogger, batchEditSafe, batchOutlineFast, batchReadFast, batchSearchFast, codeOutlineFast,
  editFileSafe, findFilesFast, fsManageSafe, grepSearchFast, localMemoryOp, projectBootstrapFast,
  readFileRangeSafe, readImageSafe, readTailLinesSafe, runProjectDiagnosticsFast, SessionStore,
  spawnCollect, worktreeOp, writeFileAtomicSync
} from "./engine.mjs";
import { inspectVisionWithGemini, McpFederation, NativeWinWorker, TunnelManager } from "./bridges.mjs";
import { DEFAULT_LOCALE, getPack, renderLocalArchitectSkill } from "./i18n.mjs";
import { AuthAndOAuthGuard, constantTimeEqual, PathSandbox, pickSafeDefaultRoot, redactSecrets } from "./security.mjs";
import { buildShellCommand, killProcessTree, runSyncProcess, TaskManager } from "./tasks.mjs";

const SRC_DIR = path.dirname(fileURLToPath(import.meta.url)), REPO_ROOT = path.resolve(SRC_DIR, "..");
const USER_HOME = process.env.USERPROFILE || process.env.HOME || os.homedir(), LOCAL_APPDATA = process.env.LOCALAPPDATA || path.join(USER_HOME, "AppData", "Local");
const DATA_DIR = path.resolve(process.env.GEMINI_HUB_DATA_DIR || path.join(USER_HOME, ".gemini-hyperhub"));
const MCP_VERSIONS = new Set(["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]);
const GIT_ADD_EXCLUDES = [":(exclude).env", ":(exclude).env.*", ":(exclude)*.env", ":(exclude)*.pem", ":(exclude)*.key", ":(exclude)*.pfx", ":(exclude)id_rsa*", ":(exclude)id_ed25519*", ":(exclude).npmrc", ":(exclude)mcp_config.json"];
const REST_EXEC_ALLOWLIST = new Set(["git", "rg", "pytest", "python", "python3", "node", "npm", "npx", "bun", "go", "cargo"]);

const S = {
  str: { type: "string" }, bool: (d) => ({ type: "boolean", default: d }), int: (d) => (d === undefined ? { type: "integer" } : { type: "integer", default: d }),
  num: (d) => ({ type: "number", default: d }), arr: (items = { type: "string" }) => ({ type: "array", items }),
  enm: (vals, d) => ({ type: "string", enum: vals, ...(d !== undefined ? { default: d } : {}) }),
  obj: (properties = {}, required = [], extra = false) => ({ type: "object", ...(required.length ? { required } : {}), properties, ...(extra ? { additionalProperties: true } : {}) })
};
const escHtml = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

export function createHubRuntime(customConfig = null) {
  const dataDir = path.resolve(customConfig?._dataDir || DATA_DIR); fs.mkdirSync(dataDir, { recursive: true });
  const cfgPath = path.join(dataDir, "config.json");
  let config = customConfig;
  if (!config) {
    if (fs.existsSync(cfgPath)) {
      config = JSON.parse(fs.readFileSync(cfgPath, "utf8").replace(/^\uFEFF/, ""));
      if (!Array.isArray(config.allowedRoots)) config.allowedRoots = config.allowedRoots ? [String(config.allowedRoots)] : [pickSafeDefaultRoot(dataDir, REPO_ROOT)];
    } else {
      const safeRoot = pickSafeDefaultRoot(dataDir, REPO_ROOT);
      config = { locale: DEFAULT_LOCALE, host: "127.0.0.1", port: 28790, secretPath: `/mcp-${crypto.randomBytes(16).toString("hex")}`, bearerToken: crypto.randomBytes(32).toString("hex"), uiToken: crypto.randomBytes(16).toString("hex"), requireBearerHeader: false, enableOauth: false, enableLocalSse: true, allowAllPaths: false, allowSensitiveFiles: false, allowRestShell: true, allowedRoots: [safeRoot], defaultWorkspaceDir: safeRoot, defaultCwd: safeRoot, inheritAntigravityMcp: false, mcpServers: {}, maxOutputChars: 32000 };
      writeFileAtomicSync(cfgPath, JSON.stringify(config, null, 2));
    }
  }
  if (config.inheritAntigravityMcp) {
    const agyMcp = path.join(USER_HOME, ".gemini", "config", "mcp_config.json");
    if (fs.existsSync(agyMcp)) try { config.mcpServers = { ...(JSON.parse(fs.readFileSync(agyMcp, "utf8")).mcpServers || {}), ...(config.mcpServers || {}) }; } catch {}
  }

  const i18n = getPack(config.locale), tasksDir = path.join(dataDir, "tasks"), tmpDir = path.join(dataDir, "tmp_captures"), trashDir = path.join(dataDir, "trash");
  fs.mkdirSync(tasksDir, { recursive: true }); fs.mkdirSync(tmpDir, { recursive: true });
  const secrets = [config.bearerToken, config.uiToken, config.secretPath?.slice(1), config.workerRelay?.apiToken, config.workerRelay?.syncSecret].filter((x) => x && x.length >= 12);
  const sandbox = new PathSandbox({ allowedRoots: config.allowedRoots || [], allowAllPaths: config.allowAllPaths, allowSensitiveFiles: config.allowSensitiveFiles, internalDirs: [tmpDir], blockedDirs: [dataDir] });
  const getDefaultCwd = () => config.defaultCwd || config.allowedRoots?.[0] || sandbox.defaultRoot || process.cwd();
  const audit = new AuditLogger(path.join(dataDir, "audit.log"), secrets), tasks = new TaskManager({ tasksDir, maxOutputChars: config.maxOutputChars || 32000, extraSecrets: secrets });
  const sessions = new SessionStore(dataDir, getDefaultCwd, secrets), federation = new McpFederation(config, sandbox), winWorker = new NativeWinWorker();
  const writeSkillFile = (base = "") => { try { writeFileAtomicSync(path.join(dataDir, "local-architect-skill.md"), renderLocalArchitectSkill({ publicUrl: base, allowedRoots: config.allowedRoots, configPath: cfgPath })); } catch {} };
  writeSkillFile(config.workerRelay?.workerUrl ? config.workerRelay.workerUrl.replace(/\/+$/, "") : (config.publicDomain ? `https://${config.publicDomain}` : ""));
  const tunnel = new TunnelManager({ config, dataDir, detectProxy: () => winWorker.detectProxyUrl(), onUrlReady: writeSkillFile });
  const maxOut = config.maxOutputChars || 32000, txt = (obj, isError = false) => ({ content: [{ type: "text", text: typeof obj === "string" ? obj : JSON.stringify(obj, null, 2) }], ...(isError ? { isError: true } : {}) });

  async function captureScreenshot({ pid, window_id }) {
    const file = path.join(tmpDir, `cap_${Date.now()}_${crypto.randomBytes(3).toString("hex")}.png`);
    const res = pid && window_id ? await federation.callUpstream("cua", "get_window_state", { pid, window_id, include_accessibility_tree: false, include_screenshot: true, max_image_dimension: 0, screenshot_out_file: file }) : await federation.callUpstream("cua", "get_desktop_state", { max_image_dimension: 0, screenshot_out_file: file });
    if (res.isError || !fs.existsSync(file)) throw new Error(res.content?.[0]?.text || "Screenshot capture failed");
    return file;
  }
  async function clickFallback({ pid, window_id, x, y, delivery_mode }) {
    const base = pid && window_id ? { pid, window_id, x, y, scope: "window", delivery_mode: delivery_mode || "background" } : { x, y, scope: "desktop", delivery_mode: delivery_mode || "foreground" };
    const r = await federation.callUpstream("cua", "click", base);
    return (r.isError && !delivery_mode && /background_unavailable/i.test(r.content?.[0]?.text || "")) ? federation.callUpstream("cua", "click", { ...base, delivery_mode: "foreground" }) : r;
  }
  async function runManagedBuild({ projectDir = getDefaultCwd(), command, postbuildCommand, timeoutSec = 600 }) {
    const rDir = sandbox.resolve(projectDir), lockKey = rDir.toLowerCase(), held = tasks.projectLocks.get(lockKey);
    if (held && tasks.get(held)?.status === "running") return txt({ ok: false, error: "Build mutex active", activeTaskId: held }, true);
    const sh = buildShellCommand(postbuildCommand ? `${command} && ${postbuildCommand}` : command, { tmpDir });
    const t = tasks.spawnJob({ prefix: "build", exe: sh.exe, args: sh.args, cwd: rDir, label: `build:${path.basename(rDir)}`, timeoutMs: timeoutSec * 1000, onFinish: () => { sh.cleanup(); if (tasks.projectLocks.get(lockKey) === t.id) tasks.projectLocks.delete(lockKey); } });
    tasks.projectLocks.set(lockKey, t.id);
    return txt({ taskId: t.id, status: "running", projectDir: rDir });
  }

  const d = (en, name) => i18n.toolZh[name] ? `${en} ${i18n.toolZh[name]}` : en;
  const toolSpecs = [
    ["list_dir", d("List files and subdirectories in a local directory.", "list_dir"), S.obj({ dirPath: S.str, maxEntries: S.int(100) }, ["dirPath"]),
      async ({ dirPath, maxEntries = 100 }) => { const p = sandbox.resolve(dirPath), entries = fs.readdirSync(p, { withFileTypes: true }).filter((e) => !sandbox.isSensitivePath(path.join(p, e.name))).slice(0, maxEntries); return txt(`Directory: ${p}\n\n` + entries.map((e) => `${e.isDirectory() ? "[DIR] " : "[FILE]"} ${e.name}`).join("\n")); }],
    ["read_file", d("Read local text file by line range (SIMD byte-skipping + secret redaction).", "read_file"), S.obj({ filePath: S.str, startLine: S.int(1), endLine: S.int(250) }, ["filePath"]),
      async ({ filePath, startLine = 1, endLine = 250 }) => { const p = sandbox.resolve(filePath), r = readFileRangeSafe(p, startLine, endLine, { extraSecrets: secrets }); return txt(`File: ${p} (lines ${r.startLine}-${r.endLine}/${r.totalLines}${r.hasMore ? `, next=${r.nextStartLine}` : ""})\n\n` + r.lines.map((l, i) => `${r.startLine + i}: ${l}`).join("\n").slice(0, maxOut)); }],
    ["read_image", d("Read PNG/JPEG/WebP/GIF image (<=4 MiB) as native multimodal MCP image content.", "read_image"), S.obj({ filePath: S.str }, ["filePath"]),
      async ({ filePath }) => { const img = readImageSafe(sandbox.resolve(filePath)); return { content: [{ type: "text", text: JSON.stringify({ ok: true, filePath: img.filePath, mimeType: img.mimeType, bytes: img.bytes }) }, { type: "image", data: img.dataBase64, mimeType: img.mimeType }] }; }],
    ["write_file", d("Atomically write or append UTF-8 text to a local file.", "write_file"), S.obj({ filePath: S.str, content: S.str, append: S.bool(false) }, ["filePath", "content"]),
      async ({ filePath, content, append = false }) => { const p = sandbox.resolve(filePath, { forWrite: true }); if (append) { fs.mkdirSync(path.dirname(p), { recursive: true }); fs.appendFileSync(p, content, "utf8"); } else writeFileAtomicSync(p, Buffer.from(content, "utf8")); return txt(`${append ? "Appended" : "Wrote"} ${content.length} chars to ${p}`); }],
    ["edit_file", d("Surgical substring replacement preserving mixed/CRLF/LF line endings and UTF-8 BOM.", "edit_file"), S.obj({ filePath: S.str, target: S.str, replacement: S.str, replaceAll: S.bool(false), dryRun: S.bool(false) }, ["filePath", "target", "replacement"]),
      async (args) => { const r = editFileSafe({ ...args, filePath: sandbox.resolve(args.filePath, { forWrite: true }) }); return txt(r, !r.ok); }],
    ["batch_read", d("Read up to 15 file ranges in one round-trip with max-min water-filling quota.", "batch_read"), S.obj({ items: S.arr(S.obj({ filePath: S.str, startLine: S.int(), endLine: S.int() }, ["filePath"])), maxTotalChars: S.int(16000) }, ["items"]),
      async ({ items, maxTotalChars = 16000 }) => txt(batchReadFast(items, (p) => sandbox.resolve(p), { maxTotalChars, extraSecrets: secrets }))],
    ["batch_edit", d("Conflict-checked atomic multi-file edit with rollback and optional verify.", "batch_edit"), S.obj({ edits: S.arr({ type: "object" }), dryRun: S.bool(false), verify: { type: "object" } }, ["edits"]),
      async ({ edits, dryRun = false, verify }) => {
        const res = batchEditSafe(edits, (p, o) => sandbox.resolve(p, o), { dryRun });
        if (!dryRun && verify?.command) { const vCwd = verify.cwd ? sandbox.resolve(verify.cwd) : path.dirname(sandbox.resolve(edits[0].filePath)), sh = buildShellCommand(verify.command, { tmpDir }); try { res.verify = await runSyncProcess({ exe: sh.exe, args: sh.args, cwd: vCwd, timeoutMs: (verify.timeoutSec || 30) * 1000, extraSecrets: secrets }); } finally { sh.cleanup(); } }
        return txt(res);
      }],
    ["find_files", d("Ultra-fast early-abort file discovery powered by native ripgrep.", "find_files"), S.obj({ rootDir: S.str, pattern: { type: "string", default: "*" }, maxResults: S.int(100), excludeDirs: S.arr() }, ["rootDir"]),
      async (args) => txt(await findFilesFast({ ...args, rootDir: sandbox.resolve(args.rootDir) }))],
    ["grep_search", d("100x faster streaming code search with >32KiB minified-line guard and JS fallback.", "grep_search"), S.obj({ rootDir: S.str, query: S.str, isRegex: S.bool(false), caseSensitive: S.bool(false), fileGlob: { type: "string", default: "*" }, maxResults: S.int(80), contextLines: S.int(0), filesOnly: S.bool(false) }, ["rootDir", "query"]),
      async (args) => txt(await grepSearchFast({ ...args, rootDir: sandbox.resolve(args.rootDir), extraSecrets: secrets }))],
    ["code_outline", d("O(N) single-pass structural symbol extractor.", "code_outline"), S.obj({ filePath: S.str, maxItems: S.int(200) }, ["filePath"]),
      async ({ filePath, maxItems = 200 }) => txt(codeOutlineFast(sandbox.resolve(filePath), { maxItems }))],
    ["batch_outline", d("Extract structural code outlines across up to 40 files.", "batch_outline"), S.obj({ filePaths: S.arr(), maxItemsPerFile: S.int(60), maxTotalChars: S.int(16000) }, ["filePaths"]),
      async ({ filePaths, maxItemsPerFile = 60, maxTotalChars = 16000 }) => txt(batchOutlineFast(filePaths, (p) => sandbox.resolve(p), { maxItemsPerFile, maxTotalChars }))],
    ["batch_search", d("Execute up to 10 grep/find/git queries concurrently with multi-pattern coalescing.", "batch_search"), S.obj({ queries: S.arr({ type: "object" }), maxTotalChars: S.int(16000) }, ["queries"]),
      async ({ queries, maxTotalChars = 16000 }) => txt(await batchSearchFast(queries, (p) => sandbox.resolve(p), { maxTotalChars, extraSecrets: secrets }))],
    ["fs_manage", d("Symlink & hardlink guarded move, copy, mkdir, or trash-backed delete.", "fs_manage"), S.obj({ action: S.enm(["move", "copy", "delete", "mkdir"]), sourcePath: S.str, destPath: S.str, overwrite: S.bool(false), backupOnDelete: S.bool(true) }, ["action", "sourcePath"]),
      async (args) => txt(fsManageSafe({ ...args, trashDir, sandbox }))],
    ["project_bootstrap", d("One-shot project snapshot: top-level files, git, package.json, docs, and MEMORY.", "project_bootstrap"), S.obj({ projectDir: S.str, maxChars: S.int(14000) }, ["projectDir"]),
      async ({ projectDir, maxChars = 14000 }) => { const mem = config.memoryFilePath || path.join(USER_HOME, ".gemini", "config", "plugins", "agy-memory", "memory", "MEMORY.md"); return txt(await projectBootstrapFast(sandbox.resolve(projectDir), { memoryPath: mem, sidecarPath: path.join(path.dirname(mem), "MEMORY.gemini.md"), maxChars, extraSecrets: secrets })); }],
    ["project_diagnostics", d("In-process V8 JS syntax check, tsc --noEmit, or eslint.", "project_diagnostics"), S.obj({ projectDir: S.str, kind: S.enm(["auto", "tsc", "eslint", "node_syntax"], "auto"), timeoutSec: S.int(45) }, ["projectDir"]),
      async ({ projectDir, kind = "auto", timeoutSec = 45 }) => txt(await runProjectDiagnosticsFast({ projectDir: sandbox.resolve(projectDir), kind, timeoutMs: timeoutSec * 1000 }))],
    ["git_inspect", d("Non-interactive read-only git status, diff_stat, diff, or log.", "git_inspect"), S.obj({ repoDir: S.str, mode: S.enm(["status", "diff_stat", "diff", "log"], "status"), filePath: S.str, limit: S.int(10) }, ["repoDir"]),
      async ({ repoDir, mode = "status", filePath, limit = 10 }) => { const rDir = sandbox.resolve(repoDir); if (filePath) sandbox.resolve(path.resolve(rDir, filePath)); const r = await spawnCollect("git", ["--no-pager", "-c", "protocol.ext.allow=never", "-C", rDir, ...(mode === "status" ? ["status", "--short", "-b"] : mode === "diff_stat" ? ["diff", "--stat"] : mode === "diff" ? ["diff", ...(filePath ? ["--", filePath] : [])] : ["log", "--oneline", "-n", String(limit)])], { cwd: rDir, timeoutMs: 15000 }); return txt(redactSecrets(r.stdout || r.stderr || "(clean)", secrets).slice(0, maxOut)); }],
    ["git_action", d("Flag-whitelisted Git write operations with secret-file exclusion on broad add.", "git_action"), S.obj({ repoDir: S.str, action: S.enm(["add", "commit", "push", "pull", "stash", "checkout", "branch"]), paths: S.arr(), message: S.str, remote: { type: "string", default: "origin" }, branchName: S.str, extraArgs: S.arr() }, ["repoDir", "action"]),
      async ({ repoDir, action, paths = [], message, remote = "origin", branchName, extraArgs = [] }) => {
        const rDir = sandbox.resolve(repoDir), safe = { add: new Set(["-u", "-A"]), commit: new Set(["--no-verify", "--amend", "--allow-empty", "-a"]), push: new Set(["-u", "--set-upstream", "--force-with-lease", "--tags", "--no-verify"]), pull: new Set(["--rebase", "--autostash", "--tags"]), stash: new Set(["-u", "pop", "list", "apply", "drop"]), checkout: new Set(["-b"]), branch: new Set(["-a", "-d", "-D"]) }[action] || new Set();
        if (extraArgs.some((f) => !safe.has(f)) || remote?.startsWith("-") || branchName?.startsWith("-")) return txt("Disallowed git argument/flag", true);
        for (const p of paths) { if (p.startsWith("-")) return txt(`Invalid path: ${p}`, true); sandbox.resolve(path.resolve(rDir, p)); }
        const gArgs = ["--no-pager", "-c", "protocol.ext.allow=never", "-C", rDir];
        if (action === "add") gArgs.push("add", ...(paths.length ? ["--", ...paths] : ["-A", "--", ".", ...GIT_ADD_EXCLUDES]));
        else if (action === "commit") { if (!message) return txt("message required", true); gArgs.push("commit", "-m", message, ...extraArgs); }
        else if (action === "push" || action === "pull") gArgs.push(action, ...extraArgs, "--", remote, ...(branchName ? [branchName] : []));
        else if (action === "checkout") { if (!branchName) return txt("branchName required", true); gArgs.push("checkout", ...extraArgs, branchName); }
        else if (action === "branch") gArgs.push("branch", ...extraArgs, ...(branchName ? [branchName] : []));
        else if (action === "stash") { const sub = extraArgs.find((x) => ["pop", "list", "apply", "drop"].includes(x)); sub ? gArgs.push("stash", sub) : gArgs.push("stash", "push", ...extraArgs, ...(message ? ["-m", message] : []), ...(paths.length ? ["--", ...paths] : [])); }
        const r = await spawnCollect("git", gArgs, { cwd: rDir, timeoutMs: 45000 });
        return txt({ ok: r.code === 0, stdout: redactSecrets(r.stdout.trim(), secrets), stderr: redactSecrets(r.stderr.trim(), secrets) }, r.code !== 0);
      }],
    ["worktree_manage", d("Isolated multi-agent Git worktree manager (create/list/diff/merge/clean).", "worktree_manage"), S.obj({ action: S.enm(["create", "list", "diff", "merge", "clean"]), repoDir: S.str, task: S.str, baseBranch: S.str, sessionId: S.str, abortOnConflict: S.bool(true), force: S.bool(false) }, ["action", "repoDir"]),
      async (args) => txt(await worktreeOp({ ...args, sandbox, sessions }))],
    ["session_sync", d("Cross-agent session state store & atomic ACTIVE_SESSIONS.md handoff board.", "session_sync"), S.obj({ action: S.enm(["start", "resume", "report", "finish", "list", "render"], "list"), sessionId: S.str, objective: S.str, summary: S.str, nextStep: S.str, blockers: S.str, projectDir: S.str, branch: S.str, worktreePath: S.str, actor: S.str, status: S.enm(["all", "active", "completed"], "all") }),
      async (args) => { if (args.projectDir) args.projectDir = sandbox.resolve(args.projectDir); if (args.worktreePath) args.worktreePath = sandbox.resolve(args.worktreePath); return txt(await sessions.op(args)); }],
    ["run_shell", d("Execute workspace-jailed shell command (UTF-8 PowerShell / bash).", "run_shell"), S.obj({ command: S.str, cwd: S.str, asyncMode: S.bool(false), timeoutSec: S.int(45) }, ["command"]),
      async ({ command, cwd = getDefaultCwd(), asyncMode = false, timeoutSec = 45 }) => {
        const rCwd = sandbox.resolve(cwd), sh = buildShellCommand(command, { tmpDir, allowStdin: asyncMode });
        if (asyncMode) return txt({ taskId: tasks.spawnJob({ prefix: "sh", exe: sh.exe, args: sh.args, cwd: rCwd, label: command.slice(0, 100), allowStdin: true, timeoutMs: timeoutSec * 1000, onFinish: sh.cleanup }).id, status: "running" });
        try { const r = await runSyncProcess({ exe: sh.exe, args: sh.args, cwd: rCwd, timeoutMs: timeoutSec * 1000, maxOutputChars: maxOut, extraSecrets: secrets }); return txt(`ExitCode: ${r.exitCode}\n--- STDOUT ---\n${r.stdout}\n--- STDERR ---\n${r.stderr}`, r.isError); } finally { sh.cleanup(); }
      }],
    ["run_script", d("Execute Node.js or Python source directly via UTF-8 script file.", "run_script"), S.obj({ runtime: S.enm(["node", "python"]), code: S.str, args: S.arr(), cwd: S.str, esm: S.bool(false), asyncMode: S.bool(false), timeoutSec: S.int(60) }, ["runtime", "code"]),
      async ({ runtime, code, args = [], cwd = getDefaultCwd(), esm = false, asyncMode = false, timeoutSec = 60 }) => {
        const rCwd = sandbox.resolve(cwd), sf = path.join(tmpDir, `script_${Date.now()}_${crypto.randomBytes(4).toString("hex")}${runtime === "python" ? ".py" : (esm ? ".mjs" : ".cjs")}`);
        fs.writeFileSync(sf, code, "utf8");
        const cleanup = () => { try { fs.rmSync(sf, { force: true }); } catch {} }, exe = runtime === "node" ? process.execPath : (config.pythonPath || (process.platform === "win32" ? "python" : "python3"));
        const env = runtime === "node" ? { NODE_PATH: [path.join(rCwd, "node_modules"), process.env.NODE_PATH || ""].filter(Boolean).join(path.delimiter) } : { PYTHONPATH: [rCwd, process.env.PYTHONPATH || ""].filter(Boolean).join(path.delimiter) };
        if (asyncMode) return txt({ taskId: tasks.spawnJob({ prefix: "script", exe, args: [sf, ...args], cwd: rCwd, label: `[${runtime}] ${code.slice(0, 60)}`, env, timeoutMs: timeoutSec * 1000, onFinish: cleanup }).id, status: "running" });
        try { const r = await runSyncProcess({ exe, args: [sf, ...args], cwd: rCwd, env, timeoutMs: timeoutSec * 1000, maxOutputChars: maxOut, extraSecrets: secrets }); return txt(`Runtime: ${runtime}\nExitCode: ${r.exitCode}\n--- STDOUT ---\n${r.stdout}\n--- STDERR ---\n${r.stderr}`, r.isError); } finally { cleanup(); }
      }],
    ["run_checks", d("Run up to 6 verification commands concurrently.", "run_checks"), S.obj({ checks: S.arr({ type: "object" }), timeoutSec: S.int(45) }, ["checks"]),
      async ({ checks, timeoutSec = 45 }) => {
        const results = await Promise.all(checks.slice(0, 6).map(async (c, i) => {
          const rCwd = sandbox.resolve(c.cwd || getDefaultCwd()), sh = buildShellCommand(c.command, { tmpDir }), t0 = Date.now();
          try { const r = await runSyncProcess({ exe: sh.exe, args: sh.args, cwd: rCwd, timeoutMs: (c.timeoutSec || timeoutSec) * 1000, maxOutputChars: 4000, extraSecrets: secrets }); return { name: c.name || `check_${i + 1}`, ok: !r.isError, exitCode: r.exitCode, durationMs: Date.now() - t0, output: `${r.stdout}\n${r.stderr}`.trim().slice(0, 2000) }; } finally { sh.cleanup(); }
        }));
        const passedCount = results.filter((x) => x.ok).length; return txt({ allPassed: passedCount === results.length, passedCount, failedCount: results.length - passedCount, results });
      }],
    ["get_task_status", "Inspect async task status with incremental offsets.", S.obj({ taskId: S.str, raw: S.bool(false), stdoutOffset: S.int(0), stderrOffset: S.int(0) }, ["taskId"]),
      async ({ taskId, raw = false, stdoutOffset = 0, stderrOffset = 0 }) => { const t = tasks.get(taskId); return t ? txt(tasks.formatStatus(t, { raw, stdoutOffset, stderrOffset })) : txt(`Task not found: ${taskId}`, true); }],
    ["wait_task", "Event-driven 0ms-latency wait for async tasks.", S.obj({ taskId: S.str, taskIds: S.arr(), waitMode: S.enm(["any", "all"], "any"), maxWaitSec: S.int(45), raw: S.bool(false), stdoutOffset: S.int(0), stderrOffset: S.int(0), sendInput: S.str }),
      async ({ taskId, taskIds, waitMode = "any", maxWaitSec = 45, raw = false, stdoutOffset = 0, stderrOffset = 0, sendInput }) => {
        const ids = [...new Set([...(taskId ? [taskId] : []), ...(taskIds || [])])]; if (!ids.length) return txt("taskId or taskIds[] required", true);
        const { waitedMs, snapshots } = await tasks.waitTasks({ taskIds: ids, waitMode, maxWaitMs: Math.min(55, maxWaitSec) * 1000, sendInput });
        return (!taskIds?.length && ids.length === 1) ? (snapshots[0].task ? txt({ ...tasks.formatStatus(snapshots[0].task, { raw, stdoutOffset, stderrOffset }), waitedMs }) : txt(`Task not found: ${ids[0]}`, true)) : txt({ waitMode, waitedMs, tasks: snapshots.map(({ id, task }) => task ? tasks.formatStatus(task, { raw }) : { id, status: "not_found" }) });
      }],
    ["list_tasks", "List recent async tasks.", S.obj({ limit: S.int(20), status: { type: "string", default: "all" }, prefix: { type: "string", default: "" } }), async (args) => txt(tasks.list(args))],
    ["cancel_task", "Terminate a running async task tree.", S.obj({ taskId: S.str }, ["taskId"]), async ({ taskId }) => txt(await tasks.cancel(taskId))],
    ["local_memory", "Read, search, or append shared local MEMORY.md.", S.obj({ action: S.enm(["read", "search", "append"], "read"), query: S.str, entry: S.str }),
      async (args) => { const m = config.memoryFilePath || path.join(USER_HOME, ".gemini", "config", "plugins", "agy-memory", "memory", "MEMORY.md"); return txt(localMemoryOp({ ...args, memoryPath: m, sidecarPath: path.join(path.dirname(m), "MEMORY.gemini.md") })); }],
    ["dispatch_antigravity", "Dispatch tasks asynchronously to local Antigravity CLI.", S.obj({ prompt: S.str, workspaceDir: S.str, model: S.str, mode: { type: "string", default: "accept-edits" }, timeoutSec: S.int(600) }, ["prompt"]),
      async ({ prompt, workspaceDir = getDefaultCwd(), model, mode = "accept-edits", timeoutSec = 600 }) => {
        const rDir = sandbox.resolve(workspaceDir), agyBin = config.agyPath || (process.platform === "win32" ? path.join(LOCAL_APPDATA, "agy", "bin", "agy.exe") : "agy"), proxy = await winWorker.detectProxyUrl();
        return txt({ taskId: tasks.spawnJob({ prefix: "agy", exe: agyBin, args: ["-p", prompt, "--mode", mode, "--output-format", "text", "--add-dir", rDir, "--dangerously-skip-permissions", ...(model ? ["--model", model] : [])], cwd: rDir, label: prompt.slice(0, 80), env: proxy ? { HTTPS_PROXY: proxy, HTTP_PROXY: proxy } : {}, timeoutMs: timeoutSec * 1000 }).id, status: "running", workspaceDir: rDir });
      }],
    ["dispatch_gemini_cli", "Dispatch tasks asynchronously to local Gemini CLI.", S.obj({ prompt: S.str, workspaceDir: S.str, model: S.str, timeoutSec: S.int(180) }, ["prompt"]),
      async ({ prompt, workspaceDir = getDefaultCwd(), model, timeoutSec = 180 }) => {
        const rDir = sandbox.resolve(workspaceDir), apiKey = config.geminiCliApiKey || config.geminiApiKey || process.env.GEMINI_API_KEY; if (!apiKey) return txt("GEMINI_API_KEY not configured", true);
        const proxy = await winWorker.detectProxyUrl(), bin = config.geminiCliPath || (process.platform === "win32" ? "gemini.cmd" : "gemini");
        return txt({ taskId: tasks.spawnJob({ prefix: "gcli", exe: bin, args: ["--skip-trust", "-y", ...(model ? ["-m", model] : []), "-p", prompt], cwd: rDir, label: prompt.slice(0, 80), env: { GEMINI_API_KEY: apiKey, ...(proxy ? { HTTPS_PROXY: proxy, HTTP_PROXY: proxy } : {}) }, stripSecrets: false, timeoutMs: timeoutSec * 1000 }).id, status: "running" });
      }],
    ["list_antigravity_conversations", "List local Antigravity conversation transcripts.", S.obj({ limit: S.int(20) }),
      async ({ limit = 20 }) => { const bd = path.join(USER_HOME, ".gemini", "antigravity", "brain"); return fs.existsSync(bd) ? txt(fs.readdirSync(bd, { withFileTypes: true }).filter((e) => e.isDirectory() && /^[0-9a-f-]{36}$/i.test(e.name)).map((e) => ({ id: e.name, updatedAt: fs.statSync(path.join(bd, e.name)).mtime.toISOString() })).sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)).slice(0, limit)) : txt("Brain dir not found", true); }],
    ["read_conversation_transcript", "Read tail lines from local Antigravity transcript.", S.obj({ conversationId: S.str, tailLines: S.int(15) }, ["conversationId"]),
      async ({ conversationId, tailLines = 15 }) => { if (!/^[a-zA-Z0-9_-]{3,80}$/.test(conversationId)) return txt("Invalid conversationId", true); const p = path.join(USER_HOME, ".gemini", "antigravity", "brain", conversationId, ".system_generated", "logs", "transcript.jsonl"); return fs.existsSync(p) ? txt(redactSecrets(readTailLinesSafe(p, tailLines).join("\n").slice(-maxOut), secrets)) : txt("Transcript not found", true); }],
    ["manage_process", "List listening TCP ports, start detached process, or stop PID tree.", S.obj({ action: S.enm(["list_ports", "start_detached", "stop_pid"]), commandLine: S.str, cwd: S.str, pid: S.int() }, ["action"]),
      async ({ action, commandLine, cwd = getDefaultCwd(), pid }) => {
        if (action === "stop_pid") return (!pid || pid === process.pid || pid === process.ppid) ? txt("Refusing invalid/self PID", true) : txt({ stoppedPid: pid, ok: await killProcessTree(pid) });
        if (action === "start_detached") { if (!commandLine) return txt("commandLine required", true); const rCwd = sandbox.resolve(cwd), sh = buildShellCommand(commandLine, { tmpDir }); spawn(sh.exe, sh.args, { cwd: rCwd, env: safeChildEnv(rCwd), detached: true, stdio: "ignore", windowsHide: true }).unref(); return txt({ ok: true, cwd: rCwd }); }
        const sh = buildShellCommand(process.platform === "win32" ? "Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Select-Object -First 40 LocalPort,OwningProcess | ConvertTo-Json -Compress" : "ss -tulpn 2>/dev/null | head -n 40", { tmpDir });
        try { return txt((await runSyncProcess({ exe: sh.exe, args: sh.args, cwd: getDefaultCwd(), timeoutMs: 8000 })).stdout || "[]"); } finally { sh.cleanup(); }
      }],
    ["browser_cua", d("Human-like browser automation via official cua-driver MCP.", "browser_cua"), S.obj({ action: S.enm(["prepare", "get_state", "navigate", "click", "type", "select", "dialog", "download"]), args: { type: "object" } }, ["action"]),
      async ({ action, args = {} }) => federation.callUpstream("cua", ({ prepare: "browser_prepare", get_state: "get_browser_state", navigate: "browser_navigate", click: "browser_click", type: "browser_type", select: "browser_select", dialog: "browser_dialog", download: "browser_download" })[action], args)],
    ["browser_devtools", d("Chrome DevTools inspection & automation via chrome-devtools-mcp.", "browser_devtools"), S.obj({ action: S.str, args: { type: "object" }, reconnect: S.bool(false), browserUrl: S.str }, ["action"]),
      async ({ action, args = {}, reconnect = false, browserUrl }) => { if (reconnect || browserUrl) await federation.reconnectDevtools(browserUrl); return await federation.callUpstream("devtools", action, args); }],
    ["desktop_ocr_find", d("Persistent WinRT OCR text locator with optional click.", "desktop_ocr_find"), S.obj({ query: { type: "string", default: "" }, pid: S.int(), window_id: S.int(), click: S.bool(false), matchIndex: S.int(0), delivery_mode: S.str }),
      async ({ query = "", pid, window_id, click = false, matchIndex = 0, delivery_mode }) => {
        let png = null;
        try { png = await captureScreenshot({ pid, window_id }); const parsed = await winWorker.request("ocr", { imagePath: png, query }); if (parsed.matches && !Array.isArray(parsed.matches)) parsed.matches = [parsed.matches]; if (parsed.lines && !Array.isArray(parsed.lines)) parsed.lines = [parsed.lines]; return txt({ ...parsed, clicked: (click && parsed.matches?.[matchIndex]) ? await clickFallback({ pid, window_id, x: parsed.matches[matchIndex].cx, y: parsed.matches[matchIndex].cy, delivery_mode }) : null }); }
        finally { if (png) fs.rmSync(png, { force: true }); }
      }],
    ["desktop_find_image", d("Integral-Image + RGB Color Hybrid template matcher.", "desktop_find_image"), S.obj({ templatePath: S.str, pid: S.int(), window_id: S.int(), threshold: S.num(0.8), scales: { type: "string", default: "1.0" }, click: S.bool(false), delivery_mode: S.str }, ["templatePath"]),
      async ({ templatePath, pid, window_id, threshold = 0.8, scales = "1.0", click = false, delivery_mode }) => {
        const tpl = sandbox.resolve(templatePath), sc = scales.split(",").map(Number).filter((n) => n > 0.05 && n <= 5.0); let png = null;
        try { png = await captureScreenshot({ pid, window_id }); const parsed = await winWorker.request("match", { screenPath: png, templatePath: tpl, threshold, scales: sc.length ? sc : [1.0] }); return txt({ ...parsed, clicked: (click && parsed.found) ? await clickFallback({ pid, window_id, x: parsed.cx, y: parsed.cy, delivery_mode }) : null }); }
        finally { if (png) fs.rmSync(png, { force: true }); }
      }],
    ["vision_inspect", "Zero-disk-secret Gemini Vision analyzer.", S.obj({ prompt: S.str, imagePath: S.str, pid: S.int(), window_id: S.int(), model: { type: "string", default: "gemini-2.5-flash" }, maxDimension: S.int(1280), crop: { type: "object" }, click: S.bool(false), delivery_mode: S.str }, ["prompt"]),
      async ({ prompt, imagePath, pid, window_id, model = "gemini-2.5-flash", maxDimension = 1280, crop, click = false, delivery_mode }) => {
        let png = null;
        try { const target = imagePath ? sandbox.resolve(imagePath) : (png = await captureScreenshot({ pid, window_id })); const res = await inspectVisionWithGemini({ worker: winWorker, imagePath: target, prompt, tmpDir, model, maxDimension, crop, apiKey: config.visionGeminiApiKey || config.geminiApiKey || process.env.GEMINI_API_KEY, fallbackUrl: config.visionFallbackUrl, fallbackModels: config.visionFallbackModels }); return txt({ ...res, clicked: (click && !imagePath && res.pixelCoords) ? await clickFallback({ pid, window_id, ...res.pixelCoords, delivery_mode }) : null }); }
        finally { if (png) fs.rmSync(png, { force: true }); }
      }],
    ["managed_build", "Generalized mutex-locked build runner.", S.obj({ projectDir: S.str, command: S.str, postbuildCommand: S.str, timeoutSec: S.int(600) }, ["projectDir", "command"]), runManagedBuild],
    ["cocos_build", "Cocos Creator CLI build alias backed by managed_build.", S.obj({ platform: { type: "string", default: "wechatgame" }, projectDir: S.str, configPath: S.str, runPostbuild: S.bool(true), timeoutSec: S.int(600) }),
      async ({ platform = "wechatgame", projectDir = getDefaultCwd(), configPath, runPostbuild = true, timeoutSec = 600 }) => {
        if (!config.cocosCreatorPath) return txt("cocosCreatorPath not configured", true);
        const rDir = sandbox.resolve(projectDir), cfgFile = configPath ? sandbox.resolve(configPath) : path.join(rDir, "tools", platform === "wechatgame" ? "build-wechat.json" : "build-web.json");
        const post = platform === "wechatgame" && runPostbuild && fs.existsSync(path.join(rDir, "tools", "postbuild_wechat.py")) ? `python "${path.join(rDir, "tools", "postbuild_wechat.py")}"` : "";
        return runManagedBuild({ projectDir: rDir, command: `"${config.cocosCreatorPath}" --project "${rDir}" --build "configPath=${cfgFile.replace(/\\/g, "/")}"`, postbuildCommand: post, timeoutSec });
      }]
  ];

  for (const [pubName, cuaName, en] of [
    ["desktop_list_windows", "list_windows", "List top-level desktop windows."], ["desktop_get_window_state", "get_window_state", "Read window UIA accessibility tree and optional screenshot."],
    ["desktop_get_desktop_state", "get_desktop_state", "Capture full primary desktop screenshot."], ["desktop_bring_to_front", "bring_to_front", "Bring target window to OS foreground."],
    ["desktop_click", "click", "Click UI element by element_token or x/y coordinates."], ["desktop_type_text", "type_text", "Type text into element_token, window coordinates, or foreground window."],
    ["desktop_scroll", "scroll", "Scroll up/down/left/right in window or desktop."], ["desktop_drag", "drag", "Press-drag-release gesture from (from_x,from_y) to (to_x,to_y)."],
    ["desktop_run_steps", "run_steps", "Execute up to 32 desktop GUI actions in one round-trip."]
  ]) toolSpecs.push([pubName, d(en, pubName), S.obj({}, [], true), async (args) => federation.callUpstream("cua", cuaName, args)]);

  toolSpecs.push(
    ["desktop_hotkey", "Press single key or hotkey chord.", S.obj({ keys: S.arr() }, ["keys"], true), async ({ keys, ...rest }) => federation.callUpstream("cua", keys.length === 1 ? "press_key" : "hotkey", keys.length === 1 ? { key: keys[0], ...rest } : { keys, ...rest })],
    ["desktop_clipboard", "Read or write system clipboard.", S.obj({ action: S.enm(["read", "write"]), text: S.str, image_path: S.str, file_path: S.str }, ["action"]), async ({ action, ...rest }) => federation.callUpstream("cua", action === "read" ? "clipboard_read" : "clipboard_write", rest)],
    ["desktop_window_control", "Extended CUA window/app control.", S.obj({ action: S.str, args: { type: "object" } }, ["action"]), async ({ action, args = {} }) => federation.callUpstream("cua", action, args)]
  );

  const READ_ONLY = new Set(["list_dir", "read_file", "read_image", "batch_read", "find_files", "grep_search", "code_outline", "batch_outline", "batch_search", "project_bootstrap", "project_diagnostics", "git_inspect", "get_task_status", "wait_task", "list_tasks", "list_antigravity_conversations", "read_conversation_transcript", "desktop_list_windows", "desktop_get_window_state", "desktop_get_desktop_state"]);
  const compiledTools = toolSpecs.map(([name, description, inputSchema]) => ({ name, description, inputSchema, ...(READ_ONLY.has(name) ? { annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true } } : {}) }));
  const compiledToolsJson = JSON.stringify(compiledTools), hasCustomUpstreams = () => federation.upstreams.size > 2, handlerMap = new Map(toolSpecs.map(([name, , , fn]) => [name, fn]));

  async function listAllTools() {
    const extras = [];
    for (const [srvName, up] of federation.upstreams) { if (srvName === "cua" || srvName === "devtools") continue; try { for (const t of await up.listTools()) extras.push({ name: `${srvName}__${t.name}`, description: `[${srvName}] ${t.description || ""}`, inputSchema: t.inputSchema || { type: "object" } }); } catch {} }
    return extras.length ? [...compiledTools, ...extras] : compiledTools;
  }
  async function invokeTool(name, rawArgs = {}) {
    audit.log(name, rawArgs);
    const fn = handlerMap.get(name);
    if (fn) { try { return await fn(rawArgs); } catch (err) { return txt(`[${name} error] ${err?.message || err}${err?.hint ? `\nHint: ${err.hint}` : ""}`, true); } }
    if (name.includes("__")) { const idx = name.indexOf("__"); return await federation.callUpstream(name.slice(0, idx), name.slice(idx + 2), rawArgs); }
    return txt(`Unknown tool: ${name}`, true);
  }
  async function handleJsonRpcMessage(msg) {
    if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") return { resp: { jsonrpc: "2.0", id: msg?.id ?? null, error: { code: -32600, message: "Invalid JSON-RPC 2.0" } } };
    const { method, id } = msg, hasId = "id" in msg, params = (msg.params && typeof msg.params === "object") ? msg.params : {};
    if (method.startsWith("notifications/")) return { resp: null };
    if (method === "ping") return { resp: hasId ? { jsonrpc: "2.0", id, result: {} } : null };
    if (method === "initialize") { const reqVer = String(params.protocolVersion || "").trim(); return { sid: `hh_mcp_${crypto.randomBytes(12).toString("hex")}`, resp: hasId ? { jsonrpc: "2.0", id, result: { protocolVersion: MCP_VERSIONS.has(reqVer) ? reqVer : "2025-03-26", capabilities: { tools: { listChanged: false } }, serverInfo: { name: "gemini-hyperhub", version: "4.0.0" }, instructions: i18n.instructions } } : null }; }
    if (method === "tools/list") return { resp: hasId ? { jsonrpc: "2.0", id, result: { tools: await listAllTools() } } : null };
    if (method === "tools/call") { const tname = String(params.name || "").trim(), targs = params.arguments ?? {}; if (!tname || typeof targs !== "object" || Array.isArray(targs)) return { resp: hasId ? { jsonrpc: "2.0", id, error: { code: -32602, message: "Invalid params" } } : null }; return { resp: hasId ? { jsonrpc: "2.0", id, result: await invokeTool(tname, targs) } : null }; }
    return { resp: hasId ? { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } } : null };
  }
  function createProtocolServer() {
    const s = new Server({ name: "gemini-hyperhub", version: "4.0.0" }, { capabilities: { tools: {} }, instructions: i18n.instructions });
    s.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: await listAllTools() }));
    s.setRequestHandler(CallToolRequestSchema, async (req) => invokeTool(req.params.name, req.params.arguments || {}));
    return s;
  }
  return { dataDir, cfgPath, config, i18n, secrets, sandbox, tasks, sessions, federation, winWorker, tunnel, compiledTools, compiledToolsJson, hasCustomUpstreams, handlerMap, getDefaultCwd, writeSkillFile, handleJsonRpcMessage, createProtocolServer, close: () => { tunnel.stop(); federation.closeAll(); winWorker.close(); audit.stop(); } };
}

async function readBody(req, maxBytes = 2 * 1024 * 1024) {
  const chunks = []; let total = 0;
  for await (const c of req) { if ((total += c.length) > maxBytes) { const e = new Error(`Payload exceeds ${maxBytes} bytes`); e.status = 413; throw e; } chunks.push(c); }
  return Buffer.concat(chunks).toString("utf8");
}
const sendJson = (res, status, obj, hdr = {}) => { res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...hdr }); res.end(JSON.stringify(obj)); };

function buildSafeRestExecSpec(body, config, tmpDir) {
  const tool = String(body.tool || "").trim();
  if (tool === "shell") { if (config.allowRestShell === false) { const e = new Error("REST shell disabled"); e.status = 403; throw e; } const cmd = String(body.command || body.args?.[0] || "").trim(); if (!cmd) throw new Error("shell command required"); return buildShellCommand(cmd, { tmpDir }); }
  if (!REST_EXEC_ALLOWLIST.has(tool)) { const e = new Error(`Tool '${tool}' is not in REST allowlist (${[...REST_EXEC_ALLOWLIST].join(", ")})`); e.status = 403; throw e; }
  const rawArgs = Array.isArray(body.args) ? body.args : [];
  if (rawArgs.length > 40 || rawArgs.some((a) => typeof a !== "string" || a.includes("\0") || a.length > 4096)) throw new Error("Invalid args array");
  if (tool === "git" && rawArgs.some((a) => /^--(?:exec-path|upload-pack|receive-pack|ext-diff|git-dir|work-tree|output)/i.test(a))) { const e = new Error("Forbidden git flag"); e.status = 403; throw e; }
  return { exe: tool, args: rawArgs, cleanup: () => {} };
}

function renderOAuthConsent(i18n, { clientName, callbackHost, workspaceLabel, hidden, preVerified = false, errorMsg = "" }) {
  const o = i18n.oauth, inputs = Object.entries(hidden).map(([k, v]) => `<input type="hidden" name="${escHtml(k)}" value="${escHtml(v)}">`).join("");
  const authField = preVerified ? `<div style="background:#052e16;border:1px solid #22c55e;color:#bbf7d0;padding:10px 12px;border-radius:8px;font-size:13px;margin-bottom:14px">${escHtml(o.autoVerified)}</div>` : `<label style="font-size:13px">${escHtml(o.label)}</label><input name="gateway_token" type="password" autocomplete="off" required placeholder="Bearer Token">`;
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escHtml(o.title)}</title><style>body{font-family:system-ui,sans-serif;background:#0b1120;color:#f8fafc;margin:0;padding:24px;display:flex;align-items:center;justify-content:center;min-height:100vh}.card{max-width:480px;width:100%;background:#162033;border:1px solid #293855;border-radius:14px;padding:24px}.box{background:#090e1a;border:1px solid #293855;border-radius:8px;padding:12px;font-size:13px;margin:14px 0}input[type=password]{width:100%;box-sizing:border-box;padding:10px;border-radius:8px;border:1px solid #293855;background:#090e1a;color:#f8fafc;font-family:monospace;margin:8px 0 14px}.row{display:flex;gap:10px}button{flex:1;padding:11px;border-radius:8px;border:0;font-weight:700;cursor:pointer}.ok{background:#22c55e;color:#052e16}.no{background:#334155;color:#f8fafc}.err{background:#450a0a;border:1px solid #ef4444;color:#fecaca;padding:10px;border-radius:8px;font-size:13px;margin-bottom:12px}</style></head><body><div class="card"><h2 style="margin:0 0 6px">${escHtml(o.title)}</h2><div style="color:#94a3b8;font-size:13.5px">${escHtml(o.sub)}</div><div class="box"><div><b>${escHtml(o.client)}:</b> ${escHtml(clientName)}</div><div><b>${escHtml(o.callback)}:</b> ${escHtml(callbackHost)}</div><div><b>${escHtml(o.workspace)}:</b> ${escHtml(workspaceLabel)}</div></div><ul style="font-size:13px;color:#cbd5e1;padding-left:18px;line-height:1.6"><li>${escHtml(o.b1)}</li><li>${escHtml(o.b2)}</li></ul>${errorMsg ? `<div class="err">${escHtml(errorMsg)}</div>` : ""}<form method="post" action="/oauth/authorize">${inputs}${authField}<div class="row"><button type="submit" name="approve" value="1" class="ok">${escHtml(o.approve)}</button><button type="submit" name="deny" value="1" class="no" formnovalidate>${escHtml(o.deny)}</button></div></form></div></body></html>`;
}

function renderDashboard(runtime, uiToken) {
  const t = runtime.i18n.dash;
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escHtml(t.title)}</title><style>:root{--bg:#0b1120;--card:#162033;--line:#293855;--txt:#f8fafc;--sub:#94a3b8;--acc:#38bdf8;--ok:#22c55e}*{box-sizing:border-box;font-family:"Microsoft YaHei",system-ui,sans-serif}body{margin:0;background:var(--bg);color:var(--txt);padding:24px 16px}.wrap{max-width:880px;margin:0 auto;display:grid;gap:16px}.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:20px 22px}.card.pri{border-color:#0284c7}h1{margin:0 0 6px;font-size:20px;display:flex;align-items:center;gap:10px}h2{margin:0 0 10px;font-size:15.5px;color:var(--acc)}.badge{background:#064e3b;color:#4ade80;font-size:12px;padding:3px 10px;border-radius:99px}.row{display:flex;gap:8px;align-items:center;margin:8px 0;flex-wrap:wrap}input,textarea{flex:1;min-width:220px;background:#090e1a;color:#e2e8f0;border:1px solid var(--line);border-radius:8px;padding:10px 12px;font-family:Consolas,monospace;font-size:13px}button{background:var(--acc);color:#0b1120;font-weight:700;border:0;border-radius:8px;padding:10px 14px;cursor:pointer;font-size:13px}button.green{background:var(--ok);color:#052e16}button.sec{background:#334155;color:#f8fafc}.hint{font-size:12.5px;color:var(--sub);line-height:1.6}pre{background:#090e1a;border:1px solid var(--line);border-radius:8px;padding:10px;color:#94a3b8;font-size:12px;max-height:140px;overflow:auto;margin:8px 0 0}#toast{color:#4ade80;font-size:13px;font-weight:600;margin-left:10px}</style></head><body><div class="wrap"><div class="card"><h1>${escHtml(t.title)} <span class="badge">${escHtml(t.running)}</span></h1><div class="hint">${escHtml(t.sub)} · Tools: <b>${runtime.compiledTools.length}</b></div></div><div class="card pri"><h2>${escHtml(t.step1)}</h2><div class="hint" id="tunnelHint">${escHtml(t.detecting)}</div><div class="row"><input id="tunnelUrl" readonly value="..."><button class="green" onclick="cp('tunnelUrl')">${escHtml(t.copyMcp)}</button><button onclick="cp('oauthUrl')">${escHtml(t.copyOauth)}</button><button class="sec" onclick="reconn()">${escHtml(t.reconnect)}</button></div><input id="oauthUrl" type="hidden"><input id="bearerBox" type="hidden"><ul class="hint" style="padding-left:20px;margin:10px 0"><li>${t.s1}</li><li>${t.s2}</li><li>${t.s3}</li></ul><div class="row"><button onclick="window.open('https://gemini.google.com/devmode','_blank')">${escHtml(t.openDev)}</button><button class="sec" onclick="cp('bearerBox')">${escHtml(t.copyTok)}</button><span id="toast"></span></div><details style="margin-top:8px"><summary class="hint" style="cursor:pointer">${escHtml(t.logsSummary)}</summary><pre id="logBox">...</pre></details></div><div class="card"><h2>${escHtml(t.rootsTitle)}</h2><textarea id="rootsBox" rows="3"></textarea><div style="margin-top:8px"><button onclick="saveRoots()">${escHtml(t.saveRoots)}</button></div></div><div class="card"><h2>${escHtml(t.sseTitle)}</h2><div class="row"><input id="sseUrl" readonly><button class="sec" onclick="cp('sseUrl')">SSE</button></div></div></div><script>const TOK=${JSON.stringify(uiToken)},MSG=${JSON.stringify({ cp: t.copied, sv: t.saved, rc: t.reconnecting })};let init=false;function toast(m){const e=document.getElementById('toast');e.textContent=m;setTimeout(()=>{if(e.textContent===m)e.textContent='';},3000);}function cp(id){const v=document.getElementById(id).value;if(!v||v==='...')return;navigator.clipboard.writeText(v);toast(MSG.cp);}async function refresh(){const r=await fetch('/api/local-state',{headers:{'x-hyperhub-token':TOK}}).then(x=>x.json());document.getElementById('sseUrl').value=r.sseUrl;document.getElementById('bearerBox').value=r.bearerToken||'';document.getElementById('logBox').textContent=(r.tunnelLogs||[]).join('\\n')||'-';if(r.tunnelUrl){document.getElementById('tunnelUrl').value=r.tunnelUrl;document.getElementById('oauthUrl').value=r.oauthUrl;document.getElementById('tunnelHint').textContent='HTTPS OK ('+r.tunnelStrategy+'):';}if(!init){document.getElementById('rootsBox').value=(r.allowedRoots||[]).join('\\n');init=true;}}async function reconn(){await fetch('/api/local-reconnect',{method:'POST',headers:{'x-hyperhub-token':TOK}});toast(MSG.rc);setTimeout(refresh,1000);}async function saveRoots(){const allowedRoots=document.getElementById('rootsBox').value.split(/\\r?\\n/).map(s=>s.trim()).filter(Boolean);const r=await fetch('/api/local-roots',{method:'POST',headers:{'Content-Type':'application/json','x-hyperhub-token':TOK},body:JSON.stringify({allowedRoots})}).then(x=>x.json());toast(r.ok?MSG.sv:r.error);}refresh();setInterval(refresh,2000);</script></body></html>`;
}

export function startHttpAndSseServer(runtime) {
  const { config, i18n, sandbox, tasks, createProtocolServer, handleJsonRpcMessage } = runtime;
  let workerHost = ""; try { if (config.workerRelay?.workerUrl) workerHost = new URL(config.workerRelay.workerUrl).host.toLowerCase(); } catch {}
  const guard = new AuthAndOAuthGuard({ secretPath: config.secretPath, bearerToken: config.bearerToken, requireBearerHeader: config.requireBearerHeader, enableLocalSse: config.enableLocalSse !== false, allowedHosts: [config.publicDomain, workerHost].filter(Boolean), oauthFile: path.join(runtime.dataDir, "oauth.json") });
  const sseSessions = new Map(), tmpDir = path.join(runtime.dataDir, "tmp_captures");

  return http.createServer(async (req, res) => {
    try {
      const hostCheck = guard.checkHostAndOrigin(req); if (!hostCheck.ok) return sendJson(res, 403, { ok: false, error: hostCheck.reason });
      if (req.headers.origin) { res.setHeader("Access-Control-Allow-Origin", req.headers.origin); res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS, DELETE, HEAD"); res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, mcp-session-id"); }
      if (req.method === "OPTIONS") { res.writeHead(204); res.end(); return; }
      const port = config.port || 28790, url = new URL(req.url || "/", `http://${req.headers.host || `127.0.0.1:${port}`}`), p = url.pathname;
      const pubBase = () => guard.publicBaseUrl(req, config.publicDomain, runtime.tunnel?.state?.baseUrl, port);
      const oauthChallenge = () => ({ "WWW-Authenticate": `Bearer realm="gemini-hyperhub", resource_metadata="${pubBase()}/.well-known/oauth-protected-resource"` });

      if (p === "/dashboard" || p.startsWith("/api/local-")) {
        const rem = req.socket?.remoteAddress || "", loop = (rem === "127.0.0.1" || rem === "::1" || rem === "::ffff:127.0.0.1") && !req.headers["cf-ray"] && !req.headers["cf-connecting-ip"] && !req.headers["x-forwarded-for"] && !req.headers["tailscale-user-login"] && !req.headers["x-hyperhub-public-host"];
        if (!loop) return sendJson(res, 403, { ok: false, error: i18n.dash.loopbackOnly });
        const uiTok = config.uiToken || config.bearerToken || "";
        if (p === "/dashboard" && req.method === "GET") { if (uiTok && !constantTimeEqual(url.searchParams.get("token") || "", uiTok)) return sendJson(res, 403, { ok: false, error: i18n.dash.badUiToken }); res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" }); res.end(renderDashboard(runtime, uiTok)); return; }
        if (uiTok && !constantTimeEqual(req.headers["x-hyperhub-token"] || "", uiTok)) return sendJson(res, 403, { ok: false, error: "Forbidden" });
        if (p === "/api/local-state") {
          const ts = runtime.tunnel?.state || {}, uf = path.join(runtime.dataDir, "current-public-url.txt"), diskUrl = fs.existsSync(uf) ? fs.readFileSync(uf, "utf8").trim() : "";
          const tunnelUrl = ts.url || (config.publicDomain ? `https://${config.publicDomain}${config.secretPath}` : diskUrl), base = ts.baseUrl || (tunnelUrl ? new URL(tunnelUrl).origin : "");
          return sendJson(res, 200, { ok: true, port, tunnelUrl, oauthUrl: base ? `${base}/mcp` : "", bearerToken: config.bearerToken, tunnelStatus: ts.status || "starting", tunnelStrategy: ts.strategy || "http2", tunnelLogs: ts.recentLogs || [], isPermanentDomain: Boolean(ts.isPermanent), sseUrl: `http://127.0.0.1:${port}/sse`, allowedRoots: config.allowedRoots, toolCount: runtime.compiledTools.length, tasks: tasks.list({ limit: 6 }) });
        }
        if (p === "/api/local-reconnect" && req.method === "POST") { config.disableTunnel = false; runtime.tunnel?.reconnect().catch(() => {}); return sendJson(res, 200, { ok: true }); }
        if (p === "/api/local-roots" && req.method === "POST") {
          const roots = ((JSON.parse((await readBody(req, 65536)) || "{}")).allowedRoots || []).map((s) => String(s).trim()).filter(Boolean);
          if (!roots.length) return sendJson(res, 400, { ok: false, error: i18n.dash.emptyRootsErr });
          sandbox.setRoots(roots); config.allowedRoots = roots; config.defaultWorkspaceDir = roots[0]; config.defaultCwd = roots[0];
          writeFileAtomicSync(runtime.cfgPath, JSON.stringify(config, null, 2)); runtime.writeSkillFile(runtime.tunnel?.state?.baseUrl || ""); return sendJson(res, 200, { ok: true, allowedRoots: roots });
        }
      }

      if (p === "/health" && req.method === "GET") {
        if (!req.headers.authorization) return sendJson(res, 200, { ok: true, service: "gemini-hyperhub", version: "4.0.0", tools: runtime.compiledTools.length, authenticated: false });
        const vr = guard.verifyRequest(req, p); return vr.ok ? sendJson(res, 200, { ok: true, service: "gemini-hyperhub", version: "4.0.0", tools: runtime.compiledTools.length, authenticated: true }) : sendJson(res, vr.status, { ok: false, error: vr.error, hint: vr.hint });
      }
      if (p.startsWith("/.well-known/")) {
        if (config.enableOauth !== true) return sendJson(res, 404, { error: "not_found" });
        const b = pubBase();
        if ((p === "/.well-known/oauth-protected-resource" || p.startsWith("/.well-known/oauth-protected-resource/")) && req.method === "GET") return sendJson(res, 200, { resource: `${b}/mcp`, authorization_servers: [b], bearer_methods_supported: ["header"], scopes_supported: ["mcp:tools"] });
        if ((p === "/.well-known/oauth-authorization-server" || p === "/.well-known/openid-configuration") && req.method === "GET") return sendJson(res, 200, { issuer: b, authorization_endpoint: `${b}/oauth/authorize`, token_endpoint: `${b}/oauth/token`, registration_endpoint: `${b}/oauth/register`, response_types_supported: ["code"], grant_types_supported: ["authorization_code", "refresh_token"], token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"], code_challenge_methods_supported: ["S256"], scopes_supported: ["mcp:tools"] });
        return sendJson(res, 404, { error: "not_found" });
      }
      if (p === "/oauth/register" && req.method === "POST") {
        if (config.enableOauth !== true) return sendJson(res, 404, { error: "not_found" });
        const body = JSON.parse((await readBody(req, 32768)) || "{}"), uris = body.redirect_uris;
        if (!Array.isArray(uris) || !uris.length || uris.length > 10 || !uris.every(AuthAndOAuthGuard.validateRedirectUri)) return sendJson(res, 400, { error: "invalid_redirect_uri" });
        const reg = guard.registerClient(guard.extractClientKey(req), body.client_name, uris.map((u) => u.trim()));
        return reg.error ? sendJson(res, 429, { error: reg.error }) : sendJson(res, 201, reg);
      }
      if (p === "/oauth/authorize" && (req.method === "GET" || req.method === "POST")) {
        const params = req.method === "GET" ? Object.fromEntries(url.searchParams.entries()) : Object.fromEntries(new URLSearchParams(await readBody(req, 32768)).entries()), cl = guard.clients.get(params.client_id || "");
        if (params.response_type !== "code" || !cl || !cl.redirect_uris.includes(params.redirect_uri) || params.code_challenge_method !== "S256" || !params.code_challenge || params.code_challenge.length < 43) return sendJson(res, 400, { error: "invalid_request" });
        const csp = { "Cache-Control": "no-store", "X-Frame-Options": "DENY", "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'" };
        const wsLabel = `.../${path.basename(runtime.getDefaultCwd())}`, cbHost = new URL(params.redirect_uri).host || params.redirect_uri;
        let resPath = ""; try { if (params.resource) resPath = new URL(params.resource).pathname; } catch {}
        const preVerified = Boolean(config.secretPath && resPath && constantTimeEqual(resPath, config.secretPath));
        const makeHidden = (csrf) => ({ csrf, response_type: "code", client_id: cl.client_id, redirect_uri: params.redirect_uri, code_challenge: params.code_challenge, code_challenge_method: "S256", state: params.state || "", scope: params.scope || "mcp:tools", resource: params.resource || "" });
        if (req.method === "GET") { res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", ...csp }); res.end(renderOAuthConsent(i18n, { clientName: cl.client_name, callbackHost: cbHost, workspaceLabel: wsLabel, hidden: makeHidden(guard.createCsrf(cl.client_id, params.redirect_uri, params.code_challenge)), preVerified })); return; }
        if (!guard.consumeCsrf(params.csrf, cl.client_id, params.redirect_uri, params.code_challenge)) { runtime.tunnel?._log("[OAuth] authorize POST -> 400 csrf_expired"); res.writeHead(400, { "Content-Type": "text/html; charset=utf-8", ...csp }); res.end(renderOAuthConsent(i18n, { clientName: cl.client_name, callbackHost: cbHost, workspaceLabel: wsLabel, hidden: makeHidden(guard.createCsrf(cl.client_id, params.redirect_uri, params.code_challenge)), preVerified, errorMsg: i18n.oauth.expired })); return; }
        const redir = (q) => { res.writeHead(302, { Location: `${params.redirect_uri}${params.redirect_uri.includes("?") ? "&" : "?"}${new URLSearchParams(Object.entries(q).filter(([, v]) => v)).toString()}`, "Cache-Control": "no-store" }); res.end(); };
        if (params.deny === "1") { runtime.tunnel?._log("[OAuth] authorize POST -> denied"); return redir({ error: "access_denied", state: params.state }); }
        const ipKey = guard.extractClientKey(req);
        if (guard.isRateLimited(ipKey)) { runtime.tunnel?._log("[OAuth] authorize POST -> 429 rate_limited"); return sendJson(res, 429, { error: "temporarily_unavailable" }); }
        if (!preVerified && !constantTimeEqual((params.gateway_token || "").trim(), config.bearerToken)) { runtime.tunnel?._log("[OAuth] authorize POST -> 401 invalid_bearer_token"); guard.recordFailure(ipKey); res.writeHead(401, { "Content-Type": "text/html; charset=utf-8", ...csp }); res.end(renderOAuthConsent(i18n, { clientName: cl.client_name, callbackHost: cbHost, workspaceLabel: wsLabel, hidden: makeHidden(guard.createCsrf(cl.client_id, params.redirect_uri, params.code_challenge)), preVerified, errorMsg: i18n.oauth.invalid })); return; }
        runtime.tunnel?._log(`[OAuth] authorize POST -> 302 code issued for ${cl.client_id}`);
        return redir({ code: guard.createCode({ clientId: cl.client_id, redirectUri: params.redirect_uri, codeChallenge: params.code_challenge, scope: params.scope, resource: params.resource }), state: params.state });
      }
      if (p === "/oauth/token" && req.method === "POST") {
        const ipKey = guard.extractClientKey(req); if (guard.isRateLimited(ipKey)) return sendJson(res, 429, { error: "invalid_request" });
        const raw = await readBody(req, 32768), params = (req.headers["content-type"] || "").includes("application/json") ? JSON.parse(raw || "{}") : Object.fromEntries(new URLSearchParams(raw).entries());
        let basicCid = ""; if ((req.headers.authorization || "").startsWith("Basic ")) try { basicCid = decodeURIComponent(Buffer.from(req.headers.authorization.slice(6).trim(), "base64").toString("utf8").split(":")[0]); } catch {}
        const cid = params.client_id || basicCid, tok = params.grant_type === "authorization_code" ? guard.exchangeCode({ code: params.code, clientId: cid, redirectUri: params.redirect_uri, codeVerifier: params.code_verifier }) : params.grant_type === "refresh_token" ? guard.refresh({ refreshToken: params.refresh_token, clientId: cid }) : undefined;
        if (tok === undefined) { runtime.tunnel?._log(`[OAuth] token POST -> 400 unsupported_grant_type (${params.grant_type})`); return sendJson(res, 400, { error: "unsupported_grant_type" }); }
        if (!tok) { runtime.tunnel?._log(`[OAuth] token POST -> 400 invalid_grant (cid=${cid || "none"})`); guard.recordFailure(ipKey); return sendJson(res, 400, { error: "invalid_grant" }); }
        runtime.tunnel?._log(`[OAuth] token POST -> 200 access_token issued for ${cid}`); return sendJson(res, 200, tok);
      }

      if (p === "/sse" && req.method === "GET") { if (!guard.authorizeLocalSse(req, url)) { guard.recordFailure(guard.extractClientKey(req)); res.writeHead(403); res.end("Forbidden"); return; } const tr = new SSEServerTransport("/messages", res), mcp = createProtocolServer(); sseSessions.set(tr.sessionId, { tr, mcp }); res.on("close", () => { sseSessions.delete(tr.sessionId); mcp.close().catch(() => {}); }); await mcp.connect(tr); return; }
      if (p === "/messages" && req.method === "POST") { if (!guard.authorizeLocalSse(req, url)) { guard.recordFailure(guard.extractClientKey(req)); res.writeHead(403); res.end("Forbidden"); return; } const sess = sseSessions.get(url.searchParams.get("sessionId") || ""); if (!sess) { res.writeHead(404); res.end("Session not found"); return; } await sess.tr.handlePostMessage(req, res); return; }

      if (p.startsWith("/v1/") || p === "/jobs" || p.startsWith("/jobs/")) {
        const vr = guard.verifyRequest(req, p); if (!vr.ok) return sendJson(res, vr.status, { ok: false, error: vr.error, hint: vr.hint }, vr.status === 401 && config.enableOauth === true ? oauthChallenge() : { "Retry-After": "2" });
        const body = req.method === "POST" ? JSON.parse((await readBody(req, 2 * 1024 * 1024)) || "{}") : {};
        if (p === "/v1/spec" && req.method === "GET") return sendJson(res, 200, { ok: true, allowedRoots: config.allowedRoots, mcpEndpoint: "/mcp", allowlistedExecTools: [...REST_EXEC_ALLOWLIST, "session_sync", "wt"], tools: runtime.compiledTools.map((t) => t.name) });
        if (p === "/v1/files/list" && req.method === "GET") { const target = sandbox.resolve(url.searchParams.get("path") || "."), entries = fs.readdirSync(target, { withFileTypes: true }).filter((e) => !sandbox.isSensitivePath(path.join(target, e.name))).slice(0, 300).map((e) => ({ path: e.name, type: e.isDirectory() ? "dir" : "file" })); return sendJson(res, 200, { ok: true, count: entries.length, entries }); }
        if (p === "/v1/files/search" && req.method === "POST") { const r = await grepSearchFast({ rootDir: sandbox.resolve(body.path || "."), query: body.pattern, isRegex: true, fileGlob: body.glob || "*", maxResults: body.max_results || 50, extraSecrets: runtime.secrets }); return sendJson(res, 200, { ok: true, engine: r.engine, count: r.matchCount, truncated: r.truncated, matches: r.matches }); }
        if (p === "/v1/files/read" && req.method === "POST") { const r = readFileRangeSafe(sandbox.resolve(body.path), body.start_line || 1, body.end_line || 200, { extraSecrets: runtime.secrets }); return sendJson(res, 200, { ok: true, path: body.path, total_lines: r.totalLines, start_line: r.startLine, end_line: r.endLine, has_more: r.hasMore, next_start_line: r.nextStartLine, content: r.lines.join("\n") }); }
        if (p === "/v1/files/read_image" && req.method === "POST") { const img = readImageSafe(sandbox.resolve(body.path)); return sendJson(res, 200, { ok: true, path: body.path, mime_type: img.mimeType, bytes: img.bytes, data_base64: img.dataBase64 }); }
        if (p === "/v1/files/patch" && req.method === "POST") { const fp = sandbox.resolve(body.path, { forWrite: true }); return sendJson(res, 200, batchEditSafe((body.edits || []).map((e) => ({ filePath: fp, target: e.target, replacement: e.replacement, replaceAll: Boolean(e.replace_all) })), (x, o) => sandbox.resolve(x, o))); }
        if (p === "/v1/files/write" && req.method === "POST") { const fp = sandbox.resolve(body.path, { forWrite: true }); if (fs.existsSync(fp) && !body.overwrite) return sendJson(res, 409, { ok: false, error: "File exists (pass overwrite:true)" }); const buf = Buffer.from(String(body.content ?? ""), "utf8"); writeFileAtomicSync(fp, buf); return sendJson(res, 200, { ok: true, path: body.path, bytes: buf.length }); }
        if (p === "/v1/files/move" && req.method === "POST") return sendJson(res, 200, fsManageSafe({ action: "move", sourcePath: body.src, destPath: body.dst, overwrite: Boolean(body.overwrite), sandbox }));
        if (p === "/v1/files/delete" && req.method === "POST") return sendJson(res, 200, fsManageSafe({ action: "delete", sourcePath: body.path, backupOnDelete: true, trashDir: path.join(runtime.dataDir, "trash"), sandbox }));
        if ((p === "/v1/shell" || p === "/v1/exec") && req.method === "POST") {
          const rCwd = sandbox.resolve(body.cwd || "."), timeoutMs = Math.min(30, Math.max(1, Number(body.timeout_sec) || 20)) * 1000;
          if (p === "/v1/exec" && body.tool === "session_sync") { const a = body.args || [], act = a[0] || "list"; return sendJson(res, 200, await runtime.sessions.op({ action: act, sessionId: act === "start" ? "" : (a[1] || ""), objective: act === "start" ? (a[1] || "") : "", summary: a[2] || "", nextStep: a[3] || "", projectDir: rCwd })); }
          if (p === "/v1/exec" && body.tool === "wt") { const a = body.args || []; return sendJson(res, 200, await worktreeOp({ action: a[0] || "list", repoDir: a[1] ? sandbox.resolve(a[1]) : rCwd, task: a[2] || "", force: a.includes("--force"), sandbox, sessions: runtime.sessions })); }
          const spec = buildSafeRestExecSpec(p === "/v1/shell" ? { tool: "shell", command: body.command } : body, config, tmpDir);
          try { const r = await runSyncProcess({ exe: spec.exe, args: spec.args, cwd: rCwd, timeoutMs, extraSecrets: runtime.secrets }); return sendJson(res, 200, { ok: !r.isError, exit_code: r.exitCode, stdout: r.stdout, stderr: r.stderr }); } finally { spec.cleanup(); }
        }
        if (p === "/jobs" && req.method === "POST") { const rCwd = sandbox.resolve(body.cwd || "."), spec = buildSafeRestExecSpec(body, config, tmpDir), j = tasks.spawnJob({ prefix: "job", exe: spec.exe, args: spec.args, cwd: rCwd, label: `${body.tool}:${(body.args || []).join(" ").slice(0, 60)}`, timeoutMs: Math.min(600, Math.max(5, Number(body.timeout_sec) || 300)) * 1000, onFinish: spec.cleanup }); return sendJson(res, 202, { ok: true, job_id: j.id, status: "queued", poll_url: `/jobs/${j.id}` }); }
        if (p === "/jobs" && req.method === "GET") return sendJson(res, 200, { ok: true, jobs: tasks.list({ limit: Number(url.searchParams.get("limit")) || 20 }) });
        const jm = p.match(/^\/jobs\/([a-zA-Z0-9_-]+)(\/cancel)?$/);
        if (jm) {
          if (jm[2] && req.method === "POST") return sendJson(res, 200, { ok: true, job_id: jm[1], ...(await tasks.cancel(jm[1])) });
          const t = tasks.get(jm[1]); if (!t) return sendJson(res, 404, { ok: false, error: "Job not found" });
          const stMap = { done: "succeeded", running: "running", timeout: "timed_out", cancelled: "cancelled", failed: "failed", orphaned: "failed" };
          return sendJson(res, 200, { ok: true, job: { job_id: t.id, status: stMap[t.status] || t.status, exit_code: t.exitCode, stdout: t._out ? t._out.getTail() : (t.stdoutTail || ""), stderr: t._err ? t._err.getTail() : (t.stderrTail || "") } });
        }
      }

      const isOauthMcp = config.enableOauth === true && p === "/mcp";
      if (isOauthMcp && (req.method === "HEAD" || req.method === "GET") && !req.headers.authorization) { res.writeHead(401, { ...oauthChallenge(), "Cache-Control": "no-store" }); res.end(); return; }
      if (p === "/mcp" && config.enableOauth !== true && !req.headers.authorization) return sendJson(res, 404, { error: "not_found" });
      if (!isOauthMcp && p !== "/mcp" && (!config.secretPath || !constantTimeEqual(p, config.secretPath))) return sendJson(res, 404, { error: "not_found" });
      const vr = guard.verifyRequest(req, p, { allowSecretPath: !isOauthMcp });
      if (!vr.ok) return sendJson(res, vr.status, { error: vr.error, hint: vr.hint }, isOauthMcp && vr.status === 401 ? oauthChallenge() : {});
      if (req.method === "HEAD") { res.writeHead(200, { "Cache-Control": "no-store" }); res.end(); return; }
      if (req.method === "DELETE") return sendJson(res, 200, { ok: true });
      if (req.method !== "POST") { res.writeHead(405, { Allow: "POST, DELETE, HEAD", "Cache-Control": "no-store" }); res.end("Method Not Allowed"); return; }

      let payload; try { payload = JSON.parse(await readBody(req, 4 * 1024 * 1024)); } catch { return sendJson(res, 400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }); }
      const existingSid = /^[A-Za-z0-9._-]{1,128}$/.test(req.headers["mcp-session-id"] || "") ? req.headers["mcp-session-id"] : "", outHeaders = {};
      if (!Array.isArray(payload) && payload?.jsonrpc === "2.0" && payload.method === "tools/list" && "id" in payload && !runtime.hasCustomUpstreams()) {
        if (existingSid) outHeaders["Mcp-Session-Id"] = existingSid;
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...outHeaders });
        res.end(`{"jsonrpc":"2.0","id":${JSON.stringify(payload.id)},"result":{"tools":${runtime.compiledToolsJson}}}`); return;
      }
      if (Array.isArray(payload)) {
        if (!payload.length || payload.length > 20) return sendJson(res, 400, { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Batch size 1..20" } });
        const out = []; for (const item of payload) { const { resp, sid } = await handleJsonRpcMessage(item); if (sid) outHeaders["Mcp-Session-Id"] = sid; if (resp) out.push(resp); }
        if (existingSid && !outHeaders["Mcp-Session-Id"]) outHeaders["Mcp-Session-Id"] = existingSid;
        if (!out.length) { res.writeHead(202, { "Cache-Control": "no-store", ...outHeaders }); res.end(); return; }
        return sendJson(res, 200, out, outHeaders);
      }
      const { resp, sid } = await handleJsonRpcMessage(payload); if (sid || existingSid) outHeaders["Mcp-Session-Id"] = sid || existingSid;
      if (!resp) { res.writeHead(202, { "Cache-Control": "no-store", ...outHeaders }); res.end(); return; }
      return sendJson(res, 200, resp, outHeaders);
    } catch (err) {
      return sendJson(res, err?.status || 400, { ok: false, error: redactSecrets(err?.message || String(err), runtime.secrets), ...(err?.hint ? { hint: err.hint } : {}) });
    }
  });
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const runtime = createHubRuntime();
  if (process.argv.includes("--stdio") || process.env.MCP_TRANSPORT === "stdio") await runtime.createProtocolServer().connect(new StdioServerTransport());
  else {
    const srv = startHttpAndSseServer(runtime), host = runtime.config.host || "127.0.0.1", port = runtime.config.port || 28790;
    srv.listen(port, host, () => { if (!process.argv.includes("--no-tunnel")) runtime.tunnel.start().catch(() => {}); });
    const shutdown = () => { runtime.close(); srv.close(() => process.exit(0)); };
    process.on("SIGINT", shutdown); process.on("SIGTERM", shutdown);
  }
}
