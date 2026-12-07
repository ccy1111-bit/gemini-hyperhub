import assert from "node:assert/strict";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import {
  batchEditSafe, batchReadFast, codeOutlineFast, editFileSafe, findFilesFast,
  fsManageSafe, grepSearchFast, readFileRangeSafe, readImageSafe, readTailLinesSafe,
  runProjectDiagnosticsFast, SessionStore, worktreeOp
} from "../src/engine.mjs";
import { AuthAndOAuthGuard, constantTimeEqual, PathSandbox, redactSecrets } from "../src/security.mjs";
import { createHubRuntime, startHttpAndSseServer } from "../src/server.mjs";
import { TaskManager } from "../src/tasks.mjs";

const TMP_ROOT = (fs.realpathSync.native || fs.realpathSync)(fs.mkdtempSync(path.join(os.tmpdir(), "hyperhub_v3_test_")));
const WORKSPACE = path.join(TMP_ROOT, "workspace");
const OUTSIDE = path.join(TMP_ROOT, "outside_secret");
const DATA_DIR = path.join(TMP_ROOT, "control_plane");
fs.mkdirSync(WORKSPACE, { recursive: true });
fs.mkdirSync(OUTSIDE, { recursive: true });
fs.mkdirSync(DATA_DIR, { recursive: true });
fs.writeFileSync(path.join(OUTSIDE, "secret.txt"), "TOP_SECRET_KEY", "utf8");

test("1. Defense-in-depth PathSandbox: traversal, symlinks, hardlinks, .env/.git denylist, governance write-lock, trailing dots, and control-plane isolation", () => {
  const sb = new PathSandbox({ allowedRoots: [WORKSPACE], allowAllPaths: false, blockedDirs: [DATA_DIR] });

  // Control plane <-> workspace overlap rejected
  assert.throws(() => new PathSandbox({ allowedRoots: [DATA_DIR], blockedDirs: [DATA_DIR] }), /overlap control-plane/);
  // Home directory / filesystem root rejected
  assert.throws(() => new PathSandbox({ allowedRoots: [os.homedir()] }), /home directory/);

  // Outside & symlink escape blocked (existing + non-existent child)
  assert.throws(() => sb.resolve(path.join(OUTSIDE, "secret.txt")), /outside allowedRoots/);
  const escapeLink = path.join(WORKSPACE, "evil_link");
  fs.symlinkSync(OUTSIDE, escapeLink, process.platform === "win32" ? "junction" : "dir");
  assert.throws(() => sb.resolve(path.join(escapeLink, "secret.txt")), /escapes allowedRoots/);
  assert.throws(() => sb.resolve(path.join(escapeLink, "new_child.txt")), /escapes allowedRoots/);

  // Trailing dot/space & Windows reserved device names blocked on ALL platforms
  assert.throws(() => sb.resolve("bad_seg./file.txt"), /trailing dot/);
  assert.throws(() => sb.resolve("NUL.txt"), /reserved device/);

  // Sensitive files (.env, .pem, .git/config) blocked for read & write
  fs.writeFileSync(path.join(WORKSPACE, ".env"), "DB_PASS=123", "utf8");
  assert.throws(() => sb.resolve(".env"), /sensitive file/);
  assert.throws(() => sb.resolve(".git/config"), /sensitive file/);

  // Governance files (AGENTS.md, CLAUDE.md, ACTIVE_SESSIONS.md): readable, but write-protected!
  fs.writeFileSync(path.join(WORKSPACE, "AGENTS.md"), "# Contract\n", "utf8");
  assert.equal(sb.resolve("AGENTS.md", { forWrite: false }), path.join(WORKSPACE, "AGENTS.md"));
  assert.throws(() => sb.resolve("AGENTS.md", { forWrite: true }), /Write protected governance/);

  // Hardlinked regular file (nlink > 1) blocked!
  const orig = path.join(OUTSIDE, "secret.txt");
  const hard = path.join(WORKSPACE, "hardlinked.txt");
  try {
    fs.linkSync(orig, hard);
    assert.throws(() => sb.resolve("hardlinked.txt"), /hardlinked file/);
  } finally {
    fs.rmSync(hard, { force: true });
  }

  // Browser file:// and javascript: URLs blocked
  assert.throws(() => sb.guardBridgeArgs("devtools", "navigate", { url: "file:///etc/passwd" }), /blocked/);
  assert.throws(() => sb.guardBridgeArgs("devtools", "navigate", { url: "javascript:alert(1)" }), /blocked/);
});

test("2. Secret redaction, PEM cross-line redaction in SIMD byte-skipping readFileRangeSafe, and CJK UTF-8 boundary integrity", () => {
  const raw = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U postgres://admin:s3cr3tPass@db.local/app sk-proj-1234567890abcdefghijklmnop myCustomGatewayToken9999";
  const red = redactSecrets(raw, ["myCustomGatewayToken9999"]);
  assert.equal(red.includes("s3cr3tPass"), false);
  assert.equal(red.includes("sk-proj-"), false);
  assert.equal(red.includes("myCustomGatewayToken9999"), false);

  // Multi-line PEM block inside file is redacted even when slicing mid-block!
  const pemFile = path.join(WORKSPACE, "with_pem.txt");
  fs.writeFileSync(pemFile, "line1\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAsecretBodyLine\n-----END RSA PRIVATE KEY-----\nline5_ok\n", "utf8");
  const sliced = readFileRangeSafe(pemFile, 3, 5);
  assert.equal(sliced.lines[0], "[REDACTED_SECRET]");
  assert.equal(sliced.lines[1], "[REDACTED_SECRET]");
  assert.equal(sliced.lines[2], "line5_ok");

  // Multi-byte CJK + Emoji across >64KiB slab boundaries never produces U+FFFD!
  const cjkFile = path.join(WORKSPACE, "cjk_big.txt");
  const line = "这是一行跨64KB缓冲区边界的中文与Emoji多字节流式读取测试🚀\n";
  fs.writeFileSync(cjkFile, line.repeat(4000), "utf8");
  const r = readFileRangeSafe(cjkFile, 2500, 2510);
  assert.equal(r.lines.length, 11);
  assert.equal(r.hasMore, true);
  assert.equal(r.nextStartLine, 2511);
  for (const l of r.lines) {
    assert.equal(l.includes("\uFFFD"), false);
    assert.ok(l.startsWith("这是一行"));
  }
  const tail = readTailLinesSafe(cjkFile, 5, 4097);
  assert.equal(tail.length, 5);
  assert.ok(tail.every((l) => !l.includes("\uFFFD")));
});

test("3. Surgical editFileSafe & batchEditSafe (BOM + mixed EOL preservation) + readImageSafe magic-byte verification", () => {
  const mixedFile = path.join(WORKSPACE, "mixed_eol.js");
  const bom = Buffer.from([0xef, 0xbb, 0xbf]);
  fs.writeFileSync(mixedFile, Buffer.concat([bom, Buffer.from("const a = 1;\nconst b = 2;\nconst crlf = 1;\r\nconst c = 3;\n")]));
  const res = editFileSafe({ filePath: mixedFile, target: "const b = 2;", replacement: "const b = 99;" });
  assert.equal(res.ok, true);
  assert.equal(res.preservedBom, true);
  const after = fs.readFileSync(mixedFile).subarray(3).toString("utf8");
  assert.ok(after.startsWith("const a = 1;\nconst b = 99;\n"));
  assert.ok(after.includes("\r\nconst c = 3;\n"));

  const sb = new PathSandbox({ allowedRoots: [WORKSPACE] });
  assert.throws(() => batchEditSafe([
    { filePath: mixedFile, target: "const a = 1;\nconst b = 99;", replacement: "x" },
    { filePath: mixedFile, target: "const b = 99;", replacement: "y" }
  ], (p, o) => sb.resolve(p, o)), /Conflicting overlapping edits/);

  // Valid 1x1 PNG vs spoofed .png with text bytes
  const validPng = path.join(WORKSPACE, "pixel.png");
  fs.writeFileSync(validPng, Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==", "base64"));
  const img = readImageSafe(validPng);
  assert.equal(img.mimeType, "image/png");
  const fakePng = path.join(WORKSPACE, "fake.png");
  fs.writeFileSync(fakePng, "not a real png", "utf8");
  assert.throws(() => readImageSafe(fakePng), /signature-mismatched/);
});

test("4. Early-abort streaming ripgrep, >32KiB minified line O(1) guard, diagnostics, and 0ms Event-Driven TaskManager", async () => {
  const sub = path.join(WORKSPACE, "rg_proj");
  fs.mkdirSync(sub, { recursive: true });
  // Create a 120KB single-line minified JS file that crashes naive 64KiB readline!
  const hugeMinified = `const pad="${"x".repeat(120_000)}"; export const OVERLONG_NEEDLE_777 = 1;\n`;
  fs.writeFileSync(path.join(sub, "bundle.min.js"), hugeMinified, "utf8");
  fs.writeFileSync(path.join(sub, "clean.mjs"), "export function fastFn() { return 1; }\n", "utf8");

  const overHit = await grepSearchFast({ rootDir: sub, query: "OVERLONG_NEEDLE_777" });
  assert.equal(overHit.matchCount, 1);
  assert.ok(overHit.matches[0].includes("bundle.min.js:1:"));

  await assert.rejects(() => grepSearchFast({ rootDir: sub, query: "[unclosed", isRegex: true }), /regex|error/i);
  const diag = await runProjectDiagnosticsFast({ projectDir: sub, kind: "node_syntax" });
  assert.equal(diag.ok, true);

  const tm = new TaskManager({ tasksDir: path.join(TMP_ROOT, "tasks") });
  const t0 = Date.now();
  const job = tm.spawnJob({ prefix: "t", exe: process.execPath, args: ["-e", "console.log('fast_done')"], cwd: sub, label: "fast" });
  const waited = await tm.waitTasks({ taskIds: [job.id], maxWaitMs: 5000 });
  assert.equal(waited.snapshots[0].task.status, "done");
  assert.ok(Date.now() - t0 < 400);
});

test("5. In-process SessionStore (ACTIVE_SESSIONS.md) & collision-safe Git Worktree (worktreeOp)", async () => {
  const repo = path.join(WORKSPACE, "demo_repo");
  fs.mkdirSync(repo, { recursive: true });
  spawnSync("git", ["init", "-b", "main"], { cwd: repo });
  spawnSync("git", ["config", "user.email", "test@example.com"], { cwd: repo });
  spawnSync("git", ["config", "user.name", "Tester"], { cwd: repo });
  fs.writeFileSync(path.join(repo, "index.js"), "console.log(1);\n", "utf8");
  spawnSync("git", ["add", "index.js"], { cwd: repo });
  spawnSync("git", ["commit", "-m", "init"], { cwd: repo });

  const sessions = new SessionStore(DATA_DIR, () => repo);
  const started = await sessions.op({ action: "start", objective: "Implement feature X", actor: "gemini-desktop" });
  assert.ok(started.sessionId.startsWith("s_"));
  assert.equal(fs.existsSync(path.join(repo, "ACTIVE_SESSIONS.md")), true);

  const sb = new PathSandbox({ allowedRoots: [repo], blockedDirs: [DATA_DIR] });
  const wt = await worktreeOp({ action: "create", repoDir: repo, task: "中文并行任务 Feature!", sessionId: started.sessionId, sandbox: sb, sessions });
  assert.equal(wt.ok, true);
  assert.ok(wt.branch.startsWith("wt/"));
  assert.equal(fs.existsSync(wt.worktreePath), true);

  const resumed = await sessions.op({ action: "resume", sessionId: started.sessionId });
  assert.equal(resumed.session.branch, wt.branch);

  const cleaned = await worktreeOp({ action: "clean", repoDir: repo, task: "中文并行任务 Feature!", force: true, sessionId: started.sessionId, sandbox: sb, sessions });
  assert.equal(cleaned.ok, true);
});

test("6. Full E2E: OAuth 2.1 PKCE + DCR + Replay-Block + 429 Auto-Recovery + Official MCP SDK Client + REST /v1/* & /jobs (zh-CN & en-US)", async () => {
  const rt = createHubRuntime({
    locale: "en-US",
    _dataDir: path.join(TMP_ROOT, "e2e_data"),
    host: "127.0.0.1", port: 0,
    secretPath: "/mcp-secret-e2e",
    bearerToken: "super_strong_bearer_token_1234567890abcdef",
    uiToken: "ui_tok_e2e",
    disableTunnel: true, enableOauth: true, allowAllPaths: false,
    allowedRoots: [WORKSPACE], defaultCwd: WORKSPACE
  });
  assert.equal(rt.compiledTools.length, 51, "Must expose all 51 tools (48 HyperHub + 3 GemBridge)");

  const srv = startHttpAndSseServer(rt);
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;
  const base = `http://127.0.0.1:${port}`;

  try {
    // Default Secret-Path Mode disables OAuth discovery so Gemini Custom Apps connects with zero account-linking prompt
    const rtNoOauth = createHubRuntime({
      locale: "zh-CN", _dataDir: path.join(TMP_ROOT, "no_oauth_data"), host: "127.0.0.1", port: 0,
      secretPath: "/mcp-direct-only", bearerToken: "direct_tok_12345678901234567890", disableTunnel: true, allowedRoots: [WORKSPACE]
    });
    const srvNoOauth = startHttpAndSseServer(rtNoOauth);
    await new Promise((r) => srvNoOauth.listen(0, "127.0.0.1", r));
    const wkDirect = await fetch(`http://127.0.0.1:${srvNoOauth.address().port}/.well-known/oauth-authorization-server`);
    assert.equal(wkDirect.headers.get("www-authenticate"), null);
    assert.notEqual(wkDirect.status, 200);
    rtNoOauth.close(); srvNoOauth.closeAllConnections?.(); await new Promise((r) => srvNoOauth.close(r));

    // A. Unauthenticated HEAD /mcp probe returns 401 + RFC 9728 WWW-Authenticate WITHOUT rate-limiting
    const headProbe = await fetch(`${base}/mcp`, { method: "HEAD" });
    assert.equal(headProbe.status, 401);
    assert.ok((headProbe.headers.get("www-authenticate") || "").includes("/.well-known/oauth-protected-resource"));

    // B. Official @modelcontextprotocol/sdk StreamableHTTPClientTransport connects cleanly to zero-alloc fast-path!
    const mcpClient = new Client({ name: "e2e-sdk-client", version: "1.0.0" }, { capabilities: {} });
    const transport = new StreamableHTTPClientTransport(new URL(`${base}/mcp-secret-e2e`));
    await mcpClient.connect(transport);
    const listed = await mcpClient.listTools();
    assert.equal(listed.tools.length, 51);
    const imgRes = await mcpClient.callTool({ name: "read_image", arguments: { filePath: "pixel.png" } });
    assert.equal(imgRes.content[1].type, "image");
    assert.equal(imgRes.content[1].mimeType, "image/png");
    await transport.close();

    // C. Complete OAuth 2.1 + PKCE S256 + DCR flow -> /mcp authenticated call + replay protection!
    const meta = await fetch(`${base}/.well-known/oauth-authorization-server`).then((r) => r.json());
    assert.equal(meta.registration_endpoint, `${base}/oauth/register`);

    const reg = await fetch(`${base}/oauth/register`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_name: "Gemini Web", redirect_uris: ["http://127.0.0.1:54321/cb"] })
    }).then((r) => r.json());
    assert.ok(reg.client_id.startsWith("hh_cli_"));

    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier, "ascii").digest("base64url");
    const authPage = await fetch(`${base}/oauth/authorize?response_type=code&client_id=${reg.client_id}&redirect_uri=${encodeURIComponent("http://127.0.0.1:54321/cb")}&code_challenge=${challenge}&code_challenge_method=S256&state=xyz`).then((r) => r.text());
    const csrf = authPage.match(/name="csrf" value="([^"]+)"/)?.[1];
    assert.ok(csrf);

    const approveRes = await fetch(`${base}/oauth/authorize`, {
      method: "POST", redirect: "manual",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ csrf, response_type: "code", client_id: reg.client_id, redirect_uri: "http://127.0.0.1:54321/cb", code_challenge: challenge, code_challenge_method: "S256", state: "xyz", gateway_token: "super_strong_bearer_token_1234567890abcdef", approve: "1" })
    });
    assert.equal(approveRes.status, 302);
    const code = new URL(approveRes.headers.get("location")).searchParams.get("code");
    assert.ok(code);

    const tokRes = await fetch(`${base}/oauth/token`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ grant_type: "authorization_code", code, client_id: reg.client_id, redirect_uri: "http://127.0.0.1:54321/cb", code_verifier: verifier })
    }).then((r) => r.json());
    assert.ok(tokRes.access_token.startsWith("hh_at_"));

    // Replay of the same authorization_code MUST fail!
    const replayRes = await fetch(`${base}/oauth/token`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ grant_type: "authorization_code", code, client_id: reg.client_id, redirect_uri: "http://127.0.0.1:54321/cb", code_verifier: verifier })
    });
    assert.equal(replayRes.status, 400);

    // Call /mcp with issued OAuth 2.1 access_token
    const oauthMcp = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${tokRes.access_token}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "ping" })
    }).then((r) => r.json());
    assert.deepEqual(oauthMcp.result, {});

    // D. REST Gateway /v1/exec argv array safety (no shell injection!) & /jobs async polling
    const execSafe = await fetch(`${base}/v1/exec`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer super_strong_bearer_token_1234567890abcdef" },
      body: JSON.stringify({ tool: "node", args: ["-e", "console.log('argv_ok')"] })
    }).then((r) => r.json());
    assert.equal(execSafe.ok, true);
    assert.ok(execSafe.stdout.includes("argv_ok"));

    const jobCreated = await fetch(`${base}/jobs`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer super_strong_bearer_token_1234567890abcdef" },
      body: JSON.stringify({ tool: "node", args: ["-e", "console.log('async_job_ok')"] })
    }).then((r) => r.json());
    assert.ok(jobCreated.job_id);
    await rt.tasks.waitTasks({ taskIds: [jobCreated.job_id], maxWaitMs: 3000 });
    const jobPolled = await fetch(`${base}/jobs/${jobCreated.job_id}`, {
      headers: { Authorization: "Bearer super_strong_bearer_token_1234567890abcdef" }
    }).then((r) => r.json());
    assert.equal(jobPolled.job.status, "succeeded");
    assert.ok(jobPolled.job.stdout.includes("async_job_ok"));

    // E. 429 Brute-Force Rate-Limit + Zero-Lockout Valid-Token Self-Recovery after 2s!
    const guard = new AuthAndOAuthGuard({ secretPath: "/mcp-s", bearerToken: "real_tok_1234567890", maxFails: 2 });
    const fakeReq = (tok) => ({ socket: { remoteAddress: "127.0.0.1" }, headers: tok ? { authorization: `Bearer ${tok}` } : {} });
    assert.equal(guard.verifyRequest(fakeReq("bad1"), "/v1/spec").status, 401);
    assert.equal(guard.verifyRequest(fakeReq("bad2"), "/v1/spec").status, 429);
    guard.recoveryAt.set("loopback", Date.now() - 2500);
    assert.equal(guard.verifyRequest(fakeReq("real_tok_1234567890"), "/v1/spec").ok, true);
  } finally {
    rt.close();
    srv.closeAllConnections?.();
    await new Promise((r) => srv.close(r));
  }
});

test("7. Cloudflare Worker Permanent Relay: HMAC-SHA256 Sync, Replay/SSRF Block, OAuth Public-Host Preservation, Dashboard Isolation & Zero-Touch Reboot Failover", async () => {
  const workerMod = (await import("../src/relay.mjs")).workerRelayHandler;
  const { signRelaySync } = await import("../src/relay.mjs");

  const syncSecret = crypto.randomBytes(32).toString("hex");
  const workerPublicOrigin = "https://gemini-hyperhub.demo-user.workers.dev";
  const secretPath = "/mcp-worker-e2e";
  const bearerToken = "worker_e2e_bearer_token_1234567890abcdef";

  // Mock Cloudflare KV store
  const kvMap = new Map();
  const mockKv = {
    async get(k, type) {
      const v = kvMap.get(k);
      if (!v) return null;
      return type === "json" || type?.type === "json" ? JSON.parse(v) : v;
    },
    async put(k, v) { kvMap.set(k, String(v)); }
  };
  const workerEnv = { SYNC_SECRET: syncSecret, HUB_KV: mockKv, ALLOW_LOOPBACK_TEST: "1" };
  delete globalThis.__HYPERHUB_RELAY_STATE;

  // Boot Local HyperHub Instance #1 (Before PC Reboot)
  const rt1 = createHubRuntime({
    locale: "zh-CN",
    _dataDir: path.join(TMP_ROOT, "wkr_data_1"),
    host: "127.0.0.1", port: 0,
    secretPath, bearerToken, uiToken: "ui_123456789012",
    disableTunnel: true, enableOauth: true, allowAllPaths: false,
    tunnelMode: "worker-relay",
    publicDomain: "gemini-hyperhub.demo-user.workers.dev",
    workerRelay: { workerUrl: workerPublicOrigin, syncSecret },
    allowedRoots: [WORKSPACE], defaultCwd: WORKSPACE
  });
  const srv1 = startHttpAndSseServer(rt1);
  await new Promise((r) => srv1.listen(0, "127.0.0.1", r));
  const origin1 = `http://127.0.0.1:${srv1.address().port}`;

  // Boot Local HyperHub Instance #2 on a DIFFERENT port (Simulates new trycloudflare tunnel after PC Reboot!)
  const ws2 = path.join(TMP_ROOT, "workspace_after_reboot");
  fs.mkdirSync(ws2, { recursive: true });
  fs.writeFileSync(path.join(ws2, "rebooted_ok.txt"), "REBOOT_SEAMLESS_SUCCESS", "utf8");
  const rt2 = createHubRuntime({
    locale: "zh-CN",
    _dataDir: path.join(TMP_ROOT, "wkr_data_2"),
    host: "127.0.0.1", port: 0,
    secretPath, bearerToken, uiToken: "ui_123456789012",
    disableTunnel: true, enableOauth: true, allowAllPaths: false,
    tunnelMode: "worker-relay",
    publicDomain: "gemini-hyperhub.demo-user.workers.dev",
    workerRelay: { workerUrl: workerPublicOrigin, syncSecret },
    allowedRoots: [ws2], defaultCwd: ws2
  });
  const srv2 = startHttpAndSseServer(rt2);
  await new Promise((r) => srv2.listen(0, "127.0.0.1", r));
  const origin2 = `http://127.0.0.1:${srv2.address().port}`;

  try {
    // A. Before first sync -> 503 Retry-After
    const pre = await workerMod.fetch(new Request(`${workerPublicOrigin}${secretPath}`, { method: "POST", body: "{}" }), workerEnv);
    assert.equal(pre.status, 503);

    // B. Forged HMAC signature -> 403 Forbidden
    const badSync = await workerMod.fetch(new Request(`${workerPublicOrigin}/__hyperhub_sync`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-HyperHub-Ts": String(Date.now()), "X-HyperHub-Sig": "0".repeat(64) },
      body: JSON.stringify({ origin: origin1 })
    }), workerEnv);
    assert.equal(badSync.status, 403);

    // C. SSRF attempt to arbitrary external host -> 400 Bad Request
    const tsEvil = Date.now();
    const evilOrigin = "https://evil-attacker.example.com";
    const ssrfRes = await workerMod.fetch(new Request(`${workerPublicOrigin}/__hyperhub_sync`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-HyperHub-Ts": String(tsEvil), "X-HyperHub-Sig": signRelaySync(syncSecret, tsEvil, evilOrigin) },
      body: JSON.stringify({ origin: evilOrigin })
    }), workerEnv);
    assert.equal(ssrfRes.status, 400);

    // D. Authenticated Sync #1 (Boot #1)
    const ts1 = Date.now();
    const okSync1 = await workerMod.fetch(new Request(`${workerPublicOrigin}/__hyperhub_sync`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-HyperHub-Ts": String(ts1), "X-HyperHub-Sig": signRelaySync(syncSecret, ts1, origin1) },
      body: JSON.stringify({ origin: origin1 })
    }), workerEnv);
    assert.equal(okSync1.status, 200);

    // Status endpoint confirms connection WITHOUT leaking underlying origin URL
    const stJson = await (await workerMod.fetch(new Request(`${workerPublicOrigin}/__hyperhub_status`), workerEnv)).json();
    assert.equal(stJson.connected, true);
    assert.equal(JSON.stringify(stJson).includes("127.0.0.1"), false);

    // E. OAuth 2.1 Discovery via Worker preserves https://gemini-hyperhub.demo-user.workers.dev issuer!
    const oauthMeta = await (await workerMod.fetch(new Request(`${workerPublicOrigin}/.well-known/oauth-authorization-server`), workerEnv)).json();
    assert.equal(oauthMeta.issuer, workerPublicOrigin);
    assert.equal(oauthMeta.authorization_endpoint, `${workerPublicOrigin}/oauth/authorize`);

    // Unconfigured spoofed X-HyperHub-Public-Host directly on origin MUST NOT poison OAuth issuer!
    const spoofMeta = await fetch(`${origin1}/.well-known/oauth-authorization-server`, {
      headers: { "X-HyperHub-Public-Host": "evil.attacker.workers.dev" }
    }).then((r) => r.json());
    assert.equal(spoofMeta.issuer.includes("evil.attacker"), false);

    // Same-origin browser POST on Quick Tunnel & Worker Relay MUST succeed, while cross-tunnel Origin MUST be blocked!
    const ownTunnelCheck = new AuthAndOAuthGuard({ secretPath, bearerToken, allowedHosts: ["gemini-hyperhub.demo-user.workers.dev"] });
    assert.equal(ownTunnelCheck.checkHostAndOrigin({ headers: { host: "ranked-balloon-apps-realistic.trycloudflare.com", origin: "https://ranked-balloon-apps-realistic.trycloudflare.com" } }).ok, true);
    assert.equal(ownTunnelCheck.checkHostAndOrigin({ headers: { host: "ranked-balloon-apps-realistic.trycloudflare.com", "x-hyperhub-public-host": "gemini-hyperhub.demo-user.workers.dev", origin: "https://gemini-hyperhub.demo-user.workers.dev" } }).ok, true);
    assert.equal(ownTunnelCheck.checkHostAndOrigin({ headers: { host: "ranked-balloon-apps-realistic.trycloudflare.com", origin: "https://evil-other-tenant.trycloudflare.com" } }).ok, false);
    assert.equal(ownTunnelCheck.checkHostAndOrigin({ headers: { host: "ranked-balloon-apps-realistic.trycloudflare.com", origin: "null" } }).ok, false);

    // Live browser-like POST through Worker Relay with Origin: https://gemini-hyperhub.demo-user.workers.dev
    const browserOriginPing = await workerMod.fetch(new Request(`${workerPublicOrigin}${secretPath}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: workerPublicOrigin },
      body: JSON.stringify({ jsonrpc: "2.0", id: 77, method: "ping" })
    }), workerEnv);
    assert.equal(browserOriginPing.status, 200);

    // Dashboard MUST be blocked (403) when accessed through Worker Relay!
    const dashBlocked = await workerMod.fetch(new Request(`${workerPublicOrigin}/dashboard?token=ui_123456789012`), workerEnv);
    assert.equal(dashBlocked.status, 403);

    // F. MCP JSON-RPC Call through permanent Worker URL hits Instance #1
    const mcpPing1 = await (await workerMod.fetch(new Request(`${workerPublicOrigin}${secretPath}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" })
    }), workerEnv)).json();
    assert.equal(mcpPing1.result.tools.length, 51);

    // G. SIMULATE PC REBOOT: Shut down Instance #1, sync new tunnel origin2, call THE EXACT SAME Worker URL!
    srv1.closeAllConnections?.();
    await new Promise((r) => srv1.close(r));

    const ts2 = Date.now() + 10;
    const okSync2 = await workerMod.fetch(new Request(`${workerPublicOrigin}/__hyperhub_sync`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-HyperHub-Ts": String(ts2), "X-HyperHub-Sig": signRelaySync(syncSecret, ts2, origin2) },
      body: JSON.stringify({ origin: origin2 })
    }), workerEnv);
    assert.equal(okSync2.status, 200);

    const readAfterReboot = await (await workerMod.fetch(new Request(`${workerPublicOrigin}${secretPath}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "read_file", arguments: { filePath: "rebooted_ok.txt" } } })
    }), workerEnv)).json();
    assert.ok(readAfterReboot.result.content[0].text.includes("REBOOT_SEAMLESS_SUCCESS"));
  } finally {
    rt1.close(); rt2.close();
    srv1.closeAllConnections?.(); srv2.closeAllConnections?.();
    await new Promise((r) => { try { srv1.close(r); } catch { r(); } });
    await new Promise((r) => { try { srv2.close(r); } catch { r(); } });
  }
});

test("8. Deep Edge-Case Regression Suite: Multi-Slab CJK+PEM State Machine, Sandbox Cache Invalidation, 404 Non-Rate-Limited Probes & 1-Click Passwordless Secret-Resource OAuth", async () => {
  // A. Multi-slab (>150KB) CJK file with PEM block in slab 2 and target lines in slab 3 -> zero stale leftover or U+FFFD!
  const multiSlabFile = path.join(WORKSPACE, "multi_slab_pem_cjk.txt");
  const cjkLine = "跨分块UTF8状态机与PEM脱敏联合回归测试行🚀中文内容不乱码\n";
  const block1 = cjkLine.repeat(1200); // ~75KB (slab 1 -> raw byte-skipped)
  const pemMid = "-----BEGIN PRIVATE KEY-----\nSECRET_KEY_PAYLOAD_LINE\n-----END PRIVATE KEY-----\n"; // triggers dec.write in slab 2!
  const block2 = cjkLine.repeat(1600); // ~100KB (slab 3 -> back to raw byte-skipping!)
  const marker = "TARGET_EXACT_CLEAN_LINE_9999\n";
  fs.writeFileSync(multiSlabFile, block1 + pemMid + block2 + marker, "utf8");
  const totalExpectedLine = 1200 + 3 + 1600 + 1;
  const sliced = readFileRangeSafe(multiSlabFile, totalExpectedLine, totalExpectedLine);
  assert.equal(sliced.lines.length, 1);
  assert.equal(sliced.lines[0], "TARGET_EXACT_CLEAN_LINE_9999");
  assert.equal(sliced.lines[0].includes("\uFFFD"), false);

  // B. PathSandbox read cache accelerates repeated reads AND invalidates immediately on write!
  const sb = new PathSandbox({ allowedRoots: [WORKSPACE], blockedDirs: [DATA_DIR] });
  const r1 = sb.resolve("multi_slab_pem_cjk.txt");
  const r2 = sb.resolve("multi_slab_pem_cjk.txt");
  assert.equal(r1, r2);
  assert.equal(sb._readCache.size > 0, true);
  sb.resolve("multi_slab_pem_cjk.txt", { forWrite: true });
  assert.equal(sb._readCache.size, 0, "Write resolution must immediately invalidate read cache");

  // C. Default enableOauth:false returns 404 on /.well-known/* and random paths WITHOUT triggering 429 rate-limit!
  const rtDirect = createHubRuntime({
    locale: "zh-CN", _dataDir: path.join(TMP_ROOT, "direct_edge"), host: "127.0.0.1", port: 0,
    secretPath: "/mcp-edge-sec", bearerToken: "edge_bearer_1234567890abcdef123456", disableTunnel: true, allowedRoots: [WORKSPACE]
  });
  const srvDirect = startHttpAndSseServer(rtDirect);
  await new Promise((r) => srvDirect.listen(0, "127.0.0.1", r));
  const bDir = `http://127.0.0.1:${srvDirect.address().port}`;

  // Hit /.well-known/* 25 times -> must stay 404 (never 401, never 429 lockout!)
  for (let i = 0; i < 25; i++) {
    const wk = await fetch(`${bDir}/.well-known/oauth-authorization-server`);
    assert.equal(wk.status, 404);
  }
  const headOk = await fetch(`${bDir}/mcp-edge-sec`, { method: "HEAD" });
  assert.equal(headOk.status, 200);

  // D. 1-Click Passwordless OAuth when resource carries valid secretPath (zero Bearer Token paste required!)
  const rt1Click = createHubRuntime({
    locale: "zh-CN", _dataDir: path.join(TMP_ROOT, "oneclick_oauth"), host: "127.0.0.1", port: 0,
    secretPath: "/mcp-1click-secret", bearerToken: "oneclick_bearer_1234567890abcdef", enableOauth: true, disableTunnel: true, allowedRoots: [WORKSPACE]
  });
  const srv1Click = startHttpAndSseServer(rt1Click);
  await new Promise((r) => srv1Click.listen(0, "127.0.0.1", r));
  const b1 = `http://127.0.0.1:${srv1Click.address().port}`;

  try {
    const reg = await fetch(`${b1}/oauth/register`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_name: "Google", redirect_uris: ["http://127.0.0.1:55555/cb"] })
    }).then((r) => r.json());
    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier, "ascii").digest("base64url");
    const secretResource = `${b1}/mcp-1click-secret`;
    const html = await fetch(`${b1}/oauth/authorize?response_type=code&client_id=${reg.client_id}&redirect_uri=${encodeURIComponent("http://127.0.0.1:55555/cb")}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent(secretResource)}`).then((r) => r.text());
    assert.equal(html.includes('type="password"'), false, "Secret-path resource must NOT ask user to paste password");
    const csrf = html.match(/name="csrf" value="([^"]+)"/)?.[1];
    const postRes = await fetch(`${b1}/oauth/authorize`, {
      method: "POST", redirect: "manual",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ csrf, response_type: "code", client_id: reg.client_id, redirect_uri: "http://127.0.0.1:55555/cb", code_challenge: challenge, code_challenge_method: "S256", resource: secretResource, approve: "1" })
    });
    assert.equal(postRes.status, 302, "1-Click OAuth Approve without gateway_token must issue 302 redirect code");
  } finally {
    rtDirect.close(); rt1Click.close();
    srvDirect.closeAllConnections?.(); srv1Click.closeAllConnections?.();
    await new Promise((r) => srvDirect.close(r));
    await new Promise((r) => srv1Click.close(r));
  }
});

test("9. v4.0 Durable Object WebSocket Tunnel (Chunked >512KiB + Hibernation), 4-Layer Anti-Rate-Limit & Security Hardening", async () => {
  const { HyperHubTunnelDO, workerRelayHandler, signRelaySync } = await import("../src/relay.mjs");
  const syncSecret = crypto.randomBytes(32).toString("hex");
  const doEnv = { SYNC_SECRET: syncSecret };
  const awakeSockets = [];
  const mockDoState = {
    acceptWebSocket(s) { awakeSockets.push(s); },
    getWebSockets() { return awakeSockets; }
  };

  let activeDo = new HyperHubTunnelDO(mockDoState, doEnv);
  const OrigResponse = globalThis.Response;
  const OrigPair = globalThis.WebSocketPair;
  let serverWs = null;

  class MockResponse extends OrigResponse {
    constructor(body, init) {
      if (init?.status === 101) {
        super(null, { status: 200, headers: init.headers });
        this._wsStatus = 101;
        this.webSocket = init.webSocket;
      } else {
        super(body, init);
      }
    }
  }
  globalThis.Response = MockResponse;
  globalThis.WebSocketPair = function MockPair() {
    const client = { readyState: 1, send() {}, close() { client.readyState = 3; } };
    const server = {
      readyState: 1,
      close() { server.readyState = 3; },
      send(raw) {
        const msg = JSON.parse(raw);
        if (msg.t === "req") {
          server._cur = { id: msg.id, m: msg.m, p: msg.p, chunks: msg.b ? [Buffer.from(msg.b, "base64")] : [] };
        } else if (msg.t === "req_c" && server._cur) {
          if (msg.b) server._cur.chunks.push(Buffer.from(msg.b, "base64"));
        }
        if (msg.eof && server._cur) {
          const full = Buffer.concat(server._cur.chunks);
          if (server._cur.p === "/empty204") {
            activeDo.webSocketMessage(server, JSON.stringify({ t: "res", id: server._cur.id, s: 204, h: { "x-ok": "1" }, b: "", eof: true }));
          } else if (server._cur.m === "HEAD") {
            activeDo.webSocketMessage(server, JSON.stringify({ t: "res", id: server._cur.id, s: 200, h: { "x-head": "1" }, isHead: true, b: "", eof: true }));
          } else {
            const C = 522240;
            activeDo.webSocketMessage(server, JSON.stringify({ t: "res", id: server._cur.id, s: 200, h: { "content-type": "application/octet-stream" }, b: full.subarray(0, C).toString("base64"), eof: full.length <= C }));
            for (let off = C; off < full.length; off += C) {
              const end = Math.min(off + C, full.length);
              activeDo.webSocketMessage(server, JSON.stringify({ t: "res_c", id: server._cur.id, b: full.subarray(off, end).toString("base64"), eof: end >= full.length }));
            }
          }
        }
      }
    };
    serverWs = server;
    return [client, server];
  };

  try {
    // 9A. HMAC auth + 101 WS handshake + >512KiB chunking + DO Hibernation wakeup + 204/HEAD null body
    const badWs = await activeDo.fetch(new Request("https://demo.workers.dev/__hyperhub_ws?ts=" + Date.now() + "&sig=" + "0".repeat(64), { headers: { Upgrade: "websocket" } }));
    assert.equal(badWs.status, 403);
    const oldWs = await activeDo.fetch(new Request("https://demo.workers.dev/__hyperhub_ws?ts=1000&sig=" + "0".repeat(64), { headers: { Upgrade: "websocket" } }));
    assert.equal(oldWs.status, 401);

    const ts = Date.now();
    const okWs = await activeDo.fetch(new Request(`https://demo.workers.dev/__hyperhub_ws?ts=${ts}&sig=${signRelaySync(syncSecret, ts, "ws")}`, { headers: { Upgrade: "websocket" } }));
    assert.equal(okWs._wsStatus, 101);

    const st = await (await activeDo.fetch(new Request("https://demo.workers.dev/__hyperhub_status"))).json();
    assert.equal(st.version, "4.0.0");
    assert.equal(st.mode, "ws-direct");
    assert.equal(st.wsConnected, true);

    // Simulate DO Hibernation wake-up (new DO instance has activeWs = null, reads awake socket from state.getWebSockets())
    activeDo = new HyperHubTunnelDO(mockDoState, doEnv);
    assert.equal(activeDo.activeWs, null);
    const bigPayload = crypto.randomBytes(620_000);
    const echoRes = await activeDo.fetch(new Request("https://demo.workers.dev/big", { method: "POST", body: bigPayload }));
    assert.equal(echoRes.status, 200);
    assert.equal(Buffer.from(await echoRes.arrayBuffer()).equals(bigPayload), true);

    const res204 = await activeDo.fetch(new Request("https://demo.workers.dev/empty204"));
    assert.equal(res204.status, 204);
    const resHead = await activeDo.fetch(new Request("https://demo.workers.dev/headcheck", { method: "HEAD" }));
    assert.equal(resHead.status, 200);
    assert.equal(resHead.headers.get("x-head"), "1");
    void serverWs;
    void workerRelayHandler;
  } finally {
    globalThis.Response = OrigResponse;
    globalThis.WebSocketPair = OrigPair;
  }

  // 9B. Four-layer anti-rate-limit: unauth /mcp when enableOauth:false stays 404 (zero 429 lockout) + no 429 livelock
  const rtNoOauth = createHubRuntime({
    locale: "zh-CN", _dataDir: path.join(TMP_ROOT, "no_oauth_404"), host: "127.0.0.1", port: 0,
    secretPath: "/mcp-clean-sec", bearerToken: "clean_bearer_token_1234567890abcd", disableTunnel: true, allowedRoots: [WORKSPACE]
  });
  const srvNoOauth = startHttpAndSseServer(rtNoOauth);
  await new Promise((r) => srvNoOauth.listen(0, "127.0.0.1", r));
  const bNo = `http://127.0.0.1:${srvNoOauth.address().port}`;
  try {
    for (let i = 0; i < 30; i++) {
      const r1 = await fetch(`${bNo}/mcp`);
      const r2 = await fetch(`${bNo}/mcp`, { method: "HEAD" });
      assert.equal(r1.status, 404);
      assert.equal(r2.status, 404);
    }
    const okPing = await fetch(`${bNo}/mcp-clean-sec`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" })
    });
    assert.equal(okPing.status, 200);
  } finally {
    rtNoOauth.close(); srvNoOauth.closeAllConnections?.();
    await new Promise((r) => srvNoOauth.close(r));
  }

  const g = new AuthAndOAuthGuard({ secretPath: "/mcp-s", bearerToken: "real_tok_1234567890", maxFails: 2 });
  const mkReq = (tok) => ({ socket: { remoteAddress: "127.0.0.1" }, headers: tok ? { authorization: `Bearer ${tok}` } : {} });
  assert.equal(g.verifyRequest(mkReq("bad1"), "/v1/spec").status, 401);
  assert.equal(g.verifyRequest(mkReq("bad2"), "/v1/spec").status, 429);
  const firstRecAt = g.recoveryAt.get("loopback");
  // Retrying with a valid token BEFORE 2s must return 429 WITHOUT resetting recoveryAt (no livelock!)
  assert.equal(g.verifyRequest(mkReq("real_tok_1234567890"), "/v1/spec").status, 429);
  assert.equal(g.recoveryAt.get("loopback"), firstRecAt);
  g.recoveryAt.set("loopback", Date.now() - 2500);
  assert.equal(g.verifyRequest(mkReq("real_tok_1234567890"), "/v1/spec").ok, true);

  // 9C. Nested guardBridgeArgs + fsManageSafe delete symlink tree escape + accurate CJS/ESM diagnostics
  const sb = new PathSandbox({ allowedRoots: [WORKSPACE], blockedDirs: [DATA_DIR] });
  assert.throws(() => sb.guardBridgeArgs("cua", "run_steps", { steps: [{ url: "file:///C:/Windows/win.ini" }] }), /blocked/);
  assert.throws(() => sb.guardBridgeArgs("cua", "run_steps", { steps: [{ file_path: path.join(OUTSIDE, "secret.txt") }] }), /outside allowedRoots/);

  const delTrapDir = path.join(WORKSPACE, "del_trap_dir");
  fs.mkdirSync(delTrapDir, { recursive: true });
  fs.symlinkSync(OUTSIDE, path.join(delTrapDir, "trap_link"), process.platform === "win32" ? "junction" : "dir");
  assert.throws(() => fsManageSafe({ action: "delete", sourcePath: delTrapDir, trashDir: path.join(TMP_ROOT, "trash"), sandbox: sb }), /escapes|outside allowedRoots/);

  const diagDir = path.join(WORKSPACE, "diag_v4");
  fs.mkdirSync(diagDir, { recursive: true });
  fs.writeFileSync(path.join(diagDir, "ok.mjs"), "export const v = 42;\n", "utf8");
  fs.writeFileSync(path.join(diagDir, "ok.cjs"), "module.exports = 1;\n", "utf8");
  assert.equal((await runProjectDiagnosticsFast({ projectDir: diagDir, kind: "node_syntax" })).ok, true);

  fs.writeFileSync(path.join(diagDir, "bad_yield.cjs"), "yield 1;\n", "utf8");
  fs.writeFileSync(path.join(diagDir, "bad_esm.mjs"), "export const x = ;\n", "utf8");
  const badDiag = await runProjectDiagnosticsFast({ projectDir: diagDir, kind: "node_syntax" });
  assert.equal(badDiag.ok, false);
  assert.equal(badDiag.errorCount, 2);

  fs.rmSync(TMP_ROOT, { recursive: true, force: true });
});

test("10. Open-source readiness: standalone cloudflare-worker parity, Wrangler OAuth parser, pre-filled Token URL & secret-free hygiene", async () => {
  const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1")), "..");
  const { getWorkerRelaySource } = await import("../src/relay.mjs");
  const { PREFILLED_CF_TOKEN_URL, parseWranglerOAuthToken } = await import("../scripts/setup-worker-relay.mjs");

  // 10A. Standalone cloudflare-worker/worker.mjs matches src/relay.mjs getWorkerRelaySource()
  const workerDisk = fs.readFileSync(path.join(repoRoot, "cloudflare-worker", "worker.mjs"), "utf8").replace(/\r\n/g, "\n");
  const workerGen = getWorkerRelaySource().replace(/\r\n/g, "\n");
  assert.equal(workerDisk, workerGen);

  const wranglerToml = fs.readFileSync(path.join(repoRoot, "cloudflare-worker", "wrangler.toml"), "utf8");
  assert.match(wranglerToml, /class_name\s*=\s*"HyperHubTunnelDO"/);
  assert.match(wranglerToml, /new_sqlite_classes\s*=\s*\["HyperHubTunnelDO"\]/);

  // 10B. Wrangler OAuth TOML parser & expiry check
  const fixedNow = Date.parse("2026-12-07T10:00:00Z");
  const validTok = "oauth_test_token_1234567890abcdef";
  assert.equal(parseWranglerOAuthToken(`oauth_token = "${validTok}"\nexpiration_time = "2026-12-07T10:15:00Z"\n`, fixedNow), validTok);
  assert.equal(parseWranglerOAuthToken(`oauth_token = "${validTok}"\nexpiration_time = "2026-12-07T10:01:30Z"\n`, fixedNow), "");
  assert.equal(parseWranglerOAuthToken(`oauth_token = "${validTok}"\nexpiration_time = "2026-12-07T09:59:00Z"\n`, fixedNow), "");
  assert.equal(parseWranglerOAuthToken(`oauth_token = "short"\n`, fixedNow), "");

  // 10C. Pre-filled Cloudflare API Token permission URL
  const parsedUrl = new URL(PREFILLED_CF_TOKEN_URL);
  assert.equal(parsedUrl.origin, "https://dash.cloudflare.com");
  const perms = JSON.parse(parsedUrl.searchParams.get("permissionGroupKeys") || "[]");
  const keys = new Set(perms.map((p) => `${p.key}:${p.type}`));
  assert.equal(keys.has("workers_scripts:edit"), true);
  assert.equal(keys.has("workers_kv_storage:edit"), true);
  assert.equal(keys.has("account_settings:read"), true);

  // 10D. Secret-free & personal-domain hygiene across tracked open-source files
  const banned = new RegExp(`(?:hh-${"f8959a"}|${"cfut"}_|Users[/\\\\]${"CCY"})`, "i");
  const targets = ["bin", "src", "scripts", "cloudflare-worker", ".github", "README.md", "README.en.md", "SECURITY.md", "CONTRIBUTING.md", "AGENTS.md", "config.example.json", "package.json", "LICENSE"];
  const scanPath = (p) => {
    const st = fs.statSync(p);
    if (st.isDirectory()) {
      for (const ent of fs.readdirSync(p)) scanPath(path.join(p, ent));
    } else {
      const txt = fs.readFileSync(p, "utf8");
      assert.equal(banned.test(txt), false, `Sensitive host artifact leaked in ${p}`);
    }
  };
  for (const rel of targets) scanPath(path.join(repoRoot, rel));
});
