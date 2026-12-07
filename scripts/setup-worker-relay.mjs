import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline/promises";
import { pathToFileURL } from "node:url";
import { NativeWinWorker } from "../src/bridges.mjs";
import { cfHttpRequest, deployOrUpdateWorkerApi, syncWorkerRelayOrigin } from "../src/relay.mjs";

export const PREFILLED_CF_TOKEN_URL =
  `https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=${encodeURIComponent(JSON.stringify([
    { key: "workers_scripts", type: "edit" },
    { key: "workers_kv_storage", type: "edit" },
    { key: "account_settings", type: "read" }
  ]))}&accountId=*&zoneId=all&name=Gemini-HyperHub`;

export function parseWranglerOAuthToken(tomlText, nowMs = Date.now()) {
  if (typeof tomlText !== "string" || !tomlText) return "";
  const tokMatch = tomlText.match(/^\s*oauth_token\s*=\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)')/m);
  const token = (tokMatch?.[1] || tokMatch?.[2] || "").trim();
  if (token.length < 20) return "";
  const expMatch = tomlText.match(/^\s*expiration_time\s*=\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)')/m);
  const expStr = (expMatch?.[1] || expMatch?.[2] || "").trim();
  if (expStr) {
    const expMs = Date.parse(expStr);
    if (!Number.isNaN(expMs) && expMs <= nowMs + 120_000) return "";
  }
  return token;
}

export function findWranglerOAuthToken(nowMs = Date.now()) {
  const candidates = [];
  const xdg = String(process.env.XDG_CONFIG_HOME || "").trim();
  if (xdg) {
    candidates.push(path.join(xdg, ".wrangler", "config", "default.toml"));
    candidates.push(path.join(xdg, "wrangler", "config", "default.toml"));
  }
  const appdata = String(process.env.APPDATA || "").trim();
  if (appdata) {
    candidates.push(path.join(appdata, "xdg.config", ".wrangler", "config", "default.toml"));
  }
  const home = os.homedir();
  if (home) {
    candidates.push(path.join(home, ".wrangler", "config", "default.toml"));
    candidates.push(path.join(home, ".config", ".wrangler", "config", "default.toml"));
    candidates.push(path.join(home, "Library", "Preferences", ".wrangler", "config", "default.toml"));
  }
  for (const file of candidates) {
    try {
      if (!fs.existsSync(file)) continue;
      const tok = parseWranglerOAuthToken(fs.readFileSync(file, "utf8"), nowMs);
      if (tok) return tok;
    } catch {}
  }
  return "";
}

export function openBrowserUrl(targetUrl) {
  try {
    if (process.platform === "win32") {
      spawnSync("rundll32.exe", ["url.dll,FileProtocolHandler", targetUrl], { windowsHide: true, stdio: "ignore" });
    } else if (process.platform === "darwin") {
      spawnSync("open", [targetUrl], { stdio: "ignore" });
    } else {
      spawnSync("xdg-open", [targetUrl], { stdio: "ignore" });
    }
  } catch {}
}

function isDirectCliRun() {
  const arg1 = process.argv[1];
  if (!arg1) return false;
  try {
    return import.meta.url === pathToFileURL(fs.realpathSync(arg1)).href;
  } catch {
    return import.meta.url === pathToFileURL(path.resolve(arg1)).href;
  }
}

async function runCli() {
  const ZH = (process.env.HH_LOCALE || "zh-CN").toLowerCase().startsWith("zh");
  const DATA = path.resolve(process.env.GEMINI_HUB_DATA_DIR || path.join(process.env.USERPROFILE || os.homedir(), ".gemini-hyperhub"));
  const CFG_FILE = path.join(DATA, "config.json");
  if (!fs.existsSync(CFG_FILE)) {
    console.error(ZH ? "请先运行【一键安装部署.bat】！" : "Run 1-One-Click-Deploy.bat first!");
    process.exit(1);
  }

  const cfg = JSON.parse(fs.readFileSync(CFG_FILE, "utf8").replace(/^\uFEFF/, ""));
  const ww = new NativeWinWorker();
  const px = await ww.detectProxyUrl().catch(() => "");
  ww.close();
  const tmpDir = path.join(DATA, "tmp_captures");
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });

  const cfApi = async (tok, method, ep, body = null) => {
    const r = await cfHttpRequest({
      url: `https://api.cloudflare.com/client/v4${ep}`,
      method,
      headers: { Authorization: `Bearer ${tok}`, ...(body ? { "Content-Type": "application/json" } : {}) },
      body: body ? JSON.stringify(body) : null,
      proxyUrl: px,
      tmpDir,
      timeoutMs: 15_000
    });
    const j = JSON.parse(r.text || "{}");
    if (!r.ok || !j.success) throw new Error(j.errors?.map((e) => e.message).join("; ") || `HTTP ${r.status}`);
    return j.result;
  };

  async function provisionWorker(authToken, { saveToken }) {
    console.log(ZH ? "[1/4] 正在识别 Cloudflare 账号..." : "[1/4] Discovering Account ID...");
    const accs = await cfApi(authToken, "GET", "/accounts?per_page=5");
    if (!accs?.length) throw new Error("No Cloudflare account accessible by this token");
    const accountId = accs[0].id;
    const scriptName = cfg.workerRelay?.scriptName || "gemini-hyperhub";
    const syncSecret = cfg.workerRelay?.syncSecret || crypto.randomBytes(32).toString("hex");
    let kvNamespaceId = cfg.workerRelay?.kvNamespaceId || "";

    console.log(ZH ? "[2/4] 正在检查免费 *.workers.dev 子域名..." : "[2/4] Checking *.workers.dev subdomain...");
    let sub = (await cfApi(authToken, "GET", `/accounts/${accountId}/workers/subdomain`).catch(() => null))?.subdomain || "";
    if (!sub) {
      const def = `hh-${crypto.randomBytes(3).toString("hex")}`;
      const pick = ((await rl.question(ZH ? `请输入免费子域名前缀 (回车默认 ${def}): ` : `Subdomain prefix (Enter for ${def}): `)).trim().toLowerCase() || def).replace(/[^a-z0-9-]/g, "");
      sub = (await cfApi(authToken, "PUT", `/accounts/${accountId}/workers/subdomain`, { subdomain: pick }))?.subdomain || pick;
    }

    console.log(ZH ? "[3/4] 正在创建免费 KV 并部署 v4.0 Durable Object Worker..." : "[3/4] Provisioning KV & deploying v4.0 Durable Object Worker...");
    try {
      const nss = await cfApi(authToken, "GET", `/accounts/${accountId}/storage/kv/namespaces?per_page=50`);
      kvNamespaceId = nss?.find((x) => x.title === "HYPERHUB_RELAY_KV")?.id
        || (await cfApi(authToken, "POST", `/accounts/${accountId}/storage/kv/namespaces`, { title: "HYPERHUB_RELAY_KV" }))?.id
        || "";
    } catch {}

    const logPath = path.join(DATA, "tunnel.log");
    const rawMatches = fs.existsSync(logPath) ? [...fs.readFileSync(logPath, "utf8").slice(-12000).matchAll(/https:\/\/[a-z0-9-]+\.trycloudflare\.com/gi)] : [];
    const curOrigin = rawMatches.length ? rawMatches[rawMatches.length - 1][0] : "";
    await deployOrUpdateWorkerApi({ apiToken: authToken, accountId, scriptName, syncSecret, targetOrigin: curOrigin, targetTs: Date.now(), kvNamespaceId, proxyUrl: px, tmpDir });

    console.log(ZH ? "[4/4] 正在激活永久公网 HTTPS 路由..." : "[4/4] Enabling permanent HTTPS route...");
    await cfApi(authToken, "POST", `/accounts/${accountId}/workers/scripts/${scriptName}/subdomain`, { enabled: true });
    const workerUrl = `https://${scriptName}.${sub}.workers.dev`;
    if (curOrigin) {
      await syncWorkerRelayOrigin({
        relayCfg: { workerUrl, syncSecret, apiToken: authToken, accountId, scriptName, kvNamespaceId },
        rawOrigin: curOrigin,
        detectProxy: async () => px,
        tmpDir
      }).catch(() => {});
    }

    return {
      workerUrl,
      syncSecret,
      workerRelay: {
        workerUrl,
        syncSecret,
        ...(saveToken ? { apiToken: authToken } : {}),
        accountId,
        scriptName,
        kvNamespaceId
      }
    };
  }

  async function runPrefilledTokenFlow() {
    console.log(ZH
      ? "\n正在打开已预填好全部权限的 Cloudflare API Token 页面...\n  -> 只需点击底部的【Continue to summary】->【Create Token】并复制粘贴到下方即可（无需手动勾选权限）。"
      : "\nOpening Cloudflare API Token page with permissions pre-filled...\n  -> Just click 'Continue to summary' -> 'Create Token' and paste it below.");
    openBrowserUrl(PREFILLED_CF_TOKEN_URL);
    const apiToken = (await rl.question(ZH ? "\n请粘贴 Cloudflare API Token: " : "\nPaste Cloudflare API Token: ")).trim();
    if (apiToken.length < 20) throw new Error("Invalid API Token");
    return await provisionWorker(apiToken, { saveToken: true });
  }

  try {
    console.log(ZH
      ? "\n=== 免费 Cloudflare Worker DO WebSocket 永久直连隧道（免域名 · 零 429 限流） ===\n  [1] 浏览器 OAuth 一键授权自动部署（推荐：免手动勾选/复制 API Token）\n  [2] 预填权限链接一键生成 API Token 自动部署（免 npx · 纯离线秒开）\n  [3] 手动绑定已有 Worker 地址 + SYNC_SECRET（适合 Deploy 按钮 / wrangler deploy）"
      : "\n=== Free Cloudflare Worker DO WebSocket Tunnel (Zero Domain, Zero 429) ===\n  [1] Browser OAuth 1-Click Deploy (Recommended: No manual API Token setup)\n  [2] Pre-filled API Token Link Deploy (Offline-friendly, no npx required)\n  [3] Bind Existing Worker URL + SYNC_SECRET (Deploy button / wrangler deploy)");
    const mode = (await rl.question(ZH ? "请选择 (默认 1): " : "Select (default 1): ")).trim() || "1";

    let workerUrl = "";
    let workerRelay = null;

    if (mode === "1") {
      let oauthToken = findWranglerOAuthToken();
      if (!oauthToken) {
        console.log(ZH
          ? "\n正在启动 Cloudflare Wrangler 浏览器 OAuth 登录（超时 180 秒；若离线或取消将自动切换至模式 [2]）..."
          : "\nStarting Cloudflare Wrangler browser OAuth login (180s timeout; falls back to Mode [2] if unavailable)...");
        if (process.platform === "win32" && process.env.APPDATA) {
          try { fs.mkdirSync(path.join(process.env.APPDATA, "xdg.config", ".wrangler", "config"), { recursive: true }); } catch {}
        }
        const env = { ...process.env, NO_PROXY: "127.0.0.1,localhost,::1", no_proxy: "127.0.0.1,localhost,::1" };
        if (px && !env.HTTPS_PROXY && !env.https_proxy) {
          env.HTTPS_PROXY = px;
          env.HTTP_PROXY = px;
        }
        const loginRes = process.platform === "win32"
          ? spawnSync("cmd.exe", ["/d", "/s", "/c", "npx.cmd --yes wrangler@latest login"], { stdio: "inherit", env, timeout: 180_000 })
          : spawnSync("npx", ["--yes", "wrangler@latest", "login"], { stdio: "inherit", env, timeout: 180_000 });
        if (loginRes.status === 0) {
          oauthToken = findWranglerOAuthToken();
        }
      } else {
        console.log(ZH ? "\n检测到本机已有有效 Wrangler OAuth 登录态，正在复用..." : "\nDetected active local Wrangler OAuth session, reusing...");
      }

      if (oauthToken) {
        try {
          const out = await provisionWorker(oauthToken, { saveToken: false });
          workerUrl = out.workerUrl;
          workerRelay = out.workerRelay;
        } catch (err) {
          console.warn(ZH ? `\n[提示] OAuth 自动部署未完成 (${err.message})，正在自动切换至模式 [2]...` : `\n[Note] OAuth deploy failed (${err.message}), switching to Mode [2]...`);
        }
      } else {
        console.warn(ZH
          ? "\n[提示] 未读取到 Wrangler OAuth 凭证（可能处于离线环境、取消授权或启用了系统 Keyring），正在自动切换至模式 [2]..."
          : "\n[Note] No Wrangler OAuth token found (offline, canceled, or OS keyring enabled). Switching to Mode [2]...");
      }

      if (!workerRelay) {
        const out = await runPrefilledTokenFlow();
        workerUrl = out.workerUrl;
        workerRelay = out.workerRelay;
      }
    } else if (mode === "2") {
      const out = await runPrefilledTokenFlow();
      workerUrl = out.workerUrl;
      workerRelay = out.workerRelay;
    } else {
      workerUrl = (await rl.question(ZH ? "输入 Worker 地址 (https://...workers.dev): " : "Worker URL (https://...workers.dev): ")).trim().replace(/\/+$/, "");
      const s = (await rl.question(ZH ? "输入 SYNC_SECRET (留空则自动生成 64 位随机密钥): " : "SYNC_SECRET (Enter to generate 64-hex): ")).trim();
      const syncSecret = s || cfg.workerRelay?.syncSecret || crypto.randomBytes(32).toString("hex");
      if (!workerUrl.startsWith("https://")) throw new Error("Worker URL must start with https://");
      workerRelay = { workerUrl, syncSecret };
    }

    cfg.tunnelMode = "worker-relay";
    cfg.publicDomain = new URL(workerUrl).host.toLowerCase();
    cfg.disableTunnel = false;
    cfg.workerRelay = workerRelay;
    fs.writeFileSync(CFG_FILE, JSON.stringify(cfg, null, 2), "utf8");
    fs.writeFileSync(path.join(DATA, "current-public-url.txt"), `${workerUrl}${cfg.secretPath}`, "utf8");
  } finally {
    rl.close();
  }
}

if (isDirectCliRun()) {
  await runCli();
}
