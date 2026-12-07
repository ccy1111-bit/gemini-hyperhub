# Gemini HyperHub Worker Relay Template (`cloudflare-worker/`)

[简体中文](#简体中文) | [English](#english)

## 简体中文

该目录用于在您自己的免费 Cloudflare 账号上部署 `Gemini HyperHub v4.0` 反向 WebSocket 隧道 Worker（内置 SQLite 版 Durable Object `HyperHubTunnelDO`，**完全适配 Cloudflare Workers Free 免费计划**，免买域名、彻底摆脱 `trycloudflare.com` 429 限流）。

### 方式 A：在仓库根目录一键部署（最简单）
直接运行仓库根目录的 `配置永久固定域名(可选).bat` -> 选择 `[1]`，脚本会自动完成浏览器 OAuth 授权、`workers.dev` 子域名激活、KV 与 Durable Object 创建及路由绑定。

### 方式 B：通过 Cloudflare Deploy 按钮 / Wrangler 手动部署
1. 运行部署命令（或点击 `README.md` 中的 Deploy 按钮）：
   ```bash
   cd cloudflare-worker
   npx wrangler deploy
   ```
2. 设置高强度随机密钥 `SYNC_SECRET`（至少 16 个字符）：
   ```bash
   npx wrangler secret put SYNC_SECRET
   ```
3. 运行本地绑定脚本并选择模式 `[3]`：
   ```bash
   node ../scripts/setup-worker-relay.mjs
   ```
   填入部署好的 Worker 地址（例如 `https://gemini-hyperhub.<your-subdomain>.workers.dev`）和刚才设置的 `SYNC_SECRET` 即可。

---

## English

This standalone template deploys the `Gemini HyperHub v4.0` reverse WebSocket tunnel Worker to your own free Cloudflare account (using SQLite-backed Durable Object `HyperHubTunnelDO`, **fully compatible with the Cloudflare Workers Free plan** — zero custom domain needed and zero `trycloudflare.com` 429 rate-limits).

### Option A: Automated Setup from Root (Recommended)
Run `Setup-Permanent-Tunnel.bat` (or `node scripts/setup-worker-relay.mjs`) and choose Mode `[1]` for browser OAuth login & one-click provisioning.

### Option B: Manual `wrangler deploy` / Deploy Button
1. Deploy the Worker:
   ```bash
   cd cloudflare-worker
   npx wrangler deploy
   ```
2. Configure `SYNC_SECRET` (at least 16 random characters):
   ```bash
   npx wrangler secret put SYNC_SECRET
   ```
3. Bind the deployed Worker URL locally:
   ```bash
   node ../scripts/setup-worker-relay.mjs
   ```
   Choose Mode `[3]` and paste your Worker URL (`https://gemini-hyperhub.<your-subdomain>.workers.dev`) and `SYNC_SECRET`.
