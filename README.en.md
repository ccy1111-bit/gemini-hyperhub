# Gemini HyperHub v4.0

[English](README.en.md) | [简体中文](README.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D18.18.0-brightgreen.svg)](https://nodejs.org/)
[![MCP Tools](https://img.shields.io/badge/MCP%20Tools-51-blue.svg)](#51-built-in-mcp-tools)
[![CI](https://github.com/ccy1111-bit/gemini-hyperhub/actions/workflows/ci.yml/badge.svg)](https://github.com/ccy1111-bit/gemini-hyperhub/actions/workflows/ci.yml)

**Connect your Gemini Desktop / Gemini Web subscription directly to your local repositories, terminal, browser, and Windows desktop GUI.**

`Gemini HyperHub v4.0` combines **51 high-performance native MCP tools**, an **OAuth 2.1 + Streamable HTTP / SSE gateway**, a **Cloudflare Worker Durable Object reverse WebSocket tunnel**, and a **clipboard-free AutoHotkey v2 auto-mount engine**.

---

## Highlights

1. **Eliminates `trycloudflare.com` `429` Rate-Limits & `530` Disconnects**:
   - **Cloudflare Worker DO Reverse WebSocket Tunnel**: Persistent HMAC-SHA256 authenticated `wss://` tunnel backed by SQLite Durable Objects (supports Hibernation, HTTP Keep-Alive pooling, 510KiB chunked framing, and automatic HTTP `CONNECT` proxy traversal) — zero custom domain required and zero Quick Tunnel `429` rate-limits.
   - Also supports **Tailscale Funnel (zero Cloudflare account or API keys needed)**, **Cloudflare Named Tunnels**, and zero-config Quick Tunnels with jittered backoff.
2. **Rebuilt AutoHotkey v2 Clipboard-Free Auto-Mount Engine**:
   - Dynamically reads `%APPDATA%\Gemini\settings.json` and listens to `Alt+G`, `Alt+Space`, `Ctrl+Shift+O`, `Ctrl+N`, and `Ctrl+R`.
   - Uses **pure per-window DPI-aware geometry zone detection** (`GetDpiForWindow`) to distinguish "New Chat" from conversation history safely without cross-process COM crashes.
   - Includes `InputHook` empty-input guard, cross-process Windows 10/11 TSF IME candidate-window avoidance, and zero-clipboard `SendText` injection (`Alt+Enter` force-mounts anytime).
3. **100x+ Speedups & Defense-in-Depth Sandbox**:
   - In-process `vm.SourceTextModule` + CJS syntax checks, 64KiB SIMD EOL sampling + byte-skipping file reads, non-blocking `AuditLogger`, and event-driven async task execution.
   - Strict `PathSandbox` isolation (blocks root/home/control-plane overlap, symlinks/hardlinks escapes, `.env`/`.git` secrets), recursive `guardBridgeArgs`, single-pass secret redaction, and anti-livelock `AuthAndOAuthGuard`.

---

## 30-Second Quick Start

### Option A: GitHub Releases All-in-One Offline Edition (Windows Recommended)

Offline Release archives bundle `@vscode/ripgrep`, `chrome-devtools-mcp`, `cua-driver`, `cloudflared.exe`, and `AutoHotkey64.exe`:
1. Ensure **Node.js 18.18+** (LTS recommended) is installed.
2. Download `gemini-hyperhub-v4.0-en-US.zip` (or `gemini-hyperhub-v4.0-zh-CN.zip`) from [GitHub Releases](https://github.com/ccy1111-bit/gemini-hyperhub/releases/latest) and extract it.
3. Double-click **`1-One-Click-Deploy.bat`**, authorize your workspace folder, and paste the auto-copied MCP URL into Gemini Desktop **Custom apps**.

### Option B: Lightweight Source Install via `git clone`

Ideal for contributors, Linux/macOS users, or custom builds (on Windows, optionally install [AutoHotkey v2](https://www.autohotkey.com/) for desktop auto-mount):

```bash
git clone https://github.com/ccy1111-bit/gemini-hyperhub.git
cd gemini-hyperhub
npm install
npm test
```

On Windows, double-click **`一键安装部署.bat`** (or run `npm run start` / `npm run daemon` on Linux/macOS).

---

## 4 Public Tunnel Modes Compared (Solving Rate-Limits)

> **Self-Hosted (BYOC) Model**: Every user deploys their own free Cloudflare Worker, Tailscale node, or Named Tunnel. There is **no shared public relay**, protecting your privacy, isolation, and free-tier quotas.

| Tunnel Mode | Domain Needed? | Pre-made API Key Needed? | Rate-Limits & Stability | Best For |
| :--- | :---: | :---: | :--- | :--- |
| **1. Cloudflare Worker DO WebSocket (Recommended)** | **No** | **No** (Browser OAuth 1-click login or pre-filled token URL) | **Zero 429 rate-limits**, permanent `*.workers.dev` | Most users (works on Cloudflare Workers Free plan) |
| **2. Tailscale Funnel** | **No** | **No** (Zero Cloudflare dependency) | **Zero Cloudflare limits**, permanent `*.ts.net` | Tailscale users or anyone avoiding Cloudflare |
| **3. Cloudflare Named Tunnel** | **Yes** | **No** (Browser `cloudflared tunnel login`) | **Zero 429**, no Workers request quota used | Users with a Cloudflare-managed custom domain |
| **4. Default Quick Tunnel** | **No** | **No** (Out of the box) | URL rotates on restart; built-in jittered 429 backoff | Quick trial / ephemeral testing |

### Setting Up a Permanent Rate-Limit-Free Tunnel

Run **`Setup-Permanent-Tunnel.bat`** (or `npm run setup:relay`):
- Mode **`[1]` Cloudflare Worker DO WebSocket** offers three friction-free onboarding paths:
  - **`[1]` Browser OAuth 1-Click Deploy (Default)**: Runs `npx wrangler login`, provisions your SQLite Durable Object & Worker in memory, and **never writes the temporary OAuth token to disk**;
  - **`[2]` Pre-filled API Token URL**: Opens Cloudflare Dashboard with `workers_scripts`, `workers_kv_storage`, and `account_settings` pre-selected — automatically falls back here if `npx` is unavailable or OS keyring hides `default.toml`;
  - **`[3]` Bind Existing Worker**: Pair with the `Deploy to Cloudflare` button below or `cd cloudflare-worker && npx wrangler deploy`.

#### One-Click Standalone Worker Template

> Click the button below to clone and deploy the standalone Worker template to your own Cloudflare account (or run Mode [1] Browser OAuth locally):

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/ccy1111-bit/gemini-hyperhub/tree/main/cloudflare-worker)

Then configure `SYNC_SECRET` (>= 16 random characters) and run `npm run setup:relay` (Mode `[3]`):
```bash
cd cloudflare-worker
npx wrangler secret put SYNC_SECRET
```

---

## 51 Built-in MCP Tools

- **Workspace Files & Code Intelligence**: `list_dir`, `read_file`, `read_image`, `batch_read`, `write_file`, `edit_file`, `batch_edit`, `fs_manage`, `find_files`, `grep_search`, `code_outline`, `batch_outline`, `batch_search`, `project_bootstrap`, `project_diagnostics`, `git_inspect`, `git_worktree_manage`
- **Command Execution & Async Tasks**: `run_command`, `get_task_status`, `wait_task`, `stop_task`, `list_tasks`, `managed_build`, `cocos_build`
- **Multi-Agent Coordination & Control**: `session_sync`, `list_antigravity_conversations`, `read_conversation_transcript`, `manage_local_service`
- **Browser Automation & DevTools**: `browser_cua`, `browser_devtools`
- **Windows Native Vision, OCR & Desktop GUI**: `desktop_ocr_find`, `desktop_find_image`, `vision_inspect`, `desktop_list_windows`, `desktop_get_window_state`, `desktop_get_desktop_state`, `desktop_bring_to_front`, `desktop_click`, `desktop_type_text`, `desktop_scroll`, `desktop_drag`, `desktop_run_steps`, `desktop_hotkey`, `desktop_clipboard`, `desktop_window_control`

---

## Security & Support

- See [SECURITY.md](SECURITY.md) for sandbox invariants, credential redaction, and self-hosting best practices.
- See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, test requirements, and Worker template parity checks.

## License

Released under the [MIT License](LICENSE).
