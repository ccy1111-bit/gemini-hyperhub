# Contributing to Gemini HyperHub

Thank you for contributing to `Gemini HyperHub`!

## Prerequisites

- **Node.js 18.18+** (Node 20 LTS or Node 22 recommended)
- **Git**
- Optional on Windows for desktop auto-mount & native GUI: AutoHotkey v2, PowerShell 5.1+

## Repository Layout

| Module / Directory | Responsibility |
| :--- | :--- |
| `bin/hyperhub.mjs` | CLI entrypoint, background daemon supervisor, `--stdio` / `--open-dashboard` modes |
| `src/server.mjs` | HTTP / Streamable MCP / OAuth 2.1 / REST API gateway, dashboard HTML, and 51 native tool specs |
| `src/engine.mjs` | High-speed file I/O (64KiB SIMD EOL + byte-skipping), ripgrep search, AST outline, syntax diagnostics, Git worktrees, sessions |
| `src/security.mjs` | `PathSandbox`, recursive `guardBridgeArgs`, `redactSecrets`, `AuditLogger`, `AuthAndOAuthGuard` |
| `src/relay.mjs` | Cloudflare Worker (`HyperHubTunnelDO`), `WorkerWsTunnelClient`, HTTP relay fallback, `getWorkerRelaySource()` |
| `src/bridges.mjs` | Managed upstream MCP federation (`cua-driver`, `chrome-devtools-mcp`, custom MCPs), `NativeWinWorker`, tunnel lifecycle |
| `src/tasks.mjs` | Event-driven async background job runner and Windows/POSIX spawn resolution |
| `src/i18n.mjs` | Bilingual (`zh-CN` / `en-US`) runtime and dashboard translations |
| `cloudflare-worker/` | Standalone `Deploy to Cloudflare` / `wrangler deploy` template synced with `src/relay.mjs` |
| `scripts/` | Cross-platform setup, Wrangler OAuth / pre-filled Token relay deployment, and AHK v2 auto-mount script |

## Development Workflow

1. Install dependencies:
   ```bash
   npm install
   ```
2. Run the full security & E2E test suite:
   ```bash
   npm test
   ```
3. Run performance benchmarks:
   ```bash
   npm run bench
   ```

## Important Parity Rule (`src/relay.mjs` <-> `cloudflare-worker/worker.mjs`)

`cloudflare-worker/worker.mjs` is derived directly from `getWorkerRelaySource()` in `src/relay.mjs`. Whenever you modify Worker/DO logic in `src/relay.mjs`, regenerate `cloudflare-worker/worker.mjs` before committing:

```bash
node -e "import { getWorkerRelaySource } from './src/relay.mjs'; import fs from 'node:fs'; fs.writeFileSync('cloudflare-worker/worker.mjs', getWorkerRelaySource().replace(/\r\n/g, '\n'), 'utf8');"
```

Test 10 in `test/hyperhub.test.mjs` enforces byte-for-byte LF parity between `getWorkerRelaySource()` and `cloudflare-worker/worker.mjs`.

## Secret Hygiene

Never commit real domains, Cloudflare Account IDs, API tokens, `config.json`, `node_modules/`, or `vendor/` binaries. Run `npm test` before submitting any pull request.
