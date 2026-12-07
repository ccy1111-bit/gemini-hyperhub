# Security Policy

## Architecture & Self-Hosting Model (BYOC)

`Gemini HyperHub` is designed exclusively for **single-user, self-hosted** deployments (**Bring Your Own Cloudflare / Tailscale**):

- **No Shared Public Relay**: Each user deploys their own Cloudflare Worker (`HyperHubTunnelDO` uses a singleton instance `idFromName("default")`), Tailscale node, or Cloudflare Named Tunnel. Never expose or share your `workerUrl`, `secretPath`, `syncSecret`, `bearerToken`, or `uiToken` with untrusted parties.
- **No Persistent OAuth Token Storage**: When deploying the Cloudflare Worker via Browser OAuth (`setup-worker-relay.mjs` Mode `[1]`), Wrangler's temporary OAuth token is used solely in memory for provisioning and is **not** written to `~/.gemini-hyperhub/config.json`. Persistent `ws-direct` reconnects authenticate via HMAC-SHA256 (`SYNC_SECRET`) over TLS.

## Defense-in-Depth Guardrails (`src/security.mjs`)

- **`PathSandbox` Two-Way Isolation**:
  - Refuses initialization if `allowedRoots` covers the filesystem root, the user home directory (`~`), or overlaps the control-plane directory (`~/.gemini-hyperhub`).
  - Resolves real paths across existing segments and nested non-existent targets to block symlink / junction escapes, hardlinked outside files (`nlink > 1`), Windows reserved device names, and trailing dot/space path tricks.
  - Blocks sensitive credential files (`.env`, `.pem`, `.key`, `.git/config`, SSH keys, etc.) and recursively sanitizes bridged tool arguments (`guardBridgeArgs`), including nested `desktop_run_steps` payloads (`file://`, `javascript:`, out-of-sandbox paths).
- **Single-Pass Secret Redaction (`redactSecrets`)**:
  - Scrubs JWTs, Bearer tokens, PEM private key blocks (including cross-line mid-block slices), database connection credentials, API keys, and configured gateway secrets from tool outputs and audit logs.
- **Anti-Livelock Rate Limiter (`AuthAndOAuthGuard`)**:
  - Protects exposed endpoints against brute-force probing with bounded 429 cooldowns without resetting recovery windows on legitimate retries.

## Reporting a Vulnerability

If you discover a security vulnerability, **do not** open a public issue with exploit details or active credentials. Please report it privately via [GitHub Security Advisories](https://github.com/ccy1111-bit/gemini-hyperhub/security/advisories/new) with reproduction steps and affected versions.
