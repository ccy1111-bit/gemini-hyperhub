# Agent Setup Contract (`Gemini HyperHub v4.0`)

If a user asks you (Antigravity, Claude Code, Codex, Cursor, etc.) to install or configure `Gemini HyperHub`:

1. **Ask which workspace folder to expose first**: Never point `allowedRoots` at the filesystem root (`C:\` or `/`), user home (`~`), or the `Gemini HyperHub` control-plane/data directory (`~/.gemini-hyperhub`).
2. **Run isolated self-tests & benchmarks**:
   - Security & E2E test suite: `npm test`
   - Empirical performance benchmarks: `npm run bench`
3. **Secret Hygiene**: Never echo or print `bearerToken`, `uiToken`, `secretPath`, `syncSecret`, or `apiToken` from `~/.gemini-hyperhub/config.json` into chat logs.
