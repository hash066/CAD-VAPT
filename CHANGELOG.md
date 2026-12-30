# Changelog

## 0.3.0

- Background guard (`cad-vapt-guard --app-root DIR`): snapshots the app as last known good, watches for edits (for example by a coding agent), selects the security tests for the diff, runs them and alerts when a test that passed before now fails. Shared state in `.cad-vapt/` with a lock and a content fingerprint; `--once`, `--json`, `--accept`, `--reset`; optional Windows notification with `--notify`.
- Cursor integration: `cad-vapt-guard init-cursor` writes the MCP config, a `stop` hook that feeds an ALERT back to the agent, an agent rule and an auto-start task; MCP tools `cad_vapt_guard_check` and `cad_vapt_guard_accept`; the MCP server now ships in the wheel (`pip install cad-vapt[mcp]`). See `docs/CURSOR_LIVE.md`.
- Retest (`--retest`) and visual retest (`--visual`): one console per tool, desktop popup, dashboard Last retest log, MCP `cad_vapt_visual_retest`.
- Loopback-only ZAP YAML: drop control characters and non-loopback URLs; validate every `http(s)` target before ZAP runs.
- Visual pytest scripts allowlist relative paths (no PowerShell injection from TestPlan strings).
- `--retest` / `--run` use the same default app root as git select (`apps/a1-notes-api`) so pytest paths resolve.
- Empty `semgrep_targets` skips Semgrep without running it.
- ZAP finding count prefers `zap-retest.json` in the retest out dir.
- Corrupt `--plan` JSON exits 3.

## 0.2.0

- CLI/SDK TestPlan 1.0.0, GitHub Action, dashboard and MCP clients.
