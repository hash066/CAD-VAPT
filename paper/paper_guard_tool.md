# CAD-VAPT Guard: Keeping Security Tests, a Sandboxed Browser Check and Agent-Config Audits in the Loop of an AI Coding Agent

*DRAFT, tool paper, target SECUTE 2027 (5 pages incl. references, IEEE two-column, double-anonymous; verify deadline and limits on the workshop page). Authors, affiliation and repository URL withheld. Convert to IEEEtran before submission. Status: exploratory; every number below comes from one run on one small app unless stated.*

## Abstract
AI coding agents change authorization code quickly, and the dangerous changes are silent: a deleted ownership check leaves the application running. We present CAD-VAPT Guard, a local tool that keeps a last known good copy of a project, watches for edits from any source, selects and runs the security tests the diff needs, compares results with the last good version, and returns any regression to the coding agent as a follow-up message through the editor's hook interface. It adds three checks the test suite cannot give: a throw-away loopback sandbox in which a real browser logs in as two users and attempts cross-user read and delete; in-process checks of response headers, cookies, CORS and committed secrets; and an audit of dependency pins and agent configuration (MCP servers, hooks, tasks) against a small curated advisory list. On a demo notes API (16 security tests), removing one ownership check made 4 tests fail and the browser flows reported another user's note readable (HTTP 200) and deletable (HTTP 204). The tool is limited to the tests and the five browser flows it is given, and one app was used.

## 1. Motivation
Prior work in this project (`paper_v3.md`) found that on 40 independently authored authorization faults in four small apps, the apps' own tests caught 25, an access-control matrix probe 25 and a static audit 13; together they caught 29, and 11 faults were missed by all three. Separately, the simplest test-selection rule (tests importing the changed file) selected no test for an IDOR fault, because the tests import the app factory rather than the handler. Two consequences follow for agent-assisted development: a regression must be checked against more than one detector, and it must be reported to the agent while it can still act on it.

In October 2026 a Cloud Security Alliance research note (dated 2026-10-22) described MCP configuration as a code-execution path: a prompt-injected agent writes a look-alike MCP config file that registers an attacker-chosen stdio server (Copilot for Visual Studio and SSMS, CVE-2026-103572), and a remote MCP server's OAuth endpoint could carry a PowerShell subexpression in opencode, fixed in 1.18.33. The note's own sources disagree on some dates, so we cite it as a motivation, not as a measured threat.

## 2. Design
**State.** `.cad-vapt/` in the project holds the last known good snapshot, its test outcomes, the last status and a lock. The watcher, the editor hook and the MCP tool share it; a lock prevents two runs testing one folder, and a content fingerprint means identical code is never tested twice.

**Check.** Diff the current files against the snapshot (Python sources plus dependency files and agent configs). CAD-VAPT's change-aware selector (default strategy `cad_d`) picks security test files; only those run. A test that passed before and fails now is an ALERT. A passing run becomes the new last known good; an ALERT does not, so the next edit is still judged against the good version. "No results" from pytest is reported as a warning, never as OK (a bug we hit and fixed during development).

**Agent loop.** A Cursor `stop` hook runs the check when the agent finishes and returns the alert as `followup_message`; an `afterFileEdit` hook only marks work pending. Hooks fail open. An MCP server exposes `cad_vapt_guard_check`, `cad_vapt_guard_accept` and `cad_vapt_browser_check`; a rule tells the agent to treat an alert as blocking and not to weaken tests.

**Browser check.** A sandbox copies the project to a temp folder, creates a fresh database with made-up users `alice` and `bob`, and serves on `127.0.0.1` on a free port. A real Chrome (through Playwright) runs five scripted flows: login and list, unauthenticated access, cross-user read, cross-user delete, and an HTML-marker rendering check. Every request outside the sandbox origin is aborted and counted. Findings come only from what the browser observed.

**In-process web checks.** Using Starlette's test client: missing security headers, cookie flags, CORS reflection, TRACE, a reflected-input marker, and committed secrets or `.env` files (values masked). Each finding carries an OWASP Top 10 (2021) tag and a CWE id.

**Supply-chain and config audit.** Dependency pins are matched against a curated list of four advisories (PyJWT CVE-2026-48526, -102272, -48523; Starlette CVE-2026-54283), each with a source and a note on whether the exploit precondition appears in the code; a version match without the precondition is reported as low. A new dependency is flagged for review. A new or changed MCP server, hook or task entry is flagged, as high when it contains risky launch patterns (shell launchers, downloads, pipes into a shell). Nothing is executed.

## 3. Measured results (one run each, demo notes API, Windows laptop)
| Scenario | Observed |
|---|---|
| Baseline and harmless endpoint added | OK; 16 tests ran in 21.0 s; 7 test files selected |
| Ownership check removed | ALERT; 4 tests newly failing (`test_alice_cannot_read_admin_note`, `test_alice_cannot_update_or_delete_admin_note`, `test_alice_cannot_upload_to_admin_note`, `test_sql_probes_do_not_cross_tenant_or_break_store`); the stop hook returned a follow-up message naming them |
| Browser check, clean app | 5 of 5 flows pass, 13.4 s |
| Browser check, ownership check removed | cross-user read FAIL (HTTP 200), cross-user delete FAIL (HTTP 204), 3 flows pass; 16.9 s on a copy, 14.3 s through the MCP tool |
| Web checks, demo app | 5 low findings, all missing headers |
| Risky MCP entry and an unknown package added | HIGH on the MCP entry (PowerShell, download, pipe to shell); REVIEW on the new dependency; the hook returned a follow-up message |
| Unit tests | 164 passed outside `tests/property`; one setup error in `tests/property/test_sharing.py`, not investigated |
Timings are single runs and were not repeated; the tests took 12 to 15 s in earlier runs and 21 s in this one.

## 4. Limits and threats
Only as good as the tests: no test, no alert. One small app, written by the tool authors; the browser flows are written for its page. The ownership-check removal was done by us, not by an agent in a controlled study. The advisory list has four entries and is not a vulnerability database. The Cursor follow-up behaviour was exercised by calling the hook directly; behaviour inside the editor is checked separately in the demo. The earlier benchmark uses AI-authored faults and no human-written faults. We did not search the literature for prior agent-hook security guards, so we make no novelty claim for the combination.

## 5. Related work
See `docs/novelty_prior_art.md`: regression test selection (Ekstazi, STARTS, FineRTS), security RTS (Hwang et al.), access-control matrices (AuthMatrix, Autorize, ACtests), mass-assignment and BOLA probing (LightMass, RESTler checkers), authorization mutation (AutoMutSec). Those are prior art for the pieces; we claim an integrated, locally runnable loop and a measured comparison, not any one component.

## 6. Availability and ethics
Open source (MIT). Loopback only, no exploit payloads, test users are made up, no third-party hosts. AI assistance in building the tool and drafting this paper must be disclosed as in `paper_v3.md`.
