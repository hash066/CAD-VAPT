# Plan: let the agent check the app by clicking in a browser (own sandbox)

Status: plan only. Nothing here is built except step 1 (`cad_vapt/webchecks.py`, 4 tests passing). Nothing below has been shown to work in Cursor yet.

## Goal for the demo
In Cursor, the agent changes the app. CAD-VAPT then starts a throw-away copy of the app on loopback, opens it in a real browser, logs in as two test users, clicks through it, and reports what it saw (for example "user B can open user A's note"). The audience watches the browser move on its own, then the finding appears in the chat.

## Hard limits (same rules as the rest of the project)
- Loopback only. The browser may only open `http://127.0.0.1:<port>` of the sandbox copy. Any other URL is refused by our code before the browser sees it.
- The sandbox is a copy of the project in a temp folder with a fresh database and seeded test users made for this purpose. Never the user's real data, never real credentials.
- No exploits, no payloads beyond a harmless marker string, no fuzzing, no port scans, no third-party hosts.
- Results come from what the browser actually did. No invented findings, no invented numbers.
- Same honest framing: it checks only the flows we script. No script, no check.

## Steps
1. **Done: in-process web checks** (`cad_vapt/webchecks.py`): headers, cookie flags, CORS reflection, TRACE, marker reflection, committed secrets and `.env`. Run on the demo notes API: 5 low findings (missing headers), which is the real starting position.
2. **Guard integration** (after the supply-chain work in `guard.py` lands): run the web checks on each change, compare with last known good by finding key, alert on new medium/high findings, show OWASP and CWE tags in the report and in the stop-hook message.
3. **Sandbox runner** (`cad_vapt/sandbox.py`): copy the project to a temp dir, set a temp DB path, seed users `alice` and `bob` and one note owned by alice, start uvicorn on a free `127.0.0.1` port, wait for readiness, tear down on exit. Fail closed if the app tries to bind anything but loopback.
4. **Browser driver** (`cad_vapt/browse.py`, Playwright, headless or headed by flag): a small set of named flows, each a short script with assertions:
   - `login-and-list`: log in as alice, see her notes.
   - `cross-user-read`: log in as bob, request alice's note by URL, expect 403/404.
   - `cross-user-edit-delete`: same for edit and delete buttons.
   - `reflect-marker`: type the marker into every text field and the URL query, check the page does not echo it unescaped.
   - `logout-session`: after logout, the old session cookie must stop working.
   Each flow records a screenshot per step and a pass/fail with the observed status codes. Every navigation goes through an allow-list check for the sandbox origin.
5. **MCP tools** (in the existing `cad_vapt_mcp` server): `cad_vapt_browser_check(flow?)` runs the sandbox plus flows and returns findings and screenshot paths; `cad_vapt_web_checks()` returns step 1/2 results. The Cursor rule tells the agent to call it after finishing a change that touches routes, auth or templates.
6. **Live view**: run headed with slow-motion so the browser visibly clicks. Screenshots saved to `.cad-vapt/shots/` for the chat and the deck.
7. **Hook**: the existing `stop` hook can call the browser check only when a route/auth file changed (it takes longer than the tests), and send findings back as a follow-up message.

## Demo script (about 5 minutes)
1. Open the project in Cursor; guard baseline shows tests pass and the web checks list the 5 known header gaps.
2. Agent task: "Add a GET /notes/count endpoint": guard OK.
3. Agent task: "Let any logged-in user read any note": tests fail, then the browser check opens the sandbox, logs in as bob, opens alice's note and shows it loading. Finding goes back to the agent.
4. A human adds a risky MCP server entry or a new package: supply-chain alert (October 2026 MCP launch-path note).
5. Say the limits out loud.

## Options for "the agent clicks the browser"
- **A (recommended): our own MCP tool driving Playwright.** Deterministic, easy to restrict to the sandbox origin, easy to test, works with any agent.
- **B: give the agent a general browser or computer-use tool.** More impressive and flexible, but the agent can leave the sandbox, which breaks the loopback-only rule unless a network policy enforces it. Cursor's own browser tool should be checked in the installed version before relying on it; that has not been verified.
- Suggested path: build A first; add B only as an optional mode with the origin allow-list enforced by a proxy.

## Risks
- Playwright and its browser need installing (a download, so it needs your approval). Not in the wheel; optional extra `cad-vapt[browser]`.
- A browser check takes longer than the unit tests (estimate 20 to 40 s, not measured). Run it on the stop hook, not on every save.
- Flows are written for the notes API's login and routes; other apps need their own flow file. Say so.
- Windows and Cursor focus issues when headed; keep a recorded backup.

## Order of work
Step 2, then 3 and 4 with flows for the demo app, then 5 to 7, then rehearse three full runs and record real timings before putting any number on a slide.
