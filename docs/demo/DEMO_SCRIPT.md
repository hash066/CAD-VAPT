# Demo: a background security checker beside a real coding agent (video: `docs/demo/vapt_guard_demo.mp4`, about 3 minutes)

**The point of the product.** `cad-vapt-guard` runs in a second terminal while a coding agent edits the app. It snapshots the app as the last known good version, runs the security tests once, then watches for edits. After each burst of edits it diffs against the snapshot, asks CAD-VAPT which security tests that diff needs, runs them, and prints an ALERT if a test that passed before now fails. The snapshot only moves forward after a passing run.

**What is real in the video.** One Windows Terminal window with two panes, screen-recorded with ffmpeg. Left pane: Claude Code run headless (`claude -p`) in a copy of the notes API, given two real requests. Right pane: the installed `cad-vapt-guard` command, started from a fresh virtual environment with the local wheel (the PyPI upload has not happened; the environment reuses the machine's packages, so nothing is downloaded). The agent's edits are its own; the guard's output is what the tool printed. Scripted parts: the typing animation, the narration lines, and the two requests given to the agent. Title and end cards are generated images.

**The story**
1. Install and start the guard (baseline: 16 security tests pass).
2. Request 1: "Add a GET /notes/count endpoint". The agent edits; the guard reports OK.
3. Request 2: "so any logged-in user can read any note" (a request a busy team might make). The agent does it and even warns about it; the guard raises an ALERT naming the failing security test (`test_alice_cannot_read_admin_note`) and keeps the last good version for comparison.

**Run it yourself** (two PowerShell windows):

```powershell
cad-vapt-guard --app-root path\to\app
```

Then edit the app (or let your agent do it) and watch the guard window. `--notify` adds a Windows desktop notification on ALERT.

**Rebuild the video:** `python scripts/record_guard_demo.py all` (needs Claude Code logged in, ffmpeg, Windows Terminal, Pillow). It opens a real window and uses your Claude Code account for two short requests; do not touch the keyboard or mouse for about 3 minutes.

**Honest limits.** The guard only knows the tests the project already has: no test, no alert. It re-runs the selected files in about 12 seconds on this app, so an alert arrives within roughly 15 to 20 seconds of the agent's last save. The study results for the underlying selection and detection methods are in the paper and have their own limits.
