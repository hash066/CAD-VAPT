# Bring your tests (one page)

CAD-VAPT does not pentest your product. On a parent→child diff it writes a **TestPlan** (`schema_version` `1.0.0`): which property tests and routes to run. You already own the tests. Same JSON whether the child commit came from a human, Claude Code, or a Nebius/Qwen one-shot — see `docs/COMPANY.md`.

## Install

```bash
pip install -e .
# or from a clone: PYTHONPATH=. python -m cad_vapt --help
```

Schema: `docs/schema/cad-vapt-testplan.v1.schema.json`. Additive fields stay on `1.0.0`. Removing or renaming a field requires `1.1.0` / `2.0.0`.

## Map tests (pytest, Jest, Go, JUnit)

Put security checks where the selector can see them:

| Stack | Discovery |
|---|---|
| Python | `tests/property/test_*.py` (preferred) or any `tests/test_*.py` |
| JS/TS | `*.test.js`, `*.spec.ts` |
| Go | `*_test.go` |
| Java | `*Test*.java` |

Name files after the risk (`test_idor.py`, `authz.spec.ts`). Route parsers cover FastAPI (AST), Flask `@app.route`, Django `urls.py`, Express `app.get`, Gin `.GET("`, Spring `@GetMapping`. They are regex/AST extractors, not compilers.

## Select on a PR

```bash
python -m cad_vapt \
  --strategy cad_d \
  --repo . \
  --parent "$BASE_SHA" \
  --child "$HEAD_SHA" \
  --app-root . \
  --out cad-vapt-testplan.json
```

`--strategy cad_d` is the product default (history-aware). `b1` is full suite. `cad_a` is file-import only and **misses** IDOR tests that do not import changed files.

Python SDK:

```python
from cad_vapt import select_from_git, select_from_dirs, run_selected, validate_testplan

plan = select_from_git(".", parent_sha, child_sha, strategy="cad_d", app_root=".")
assert plan.schema_version == "1.0.0"
validate_testplan(plan.model_dump())
run_selected(plan, cwd=".")
```

CLI: add `--validate` and `--run` to write the plan then execute selected pytest files.

## Retest (prompt the VAPT tools)

The TestPlan is the prompt. `--retest` runs **your** pytest files, then tries Semgrep / OSV / ZAP / nmap on **127.0.0.1 only**. Missing binaries are skipped (not faked). Nessus is never started; CAD-VAPT writes `nessus_retest.json` for you to import into an authorized lab scan.

```bash
python -m cad_vapt --strategy b1 --parent-dir apps/a1-notes-api --child-dir apps/a1-notes-api \
  --validate --out cad-vapt-testplan.json --retest --retest-out data/runs/retest \
  --base-url http://127.0.0.1:8000
```

Already have a plan?

```bash
python -m cad_vapt --plan cad-vapt-testplan.json --retest --app-root apps/a1-notes-api
```

Start the notes API on port 8000 before ZAP. Dashboard: **Retest with tools**. MCP tool: `cad_vapt_retest`.

## Visual demo (one terminal per tool + desktop popup)

Cursor agent: call MCP `cad_vapt_visual_retest` with `cwd` = `apps/a1-notes-api`. Or:

```powershell
$env:PYTHONPATH = "D:\Leave\EL\VAPT"
python -m cad_vapt --strategy b1 --parent-dir apps/a1-notes-api --child-dir apps/a1-notes-api --retest --visual
```

Watch Cursor saves (opens terminals + popup + dashboard log when you edit the app):

```powershell
python -m cad_vapt.watch --app-root apps/a1-notes-api --strategy b1
```

Keep the dashboard open on http://127.0.0.1:8765 — **Last retest** refreshes every 3 seconds.

Copy-paste CI: use the composite action `.github/actions/cad-vapt` (this repo’s workflow already does). Tiny Express example: `examples/express-notes/`.

### Copy-paste GitHub Actions workflow

Save as `.github/workflows/cad-vapt.yml` in your repo:

```yaml
name: CAD-VAPT select

on:
  pull_request:
    types: [opened, synchronize, reopened]

jobs:
  select:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: read
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0   # REQUIRED: without full history the parent commit is missing

      - name: CAD-VAPT TestPlan
        # While the action folder lives in your repo (as here):
        uses: ./.github/actions/cad-vapt
        # Later, once published to the marketplace (placeholder name, not final):
        # uses: your-org/cad-vapt@v1
        with:
          strategy: cad_d
          app-root: "."

      - uses: actions/upload-artifact@v4
        with:
          name: cad-vapt-testplan
          path: cad-vapt-testplan.json
          if-no-files-found: error
```

The Action writes `cad-vapt-testplan.json`. It does not run the selected tests unless you set `run: "true"`.



## Company fit

Emit TestPlan in CI → run **your** tests / Semgrep paths / ZAP URL allow-list from the JSON. Do not point this harness at third-party hosts. Rotate any API keys that ever appeared in chat; they must not live in git.

## Background guard for coding agents

Run this in a second terminal while a coding agent (or you) edits the app:

```powershell
cad-vapt-guard --app-root path\to\app
```

It snapshots the app as the last known good version, runs the security tests once, then watches the source files. When edits settle it diffs against the snapshot, asks CAD-VAPT which security tests that diff needs (`--strategy cad_d` by default), runs them, and prints an ALERT if a test that passed before now fails. The snapshot only moves forward after a passing run. `--notify` adds a Windows desktop notification. It is local only and only as good as the tests the project already has: no test means no alert.
