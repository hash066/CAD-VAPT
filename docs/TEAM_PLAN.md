# CAD-VAPT product plan (agent-executable)

**Audience:** Harshita, Nithin, Rayyan, and any coding agent they spawn.  
**Mode:** shipping a **product**, not a paper. Ignore `paper/`, `labeling/`, `agents/trajectories/`, A4 freeze, κ, IEEE.

**Contract:** one engine, one JSON TestPlan (`schema_version` `1.0.0`), three clients.

| Person | Owns leftover work | Parallel with |
|--------|--------------------|---------------|
| **Nithin** | GitHub Action + PR workflow + CI docs | Does **not** edit CLI argparse or dashboard or MCP |
| **Harshita** | CLI UX (help, exit codes, `--quiet`, CLI tests, Express README) **and** local dashboard | Does **not** edit `.github/` or `mcp/` |
| **Rayyan** | MCP server from zero | Does **not** edit `.github/` or `dashboard/` or CLI flags |

They can run **at the same time**. Shared freeze: `cad_vapt/api.py` public functions and TestPlan schema. If you need a new flag the Action must pass, open a chat message; do not silently rename `--out` / `--validate` / `--run`.

**Status 2026-10-27** (`master` `3671745`): Nithin GH1–GH6 is on GitHub (PRs #3–#6). Harshita CLI + dashboard and Rayyan MCP are **not** started. Product leftover ≈ **two-thirds** (CI track done; two of three clients still missing).

Repo root: `D:\Leave\EL\VAPT`. Python 3.11+. `$env:PYTHONPATH = "D:\Leave\EL\VAPT"` on Windows.

```powershell
cd D:\Leave\EL\VAPT
pip install -e .
python -m pytest tests\cad_vapt -q
```

---

## 0. What is already in the repo (do not rebuild)

### Engine (done — call it, do not copy-paste selector internals)

| Path | What it does |
|------|----------------|
| `cad_vapt/api.py` | `select_from_git`, `select_from_dirs`, `validate_testplan`, `run_selected`, `load_schema` |
| `cad_vapt/__init__.py` | Public exports, `__version__ = "0.2.0"` |
| `cad_vapt/__main__.py` | `python -m cad_vapt` → `pipeline.select.main` |
| `pipeline/select.py` | Actual argparse CLI: `--strategy` (required), `--repo`, `--parent`/`--child` **or** `--parent-dir`/`--child-dir`, `--app-root`, `--out`, `--history`, `--validate`, `--run` |
| `pipeline/selector.py` | Strategies including `b1`,`b2`,`b3`,`cad_a`–`cad_d`,`b5`,`b6`. **Product default for new UIs: `cad_d`.** |
| `pipeline/schemas.py` | `TestPlan` Pydantic model |
| `docs/schema/cad-vapt-testplan.v1.schema.json` | JSON Schema (also bundled under `cad_vapt/data/`) |
| `pipeline/app_model.py` | Route parse: FastAPI AST, Flask/Django/Express/Gin/Spring regex |
| `pipeline/test_discovery.py` | Finds pytest / jest-style tests |
| `pipeline/change_extractor.py` | Git SHA or two directories → changeset |

`run_selected` only executes **pytest files that exist on disk**. Jest/Go/Java tests are listed on the plan and skipped at run time.

### CI (done enough to extend, not rewrite)

| Path | What it does |
|------|----------------|
| `.github/actions/cad-vapt/action.yml` | Composite action: pip install -e, `python -m cad_vapt --strategy --repo . --parent --child --app-root --validate --out cad-vapt-testplan.json` optional `--run` |
| `.github/workflows/cad-vapt.yml` | On `pull_request`, checkout `fetch-depth: 0`, run action with `cad_d` and `app-root` `apps/a1-notes-api`, upload artifact `cad-vapt-testplan.json` |

Action `strategy` input description still lists only `b1|b2|b3|cad_a|cad_b|cad_c|cad_d` (missing `b5`,`b6`). Default `run: "true"` always runs pytest on the selected files.

### Demo apps (done)

| Path | Notes |
|------|--------|
| `apps/a1-notes-api/` | FastAPI notes API + `tests/property/` |
| `apps/a2-tasks-api/`, `apps/a3-docs-api/`, `apps/a4-heldout-api/` | Extra local apps; **product demos use A1 + Express** |
| `examples/express-notes/index.js` | Tiny Express app |
| `examples/express-notes/authz.test.js` | Jest-style file; **no README, no package.json** |

### Docs / package (done)

`docs/INTEGRATION.md`, `docs/PYPI.md`, `docs/COMPANY.md`, `pyproject.toml` (`cad-vapt` script → `pipeline.select:main`), `dist/` wheel 0.2.0 locally. **PyPI upload not done** (needs human token).

### Tests that already exist

`tests/cad_vapt/test_api.py` — schema, `select_from_dirs`, Express routes in `parse_tree`.  
`tests/pipeline/` — selector/experiment (engine). Agents may run them; do not break them.

### Does **not** exist (this is the leftover product)

- `dashboard/` — no web UI  
- `mcp/` or `cad_vapt_mcp` — no MCP server  
- CLI `--quiet`, structured exit codes, `tests/cad_vapt/test_cli.py`  
- `examples/express-notes/README.md`  
- Action: `b5`/`b6` in the input blurb; `run` default arguably too aggressive; no `if-no-files-found` on artifact; no `continue-on-error` docs  
- Cursor `mcp.json` snippet  

**Do not** start overnight agent batches, ingest, or labelling. **Do not** point tools at third-party hosts.

---

## 1. Frozen API (all agents)

```python
from cad_vapt import select_from_git, select_from_dirs, run_selected, validate_testplan, SCHEMA_VERSION

plan = select_from_dirs(parent_dir, child_dir, strategy="cad_d")
validate_testplan(plan.model_dump())
# select_from_git(repo, parent_sha, child_sha, strategy="cad_d", app_root=app_root)
```

CLI flags that **must keep working** (Action depends on them):

`--strategy --repo --parent --child --app-root --validate --out --run`

`--parent-dir` / `--child-dir` must keep working (dashboard + Express demo).

Additive flags (`--quiet`) are allowed. Renames are not.

---

## 2. Nithin — GitHub Action + workflow (only leftover CI)

**Do not implement MCP or dashboard. Do not rewrite `pipeline/selector.py`.**

### Files you may edit

- `.github/actions/cad-vapt/action.yml`
- `.github/workflows/cad-vapt.yml`
- `.github/workflows/pypi.yml` only if you are documenting publish (do not upload)
- `docs/INTEGRATION.md` — **CI / Action section only**
- Optional: `.github/actions/cad-vapt/README.md` (create)

### Files you must not edit

`pipeline/select.py` argparse, `dashboard/`, `mcp/`, `cad_vapt/cli.py` (if Harshita adds it).

### Leftover tasks (do these)

| ID | Task | Exact behavior | Acceptance |
|----|------|----------------|------------|
| GH1 | Document strategies | Action `strategy` input description includes `b5` and `b6` as optional. Default stays `cad_d`. | `action.yml` text |
| GH2 | `run` default | Change Action input `run` **default to `"false"`** so a PR does not fail the whole job because selected pytest failed. Workflow can still set `run: "true"` explicitly if you want a second job. Prefer: job `select` writes JSON always; optional job `run-selected` with `if:` and `continue-on-error: true`. | PR still goes green when TestPlan writes and pytest is red |
| GH3 | Artifact | Keep `upload-artifact`. Add `if-no-files-found: error` so a silent miss is obvious. | Workflow YAML |
| GH4 | Missing SHAs | If `pull_request` SHAs empty (workflow_dispatch), fail with a clear `::error::` message, not a Python traceback as the only output. | Comment in action.yml |
| GH5 | App-root | Keep default `apps/a1-notes-api` for **this** repo. In Action README, show a consumer repo using `app-root: "."`. | README example |
| GH6 | INTEGRATION.md | Add a copy-paste block: checkout `fetch-depth: 0` is **required**. Show `uses: ./` vs later marketplace pin as a comment. | Docs |
| GH7 | Do not break CLI | After your YAML change, dry-run locally: `python -m cad_vapt --strategy cad_d --parent-dir apps/a1-notes-api --child-dir apps/a1-notes-api --app-root apps/a1-notes-api --validate --out $env:TEMP\plan.json` | File exists, `schema_version` 1.0.0 |

Agent prompt for Nithin (paste as-is):

> You are implementing leftover **GitHub Action / workflow** work only in `D:\Leave\EL\VAPT`. Read `docs/TEAM_PLAN.md` section 2. Edit only `.github/actions/cad-vapt/`, `.github/workflows/cad-vapt.yml`, Action README, and the CI section of `docs/INTEGRATION.md`. Do not create dashboard or MCP. Do not change CLI flag names. Default Action `run` to false; always upload `cad-vapt-testplan.json`. fetch-depth 0 stays.

---

## 3. Harshita — leftover CLI UX + dashboard (two tracks, both hers)

CLI and dashboard are independent folders after a thin CLI layer exists. She can implement CLI tests first, then dashboard, or two agents in sequence under her name. **Not** parallel with Nithin on the same files.

### 3a. CLI leftover (no GitHub YAML)

**Today:** CLI works but `--strategy` is required (bad UX), help text is research-flavored (`pipeline.select`), no `--quiet`, argparse errors dump usage only, no `tests/cad_vapt/test_cli.py`, Express example has no README.

**Files you may edit**

- `pipeline/select.py` (help, defaults, exit codes, `--quiet` only — keep existing flags)
- **Preferred:** add `cad_vapt/cli.py`, point `cad_vapt/__main__.py` and `pyproject.toml` `[project.scripts] cad-vapt` at `cad_vapt.cli:main`, and make `cad_vapt.cli.main` call into current logic (refactor import from `pipeline.select` or move `main` carefully). If you move `main`, **keep** `python -m pipeline.select` working (re-export) because docs mention it.
- `tests/cad_vapt/test_cli.py` (create)
- `examples/express-notes/README.md` (create)
- Optional tiny `examples/express-notes/package.json` only if needed to explain Jest; do not add a full Node app

**Do not edit** `.github/`, `mcp/`.

| ID | Task | Exact behavior | Acceptance |
|----|------|----------------|------------|
| CL1 | Default strategy | If `--strategy` omitted, default **`cad_d`**. Action always passes `--strategy` so it stays compatible. | `python -m cad_vapt --parent-dir apps/a1-notes-api --child-dir apps/a1-notes-api --out plan.json` works |
| CL2 | Help | First lines: product sentence (“select which security tests to run on a code change”). List `--parent/--child` vs `--parent-dir/--child-dir`. | `--help` readable |
| CL3 | `--quiet` | With `--out FILE --quiet`, stdout is empty or a one-line path; JSON only in FILE. Action does not need `--quiet`. | Test |
| CL4 | Exit codes | `2` = bad args (missing parent and dirs). `3` = `--validate` failed. `0` = wrote plan. `--run` still exits with pytest rc if run failed (existing). | `test_cli.py` |
| CL5 | Express README | How to: `cad-vapt --strategy cad_d --parent-dir examples/express-notes --child-dir examples/express-notes --out plan.json`. Say JS tests are **listed**, not executed by `--run`. | File exists |
| CL6 | Tests | `python -m pytest tests/cad_vapt/test_cli.py tests/cad_vapt/test_api.py -q` green | Must not break Action flags |

Agent prompt for Harshita CLI:

> Implement leftover **CLI UX** in `D:\Leave\EL\VAPT` per `docs/TEAM_PLAN.md` §3a. Default `--strategy cad_d`. Add `--quiet`. Exit code 2 bad args, 3 validate fail. Tests in `tests/cad_vapt/test_cli.py`. README for `examples/express-notes`. Do not touch `.github/` or create MCP. Keep `--out --validate --run --parent --child --repo --app-root`.

### 3b. Dashboard leftover (does not exist — build it)

**Create** `dashboard/` calling **only** `cad_vapt` imports.

Suggested layout:

```
dashboard/
  app.py          # FastAPI
  static/index.html
  README.md
  data/           # gitignored saved plans
```

Add `dashboard/data/` to `.gitignore`.

| ID | Task | Exact behavior | Acceptance |
|----|------|----------------|------------|
| UI1 | Server | `uvicorn dashboard.app:app --port 8765`. GET `/` serves UI. | Browser loads |
| UI2 | POST `/api/select-dirs` | JSON `{parent_dir, child_dir, strategy?}` → TestPlan. Default strategy `cad_d`. | Same `property_tests` as CLI on A1 dirs |
| UI3 | POST `/api/select-git` | JSON `{repo, parent, child, app_root?, strategy?}` → TestPlan | Same as `select_from_git` |
| UI4 | UI | Form: two modes (dirs / git). Table of `property_tests` and routes. Button download JSON. | Screenshot-ready |
| UI5 | Safety | Reject paths that are URLs (`http://`). Resolve paths; do not fetch network targets. | Test or explicit 400 |
| UI6 | README | Install, port, click path using `apps/a1-notes-api` as both parent and child (smoke). | Non-author can run |

Do **not** apply IDOR patches to live `apps/a1-notes-api` without restoring v0. Smoke with identical parent_dir and child_dir is enough.

Agent prompt for Harshita dashboard (second agent, after or instead of waiting on CLI — can start immediately because it imports `cad_vapt.api` not the CLI):

> Create `dashboard/` in `D:\Leave\EL\VAPT` per `docs/TEAM_PLAN.md` §3b. FastAPI on port 8765. Endpoints select-dirs and select-git wrapping `cad_vapt.select_from_dirs` / `select_from_git`. Default cad_d. No MCP, no `.github` edits. Local paths only.

Dashboard **does not wait** on CLI UX. Parallel: Harshita-agent-A CLI, Harshita-agent-B dashboard, **or** one agent doing CLI first then UI.

---

## 4. Rayyan — MCP leftover (does not exist — build it)

**Create** `mcp/cad_vapt_mcp/`. Stdio MCP server. Wrap `cad_vapt` only.

### Files you may create/edit

- `mcp/cad_vapt_mcp/__init__.py`, `__main__.py`, `server.py`
- `mcp/README.md`
- `tests/mcp/test_server_unit.py` (pure functions; don’t require a live Cursor)
- `pyproject.toml` optional extra `[project.optional-dependencies] mcp = ["mcp"]` **or** `mcp/requirements.txt` if you do not want to touch pyproject — prefer `mcp/requirements.txt` to avoid colliding with Nithin/Harshita. **Do not fight over pyproject scripts.**

### Tools (names frozen)

| Tool | Arguments | Implementation |
|------|-----------|----------------|
| `cad_vapt_select_git` | `repo: str`, `parent: str`, `child: str`, `app_root: str = ""`, `strategy: str = "cad_d"` | `select_from_git` |
| `cad_vapt_select_dirs` | `parent_dir`, `child_dir`, `strategy="cad_d"` | `select_from_dirs` |
| `cad_vapt_validate` | `plan: object` | `validate_testplan`; return `{ok, error?}` |
| `cad_vapt_run_selected` | `plan: object`, `cwd: str` | `run_selected`; cwd must be under `repo` or workspace root |

| ID | Task | Acceptance |
|----|------|------------|
| M1 | `python -m cad_vapt_mcp` starts stdio (does not crash on import) | Import server |
| M2 | README Cursor snippet with `PYTHONPATH` to repo root | Copy-paste |
| M3 | Refuse `cwd` or dirs outside workspace (resolve + prefix check) | Unit test |
| M4 | Tool result includes `schema_version` | Unit test on select_dirs with tmp dirs like `test_api.py` |
| M5 | Do not implement HTTP dashboard | No `dashboard/` files |

Agent prompt for Rayyan:

> Create an MCP stdio server at `mcp/cad_vapt_mcp` in `D:\Leave\EL\VAPT` per `docs/TEAM_PLAN.md` §4. Four tools wrapping `cad_vapt` select_from_git, select_from_dirs, validate_testplan, run_selected. Default strategy cad_d. Local paths only. README with Cursor mcp.json. Tests under `tests/mcp/`. Do not edit `.github/` or `dashboard/` or CLI flags.

---

## 5. Parallelism map (no file collisions)

```
Nithin     → .github/**  + INTEGRATION.md (CI section)
Harshita   → pipeline/select.py OR cad_vapt/cli.py + tests/cad_vapt/test_cli.py
             + examples/express-notes/README.md
             + dashboard/**
Rayyan     → mcp/** + tests/mcp/** + mcp/README.md
Everyone   → may RUN pytest; only owner COMMITS their glob
```

If two agents need `pyproject.toml`, only **Harshita** may change `[project.scripts]`. Rayyan uses `mcp/requirements.txt`. Nithin does not touch pyproject.

---

## 6. Definition of done (product leftover)

- [x] Nithin: Action `run` default false; artifact always; INTEGRATION CI notes; strategies listed  
- [x] Harshita: CLI default `cad_d`, `--quiet`, exit 2/3, CLI tests, Express README  
- [x] Harshita: dashboard on :8765, same tests as CLI on A1 dirs  
- [x] Rayyan: four MCP tools + README + path safety test  
- [x] `python -m pytest tests/cad_vapt tests/mcp tests/dashboard -q` (15 passed 2026-10-27; mcp extra installed)

## 8. Finish sequence (after 2026-10-27 pull)

Nithin’s Action work does **not** block the rest. Do CLI, dashboard, and MCP in any order on disjoint files; then one verify pass.

| Wave | Who / owner files | What “done” looks like | Est. |
|------|-------------------|------------------------|------|
| **A** | Harshita — `pipeline/select.py` (or `cad_vapt/cli.py` + re-export), `tests/cad_vapt/test_cli.py`, `examples/express-notes/README.md`, `pyproject.toml` scripts only if moving `main` | CL1–CL6: omit `--strategy` → `cad_d`; `--quiet` writes JSON only to `--out`; exit `2` missing refs, `3` validate fail; `python -m pipeline.select` still works | ~half day |
| **B** | Harshita — `dashboard/**` only; `.gitignore` `dashboard/data/` | UI1–UI6: FastAPI `8765`, POST select-dirs / select-git wrapping `cad_vapt.api`, table + download JSON, reject `http://` paths | ~half–1 day |
| **C** | Rayyan — `mcp/cad_vapt_mcp/**`, `mcp/README.md`, `mcp/requirements.txt`, `tests/mcp/` | M1–M5: four frozen tool names, workspace path prefix check, Cursor `mcp.json` snippet | ~half–1 day |
| **D** | Anyone — no feature edits | `python -m pytest tests/cad_vapt tests/mcp -q`; GH7 dry-run: `python -m cad_vapt --parent-dir apps/a1-notes-api --child-dir apps/a1-notes-api --app-root apps/a1-notes-api --validate --out plan.json`; demo script §7 | ~1 hour |

Still **human**, not this leftover: PyPI token, names/ORCID, dual labellers, IEEE. Do not start batches or labelling.

Optional polish (not blocking demo): tidy Action `strategy` description string (`cad_d\| b5(optional)` spacing).

## 7. Demo script (when leftover is done)

1. Nithin: point at a PR artifact `cad-vapt-testplan.json`  
2. Harshita: `cad-vapt --parent-dir apps/a1-notes-api --child-dir apps/a1-notes-api --quiet --out plan.json` then dashboard table  
3. Rayyan: Cursor tool `cad_vapt_select_dirs` on the same two dirs  

Line to say: “We pick which of our security tests to run. We do not scan the internet.”
