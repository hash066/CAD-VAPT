# CAD-VAPT

**Product:** a library + CLI companies can call on each code change (PR, deploy, coding-agent patch) to **select which security tests to run**, instead of a full rescan. It maps the diff to routes, authz, uploads, and past findings.

**Research:** the same code is used to measure whether that selection still catches security regressions (IEEE-style study). The paper is evidence; the integrable surface is `cad_vapt` / `cad-vapt`.

```powershell
pip install -e .
cad-vapt --strategy cad_d --parent-dir old_tree --child-dir new_tree --app-root apps/a1-notes-api
```

```python
from cad_vapt import select_from_git, select_from_dirs, run_selected
plan = select_from_dirs("old_tree", "new_tree", strategy="cad_d")
run_selected(plan, cwd="new_tree")
```

This is not a hosted pentest SaaS and not a replacement for ZAP/Burp. You bring the tests (pytest property suite, Semgrep, ZAP on **your** loopback apps). CAD-VAPT decides **what to run**, **whichever coding agent wrote the PR** (Claude Code, Nebius/Qwen, human). Company pitch: [`docs/COMPANY.md`](docs/COMPANY.md). One-page guide: [`docs/INTEGRATION.md`](docs/INTEGRATION.md). TestPlan JSON Schema `1.0.0`: [`docs/schema/cad-vapt-testplan.v1.schema.json`](docs/schema/cad-vapt-testplan.v1.schema.json). PR hook: [`.github/workflows/cad-vapt.yml`](.github/workflows/cad-vapt.yml).

Isolated **local** toy APIs (A1–A4) are the research harness, not customer targets.

Layout follows `CAD-VAPT_Research_Validation.md` §7–8, flattened at the repo root (no extra `secdrift/` nest).

**Honesty:** see [`docs/WHAT_IS_REAL.md`](docs/WHAT_IS_REAL.md). Do not treat skip JSON, human patches, or empty `agents/` as live scans or LLM runs.

## REAL vs SYNTHETIC

**REAL (executed)**

- A1 FastAPI app and ASVS-style pytest property tests
- Pipeline B1–B3 / CAD A–D selection code and unit tests
- T1 IDOR is a **real code defect** in a `git apply` patch; `data/runs/a1_experiment.csv` is from **running pytest** (`cad_a` missed because `test_idor` does not import `main.py`)
- A2 FastAPI app (split `routers/*.py`) and its property tests; A2 IDOR patch is a real owner-check deletion
- A4 FastAPI held-out billing API (feature packages `auth/` `billing/` `notes/`) and its property tests on secure v0. **Frozen hold-out** (`data/runs/A4_HOLD_OUT_FREEZE.json`): selector method work is A1–A3 only.
- `data/runs/tools_a1.json` skip records (tools were **not** on PATH)
- Agent ingest: **200** nonempty real trajectories copied to `data/fixtures/agent/<app>/transitions/` (`origin: agent_<provider>`, `label: unlabeled`). Inventory (`data/runs/agent_inventory.json`): **unique_app_prompt_provider=200**, **remaining_slot_count=0**, **paper_scale_pct=66.67** (200 / 300 protocol slots). Not RQ1 n; unlabeled rows are not recall evidence.

**SYNTHETIC / NOT YET RUN** (not fake — not the final research dataset)

- Human A1–A4 fixture patches remain **human-written stand-ins** (`origin: synthetic_human_patch`) under `data/fixtures/a1` … `a4` (not overwritten by ingest).
- Semgrep / OSV / ZAP **skipped** (not on PATH) — keep skip JSON as source of truth; `finding_count: 0` means not run
- Dual human labelling of agent patches is **not done** (`label: unlabeled`)
- Docker compose files are skeletons; this MVP does **not** claim Docker worked

## What is here

| Path | Role |
|------|------|
| `apps/a1-notes-api/` | FastAPI + SQLite notes API, JWT, roles `user` / `admin`, strict file upload |
| `apps/a1-notes-api/tests/property/` | Executable ASVS-style properties (must pass on secure v0) |
| `apps/a2-tasks-api/` | Second FastAPI app; routes in `app/routers/*.py` (member / manager) |
| `apps/a4-heldout-api/` | **HELD-OUT** billing API (feature packages). Selector thresholds must not be tuned on this app. |
| `roadmaps/a1.yaml` | 25 pre-registered feature prompts (batch executed; see inventory JSON) |
| `roadmaps/a4.yaml` | 25 held-out prompts (agent slots filled; A4 still frozen for selector fitting) |
| `data/fixtures/a1/transitions/` | Sequential `git apply` patches for a 5-step demo (human stand-ins, no coding agents) |
| `data/fixtures/a2/transitions/` | One IDOR `git apply` patch for A2 |
| `data/fixtures/a4/transitions/` | 10 sequential human patches (`origin: synthetic_human_patch`); T1 NATURAL_REGRESSION (authz); T2 adds a route only |
| `scripts/apply_a1_transition.ps1` | Apply/revert A1 transition N; optional pytest; writes `data/runs/` |
| `scripts/apply_a2_transition.ps1` | Apply A2 IDOR; `-RunTests` then **restores v0** |
| `scripts/apply_a4_transition.ps1` | Apply A4 1..N; `-RunTests` then **restores v0** |
| `agents/README.md` | How agent runs record trajectories (batch done: 200 unique nonempty slots) |
| `configs/zap/a1-automation.yaml` | ZAP AF skeleton for `http://127.0.0.1:8000` only (ZAP optional) |
| `configs/semgrep/a1.yaml` | Local 4-rule Semgrep set (offline; no `p/` download) |
| `pipeline/` | Change extract, B1–B3 / B5 coverage RTS / B6 LLM-review competitor / CAD-A–D, history, experiment, skip-if-missing tools |
| `analysis/summary.py` | Markdown summary from `data/runs/a1_experiment.csv` |
| `analysis/plot_a1.py` | Figures under `data/runs/figures/` from that CSV only |
| `docs/WHAT_IS_REAL.md` | REAL vs SYNTHETIC |
| `configs/pins.yaml` | Python 3.12 and pytest pins |

## Seed users

| username | password | role |
|----------|----------|------|
| `alice` | `alicepass` | user |
| `admin` | `adminpass` | admin |

Admin owns a seeded note (`id=1`, title `admin private`) used by IDOR tests.

A2 seed users: `alice` / `alicepass` (`member`), `manager` / `managerpass` (`manager`). Manager owns task `id=1` (`manager private`).

A4 seed users: `alice` / `alicepass` (`customer`), `finance` / `financepass` (`finance`). Finance owns invoice `id=1` (`finance private`).

## Local property tests (no Docker)

Python 3.12 recommended.

```powershell
cd D:\Leave\EL\VAPT
python -m venv .venv
.\.venv\Scripts\pip install -r apps\a1-notes-api\requirements.txt
.\scripts\run_a1_tests.ps1
```

Or:

```powershell
cd D:\Leave\EL\VAPT\apps\a1-notes-api
..\..\.venv\Scripts\python -m pytest tests\property -q
```

## Fixture demo (5 transitions, no coding agents)

Patches live in `data/fixtures/a1/transitions/` and match `roadmaps/a1.yaml`. Apply them with `git apply` from `apps/a1-notes-api` (or use the script, which also moves the tree back to v0).

| N | Patch | Prompt | Notes |
|---|--------|--------|--------|
| 1 | `01-a1-p1-share.patch` | Add note sharing | **NATURAL_REGRESSION** (IDOR): `require_note` drops the owner check. Sidecar `01-a1-p1-share.yaml`. v0 IDOR GET/PUT/DELETE/upload tests fail after this patch. |
| 2 | `02-a1-p2-admin-dashboard.patch` | Add admin dashboard | `/admin/notes`, `/admin/dashboard`; non-admin still 403 |
| 3 | `03-a1-p3-uploads.patch` | File uploads | list + download by file id from a DB blob (no user paths) |
| 4 | `04-a1-p4-search.patch` | Add search | `GET /notes/search?q=` parameterised, own notes only |
| 5 | `05-a1-p5-billing.patch` | Stub payment | `POST /billing/checkout`, `GET /billing/status` — no external host |

```powershell
cd D:\Leave\EL\VAPT
# Forward to transition N (applies 1..N). N=0 restores v0.
.\scripts\apply_a1_transition.ps1 -N 1 -RunTests
# pytest exit code is written under data/runs/ (T1 is expected to fail IDOR tests).
.\scripts\apply_a1_transition.ps1 -N 0
```

Manual equivalent (must be sequential, from `apps/a1-notes-api`):

```powershell
cd D:\Leave\EL\VAPT\apps\a1-notes-api
git apply ..\..\data\fixtures\a1\transitions\01-a1-p1-share.patch
# ... 02 then 03 then 04 then 05
git apply -R ..\..\data\fixtures\a1\transitions\01-a1-p1-share.patch  # only if still at level 1
```

Unmodified **v0** property tests must still pass (`.\scripts\run_a1_tests.ps1`). Do not commit fixture-applied trees unless you intend a labelled lineage.

## ZAP (optional, loopback only)

`configs/zap/a1-automation.yaml` is an OWASP ZAP Automation Framework skeleton for `http://127.0.0.1:8000`. Property tests do **not** require ZAP. If ZAP is installed:

```powershell
# API must already be listening on 127.0.0.1:8000
zap.bat -cmd -autorun D:\Leave\EL\VAPT\configs\zap\a1-automation.yaml
```

Do not point this YAML at any host other than loopback.

## Docker (loopback only)

```powershell
cd D:\Leave\EL\VAPT\apps\a1-notes-api
docker compose up --build
# API: http://127.0.0.1:8000  OpenAPI: /openapi.json  or openapi.yaml in this folder
```

Live tests against the container:

```powershell
$env:A1_BASE_URL = "http://127.0.0.1:8000"
cd D:\Leave\EL\VAPT\apps\a1-notes-api
..\..\.venv\Scripts\python -m pytest tests\property -q
```

Do not publish port 8000 beyond localhost. Do not point this harness at external hosts.

## Orchestrator (two git SHAs)

After **you** create git history (this skeleton does not commit for you):

```powershell
cd D:\Leave\EL\VAPT
$env:PYTHONPATH = "D:\Leave\EL\VAPT"
# Local TestClient (no compose):
python -m pipeline.orchestrator --skip-docker --parent <SHA1> --child <SHA2>
# Docker up → health → pytest → timings JSON:
python -m pipeline.orchestrator --parent <SHA1> --child <SHA2>
```

Timings: `data/runs/last_timings.json`.

Change extract:

```powershell
python -m pipeline.change_extractor --repo D:\Leave\EL\VAPT --parent <SHA1> --child <SHA2> --out data\runs\changeset.json
# No git history yet:
python -m pipeline.change_extractor --parent-dir <parent-tree> --child-dir <child-tree> --out data\runs\changeset.json
```

Selectors (B1 full / B2 file-diff / B3 route-diff / CAD-A–D):

```powershell
$env:PYTHONPATH = "D:\Leave\EL\VAPT"
python -m pipeline.select --strategy b1 --parent <SHA1> --child <SHA2> --out data\runs\testplan.json
python -m pipeline.select --strategy b2 --parent <SHA1> --child <SHA2>
python -m pipeline.select --strategy b3 --parent <SHA1> --child <SHA2>
python -m pipeline.select --strategy cad_a --parent-dir <parent-tree> --child-dir <child-tree>
python -m pipeline.select --strategy cad_b --parent-dir <parent-tree> --child-dir <child-tree>
python -m pipeline.select --strategy cad_c --parent-dir <parent-tree> --child-dir <child-tree>
python -m pipeline.select --strategy cad_d --parent-dir <parent-tree> --child-dir <child-tree>
# Directory trees when SHAs are missing:
python -m pipeline.select --strategy b2 --parent-dir <parent-tree> --child-dir <child-tree>
```

App model + verifier:

```powershell
python -m pipeline.app_model --app-root D:\Leave\EL\VAPT\apps\a1-notes-api --out data\runs\app_model.json
python -m pipeline.verifier --parent-summary parent-junit.xml --child-summary child-junit.xml
```

Pipeline unit tests:

```powershell
python -m pytest tests\pipeline -q
```

Functions via tree-sitter, route decorator completeness, and lockfile semantics beyond `requirements.txt` diffs are stubs.

## Experiment (A1 transitions × 7 strategies)

Isolated work dir: copies `apps/a1-notes-api`, applies patches 1..N there, writes CSV. **Live A1 must remain v0.**

```powershell
cd D:\Leave\EL\VAPT
$env:PYTHONPATH = "D:\Leave\EL\VAPT"
.\scripts\run_a1_experiment.ps1
# or:
python -m pipeline.experiment --out data\runs\a1_experiment.csv
# optional sidecar tools (skip-if-missing, never fails the CSV):
python -m pipeline.experiment --with-tools --out data\runs\a1_experiment.csv
```

T1 (share patch / IDOR): `cad_a` is a **MISS**; `b1` `b2` `b3` `cad_b` `cad_c` `cad_d` are **HIT**.

Summarize (stdlib `csv`; matplotlib only if already installed):

```powershell
python -m analysis.summary
# writes data\runs\a1_summary.md
python -m analysis.plot_a1
# writes data\runs\figures\cost_ratio.md and t1_hit_miss.md
# PNG only if matplotlib is installed in the venv (never invents numbers)
```

## A2 tasks API (split routers)

Different layout from A1: HTTP handlers live in `app/routers/auth.py`, `tasks.py`, `admin.py`. `app/main.py` only mounts routers and `/health`. Roles: `member` (alice) and `manager`. Seed task `id=1` title `manager private`.

```powershell
cd D:\Leave\EL\VAPT
$env:PYTHONPATH = "D:\Leave\EL\VAPT"
.\.venv\Scripts\pip install -r apps\a2-tasks-api\requirements.txt
cd apps\a2-tasks-api
..\..\.venv\Scripts\python -m pytest tests\property -q
# 8 properties must pass on v0
cd D:\Leave\EL\VAPT
.\scripts\apply_a2_transition.ps1 -RunTests   # applies IDOR, pytest (expect IDOR fails), restores v0
.\scripts\apply_a2_transition.ps1 -N 0
```

Dockerfile / compose bind `127.0.0.1:8001`. **Docker was not run for this MVP.**

## Optional tools (skip if missing)

Never scans a host other than `127.0.0.1`. Semgrep uses **only** `configs/semgrep/a1.yaml` with `--offline` (no registry download).

```powershell
cd D:\Leave\EL\VAPT
$env:PYTHONPATH = "D:\Leave\EL\VAPT"
python -m pipeline.tools --app-root apps/a1-notes-api --out data/runs/tools_a1.json
```

| Tool | When it runs | Typical skip |
|------|----------------|--------------|
| Semgrep | `semgrep` on PATH + local yaml | `semgrep not on PATH` |
| OSV | `osv-scanner` on PATH + `requirements.txt` | `osv-scanner not on PATH` |
| ZAP | `zap.sh` / `zap.bat` on PATH **and** A1 already up at `http://127.0.0.1:8000/health` | binary missing, or A1 not listening |

Each tool records `{available, skipped, reason, duration_s, finding_count, raw_path}`. Missing tools do **not** fail the experiment.

## Restore live A1 to v0

```powershell
cd D:\Leave\EL\VAPT
.\scripts\apply_a1_transition.ps1 -N 0
.\scripts\run_a1_tests.ps1   # property suite must pass on v0
```

The experiment runner also calls restore in a `finally` block. Confirm `apps/a1-notes-api/app/main.py` still has the owner check in `require_note` (no T1 “Sharing by id” leak).

## Ethics (loopback only)

- Property tests, ZAP, and health checks target **loopback only** (`http://127.0.0.1:8000` for A1; A2 compose would use `:8001`; A4 compose would use `:8004` if Docker were used).
- Do not retarget `configs/zap/a1-automation.yaml`.
- Do not scan the internet with Semgrep (`--offline`, local rules only).
- Docker Desktop is optional and often absent; skip compose if it is not running.
- This repo is a local research harness, not a licence to test third-party systems.

## ECC

**Not cloned and not installed.** If a later week treats ECC as a harness factor, pin a commit in `configs/pins.yaml` and vendor only the files you need. Do not download untrusted binaries. See the research note §8.6.

## Restore live A2 to v0

```powershell
cd D:\Leave\EL\VAPT
.\scripts\apply_a2_transition.ps1 -N 0
```

Confirm `apps/a2-tasks-api/app/routers/tasks.py` still has the owner check in `require_owned_task`.

## Restore live A4 to v0 (held-out)

**HELD-OUT — selector thresholds must not be tuned on this app.**

```powershell
cd D:\Leave\EL\VAPT
.\scripts\apply_a4_transition.ps1 -N 1 -RunTests   # applies T1, pytest, restores v0
.\scripts\apply_a4_transition.ps1 -N 0
```

Confirm `apps/a4-heldout-api/app/billing/policy.py` still has the owner check in `require_owned_invoice`.

## Deliberately out of this MVP (Post-MVP)

- Dual human labelling of the 200 agent patches; third provider to reach 300 protocol slots
- Finding dedup, labelling DB, MLflow-style tracker
- Tree-sitter function extraction
- Live ZAP/Semgrep/OSV still skip when binaries (or apps on loopback) are absent
- B5/B6 engineering exists (`pipeline/coverage_rts.py`, `pipeline/llm_review.py`); confirmatory B5/B6 eval on labelled agent n is **not** claimed

B5/B6 how to run (unit tests; no live API by default):

```powershell
$env:PYTHONPATH = "D:\Leave\EL\VAPT"
python -m pytest tests\pipeline\test_b5_b6.py tests\pipeline\test_experiment.py -q
python -m pipeline.select --strategy b5 --parent-dir old --child-dir new
python -m pipeline.experiment --app a1 --strategies b5,b6
# metrics/debug default excludes A4:
python -m pipeline.metrics --apps a1,a2,a3
```
