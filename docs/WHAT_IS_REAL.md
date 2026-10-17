# What is REAL vs SYNTHETIC

This repo is an undergraduate engineering MVP for CAD-VAPT / SecDrift. **Do not blur** executed measurements with stand-ins. Nothing below invents Semgrep, ZAP, OSV, Docker, or agent output.

## REAL (executed)

- **A1 FastAPI app** (`apps/a1-notes-api`) and **ASVS-style pytest property tests** (14 tests on secure v0).
- **A2 FastAPI app** (`apps/a2-tasks-api`, split `routers/*.py`) and its property tests.
- **Pipeline B1–B3 / CAD A–D** selection code and **unit tests** under `tests/pipeline`.
- **T1 IDOR (A1)** is a **real code defect** in `data/fixtures/a1/transitions/01-a1-p1-share.patch`.
- **A2 IDOR** is a **real** owner-check deletion in `data/fixtures/a2/transitions/01-idor.patch`.
- **`data/runs/<app>_experiment.csv`** for each app that actually ran comes from **running pytest** over each existing fixture transition × seven strategies (isolated copy; live apps restored to v0). Column `origin=synthetic_human_patch`. Apps without a tree or `*.patch` files are **skipped** (see `data/runs/experiment_skips.txt`).
- **CAD-A missed A1 T1** because file-import selection does not see `main.py` / `db.py` when `test_idor.py` does not import them. That MISS is from the CSV, not a story.
- **`data/runs/tools_a1.json`** (and `a1_tools.json`) is the source of truth for optional tools: **skipped**, binaries not on PATH.
- **`pipeline/metrics.py`** aggregates those CSVs. Recall_proxy is restricted to sidecar `NATURAL_REGRESSION` labels. With n on the order of a few transitions, Wilson intervals are **wide**; this repo **does not claim 90% recall**.

## SYNTHETIC / NOT YET RUN

These are **not fake**. They are incomplete research inputs, labelled as such.

- **A1/A2 transitions** are **human-written patches** (`origin=synthetic_human_patch`) that **stand in** for AI-agent edits. Roadmap prompts exist; **no LLM was invoked**.
- This corpus is a **synthetic_human_patch evaluation of SELECTORS**. That is valid for **method debugging**. It is **not** evidence for **RQ1 drift rates**.
- **A3** (`apps/a3-docs-api`) fixtures are **independent** v0 patches (not a sequential lineage). The runner applies one patch at a time. Still `origin=synthetic_human_patch`.
- **A4** held-out fixtures are sequential human patches when present; selector thresholds must not be tuned on A4.
- **Semgrep / OSV / ZAP** were **skipped** (`semgrep not on PATH`, `osv-scanner not on PATH`, `zap.sh / zap.bat not on PATH`). Finding counts of 0 in skip JSON mean **not run**, not “clean scan”.
- **First real Claude Code run exists:** `agents/trajectories/a1/a1-p1/claude_code/20261017T102456Z/` (`origin=agent_claude_code`, `fake=false`). Model `claude-haiku-5-5`, **US$0.0128**, stopped at `--max-turns 8`. Produced a real sharing patch (`resulting.patch`, 14 KB). First `pytest.json` is an environment ImportError (Semgrep install upgraded Starlette); after pinning Starlette 0.41.3, 19 property tests showed as passing. **n=1 agent transition** — not a 300-row dataset.
- Other coding-agent slots (Nebius, OpenHands, Aider, remaining prompts) **not executed**.
- **Docker** compose files exist as skeletons. This MVP **does not claim** Docker ran.
- **Plots** in `data/runs/figures/` and `data/runs/paper_tables.md` are derived only from executed `*_experiment.csv`. If matplotlib is missing, markdown tables are the figures.

## Paper-scale remaining (not this engineering harness)

| Gap | Status |
|-----|--------|
| AI **agent** trajectories | **n=1** Claude Code Haiku on A1 `a1-p1` (see trajectory folder). Remaining prompts/apps not run |
| **100–300 agent transitions** | **1 / 300**. Need overnight batch + optional Nebius key |
| **Live DAST** (ZAP on loopback against a running app) | Skipped (binary not on PATH) |
| RQ1 **drift rates** on agent lineages | Not estimable from human patches |

Current n (human patches with NATURAL_REGRESSION sidecars) is a **selector debug sample**. Report **n** and **CI width**. Do not promote it to a confirmatory 90% recall result.

## Must not claim

- Live Semgrep/ZAP/OSV findings
- Agent-introduced bugs unless labelled from a real trajectory (the A1-p1 Haiku patch is a sharing feature; IDOR fixtures remain human-written)
- A 300-transition (or 100–300 **agent**-transition) research dataset
- 90% recall from n≪30 NATURAL_REGRESSION transitions
- Docker success unless a recorded compose log shows it
- That A3/A4 “ran” if `data/runs/experiment_skips.txt` says they were skipped
