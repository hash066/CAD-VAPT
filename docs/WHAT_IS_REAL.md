# What is REAL vs SYNTHETIC

This repo is an undergraduate engineering MVP for CAD-VAPT / SecDrift. **Do not blur** executed measurements with stand-ins. Nothing below invents Semgrep, ZAP, OSV, Docker, or agent output.

## REAL (executed)

- **A1 FastAPI app** (`apps/a1-notes-api`) and **ASVS-style pytest property tests** (14 tests on secure v0 when first written; 16 since 2026-11-21 after two oracle files were added).
- **A2 FastAPI app** (`apps/a2-tasks-api`, split `routers/*.py`) and its property tests.
- **A3 FastAPI app** (`apps/a3-docs-api`) and its property tests.
- **A4 FastAPI app** (`apps/a4-heldout-api`) held-out billing API; **frozen** for selector fitting (`data/runs/A4_HOLD_OUT_FREEZE.json`).
- **Pipeline B1–B3 / CAD A–D** selection code and **unit tests** under `tests/pipeline`.
- **B5 coverage RTS** and **B6 LLM-diff review** (competitor, not labels) are implemented as engineering; unit tests under `tests/pipeline/test_b5_b6.py`. Missing coverage or API key → **skip**, not a fake HIT/MISS.
- **T1 IDOR (A1)** is a **real code defect** in `data/fixtures/a1/transitions/01-a1-p1-share.patch`.
- **A2 IDOR** is a **real** owner-check deletion in `data/fixtures/a2/transitions/01-idor.patch`.
- **`data/runs/<app>_experiment.csv`** for each app that actually ran comes from **running pytest** over each existing **human** fixture transition × strategies (isolated copy; live apps restored to v0). Column `origin=synthetic_human_patch`. Apps without a tree or `*.patch` files are **skipped** (see `data/runs/experiment_skips.txt`).
- **CAD-A missed A1 T1** because file-import selection does not see `main.py` / `db.py` when `test_idor.py` does not import them. That MISS is from the CSV, not a story.
- **`data/runs/tools_a1.json`** (and `a1_tools.json`) is the source of truth for optional tools: **skipped**, binaries not on PATH.
- **`pipeline/metrics.py`** aggregates those CSVs. Recall_proxy is restricted to sidecar `NATURAL_REGRESSION` labels. With n on the order of a few transitions, Wilson intervals are **wide**; this repo **does not claim 90% recall**.
- **Agent batch (real, nonempty):** inventory `data/runs/agent_inventory.json` after `python -m agents.inventory`:
  - `unique_app_prompt_provider`: **200**
  - `remaining_slot_count`: **0** (two providers × 100 roadmap prompts)
  - `paper_scale_pct`: **66.67** (200 unique nonempty / 300 protocol slots)
  - `real_nonempty_diffs`: **200**; extra empty/failed folders are not counted
- **Ingest:** `python -m agents.ingest` copied **200** nonempty patches to `data/fixtures/agent/<app>/transitions/` with sidecars `origin: agent_<provider>` and `label: unlabeled`. Human fixtures under `data/fixtures/a1` (etc.) were **not** overwritten.

## SYNTHETIC / NOT YET RUN

These are **not fake**. They are incomplete research inputs, labelled as such.

- **A1–A4 human fixtures** are **human-written patches** (`origin=synthetic_human_patch`) that **stand in** for some evals. That corpus is valid for **selector debugging**. It is **not** evidence for **RQ1 drift rates**.
- **A3** fixtures are **independent** v0 patches (not a sequential lineage). The runner applies one patch at a time.
- **A4** human fixtures are sequential when present; **selector thresholds must not be tuned on A4** (code, tests, fixtures, or agent A4 trajectories). Frozen evaluation after freeze is OK if it does not write selector weights.
- Agent patches are **unlabeled**. Do not treat them as `NATURAL_REGRESSION` or paper n.
- **Semgrep / OSV / ZAP** were **skipped** (`semgrep not on PATH`, `osv-scanner not on PATH`, `zap.sh / zap.bat not on PATH`). Finding counts of 0 in skip JSON mean **not run**, not “clean scan”.
- Protocol still has **300** slots (4 apps × 25 prompts × 3 providers). This repo ships **2** providers; remaining **agent provider slots in this inventory = 0**. The other 100 protocol slots are the unshipped third provider — not silent missing Claude/Nebius cells.
- **Docker** compose files exist as skeletons. This MVP **does not claim** Docker ran.
- **Plots** in `data/runs/figures/` and `data/runs/paper_tables.md` are derived only from executed `*_experiment.csv`. If matplotlib is missing, markdown tables are the figures.

## Paper-scale remaining (not this engineering harness)

| Gap | Status |
|-----|--------|
| AI **agent** trajectories | **200 / 300** unique nonempty (app, prompt, provider) per inventory JSON. Sidecars unlabeled. Not RQ1 n. |
| Dual human labelling | Not done |
| **Live DAST** (ZAP on loopback against a running app) | Skipped (binary not on PATH) |
| RQ1 **drift rates** on agent lineages | Not estimable until labels exist |

Current n (human patches with NATURAL_REGRESSION sidecars) is a **selector debug sample**. Report **n** and **CI width**. Do not promote it to a confirmatory 90% recall result.

## Must not claim

- Live Semgrep/ZAP/OSV findings
- Agent-introduced bugs unless labelled from a real trajectory by a human
- A 300-transition confirmatory research dataset (executed unique nonempty is **200 / 300 protocol slots**)
- 90% recall from n≪30 NATURAL_REGRESSION transitions
- Docker success unless a recorded compose log shows it
- That B6 LLM review or ECC is ground truth (B6 is a competitor; ECC is an experimental factor only)
- Thresholds fitted on A4
