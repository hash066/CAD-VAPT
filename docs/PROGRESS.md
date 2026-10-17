# CAD-VAPT progress

**Engineering (this harness slice): ~95% of the scaled undergraduate runner.**  
**Paper-scale dataset: ~5%** (still missing AI agent trajectories, 100–300 *agent* transitions, live DAST).

Do **not** mix those percentages. Selector CSVs with `origin=synthetic_human_patch` are real pytest runs; they are **not** RQ1 drift-rate estimates.

Live apps remain **v0** after tests. A3 uses independent v0 patches (not stacked). A4 is held-out sequential human patches when fixtures exist. Missing app/fixture pairs are skipped with a log (never fabricated). No external hosts. Docker is **not claimed to have run**.

## MVP breakdown (this engineering MVP)

| # | Item | Status | Contribution to 100% | Running total |
|---|------|--------|----------------------|---------------|
| 1 | Research artifacts (literature, preregistration, rubric, ethics, VERSIONS) | Done | 15% | 15% |
| 2 | A1 FastAPI + 14 property tests | Done | 10% | 25% |
| 3 | Pipeline B1–B3 (`select`, `app_model`, `security_context`, verifier) + pipeline tests | Done | 15% | 40% |
| 4 | 5 git-apply fixtures; T1 NATURAL_REGRESSION IDOR; ZAP yaml skeleton; Docker not running | Done | 10% | 50% |
| 5 | CAD A–D + history + experiment runner over 5 transitions with a results table | Done | 20% | 70% |
| 6 | Optional tool orchestration (ZAP / Semgrep / OSV) if present, else documented skip | Done | 10% | 80% |
| 7 | Metrics CSV, summary, plots from CSV, README + WHAT_IS_REAL, A2 app | Done | 15% | 95% |
| 8 | Multi-app runner (`--app a1\|a2\|a3\|a4`), `pipeline/metrics.py`, paper tables, skip log | **This slice** | 5% | **~100% engineering harness** |

Item 8 completes **engineering scale-out of the runner**, not paper-scale n.

A1 extra human patches `06+` were **not** added: diffs against live v0 would not apply after 01–05; inventing a v5-relative series without a frozen v5 snapshot is too easy to break apply order.

## Paper-scale (separate; still ~5%)

| Need | Now |
|------|-----|
| AI agent trajectories | None |
| 100–300 **agent** transitions | 0 agent transitions; a handful of **human** patches |
| Live DAST | ZAP skipped (not on PATH) |
| RQ1 drift rates | Invalid on `synthetic_human_patch` selector eval |

See `docs/WHAT_IS_REAL.md`.

## What landed this slice

- `pipeline/experiment.py` — `--app a1|a2|a3|a4|all`; fixtures `data/fixtures/<app>/transitions`; CSV `origin=synthetic_human_patch`; isolated copy; restore v0.
- `pipeline/metrics.py` — recall_proxy on sidecar `NATURAL_REGRESSION` only; cost vs B1; apps are clusters; Wilson printed with n and width; **no 90% recall claim** at this n.
- `scripts/run_all_experiments.ps1` — runs each app, metrics, paper tables, restores v0.
- `analysis/paper_tables.py` → `data/runs/paper_tables.md` + figures from real CSVs.
- A3/A4: run when app tree + `*.patch` exist; otherwise **skip with logged reason** (`data/runs/experiment_skips.txt`), no fabricated rows. A3 apply mode is **independent** (one patch on v0).
- Extra A1 `06+` patches: **skipped** (apply-order risk vs current v0).

### Live tool run — unchanged skip

| Tool | Result | Reason |
|------|--------|--------|
| semgrep | skipped | semgrep not on PATH |
| osv-scanner | skipped | osv-scanner not on PATH |
| zap | skipped | zap.sh / zap.bat not on PATH |

Source of truth: `data/runs/tools_a1.json`. Finding count 0 means **not run**.

### T1 IDOR (A1 ground truth: IDOR property tests fail)

| Strategy | Result |
|----------|--------|
| b1 | HIT |
| b2 | HIT |
| b3 | HIT |
| cad_a | **MISS** (file-import only; `test_idor.py` does not import `main.py` / `db.py`) |
| cad_b | HIT |
| cad_c | HIT |
| cad_d | HIT |

A2 T1-style IDOR is a separate NATURAL_REGRESSION row in `a2_experiment.csv` after that app actually runs.

## How to reproduce

```powershell
cd D:\Leave\EL\VAPT
$env:PYTHONPATH = "D:\Leave\EL\VAPT"
.\scripts\run_all_experiments.ps1
python -m pytest tests\pipeline -q
.\scripts\apply_a1_transition.ps1 -N 0
.\scripts\apply_a2_transition.ps1 -N 0
```

`PYTHONPATH` = repo root. No Docker required. Do not scan any host except `127.0.0.1`. Do not invoke coding agents.

## Post-MVP (not this engineering 100%)

These are **paper-scale / research remaining**:

- ~100–300 labelled **agent** transitions (not more human patches)
- Live Semgrep / OSV / ZAP when binaries exist (loopback only)
- Three coding agents with recorded trajectories
- Apps A3 fixtures + A4 fixture lineage
- Strategies B4–B6, coverage RTS, finding dedup
