# DWS-P (witness-first prioritisation): declared before the run

Date declared: 2026-11-23. Code: `pipeline/dws_p.py`, evaluation `scripts/eval_dwsp.py`. Frozen by hash in `data/runs/dwsp_freeze.sha256` before any run.

**Algorithm.** Select exactly as DWS-2 (sound, recall as DWS-2). Order the selected tests: first the tests frozen DWS would select (denial witnesses of the changed guard functions plus tier-2 line hits), then the remaining DWS-2 tests; each group in sorted node-id order.

**Question.** Does witness-first ordering reach the first failing test sooner than running the same DWS-2 set in a fixed order, or than the TRACE-L-fn set or the full suite in a fixed order?

**Metric.** Rank of the first failing test in the run order, per valid fault (a fault that makes at least one app test fail). Lower is better. Comparators: DWS-2 sorted, TRACE-L-fn sorted, B1 sorted, and the expected rank under a random order of the DWS-2 set, (n+1)/(k+1).

**Predictions, stated in advance.**
- P1: recall equals DWS-2's by construction.
- P2: on faults that remove or weaken a denial, the failing tests are denial witnesses, so DWS-P ranks them first.
- P3: on faults that break the allow path (the a3-b05 kind), the failing tests are not witnesses, so DWS-P ranks them after the witnesses and can be worse than sorted order.
The pooled result may be positive, neutral or negative; it is reported either way.

**Status of the data.** The blind fault sets were opened in earlier work (DWS-2 was designed after seeing a3-b05; a5/a6 were used once for DWS-2). This is therefore a post-hoc, exploratory evaluation on seen faults, not a confirmatory test. No parameter exists to tune and none will be changed after the run. It is run once.
