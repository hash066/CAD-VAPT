# Denial-Witness Stack Dependence (DWS)

Research selector for security regression test selection at test-function (pytest node id) granularity.
Code: `pipeline/dws_rts.py`. Evaluation: `scripts/eval_dws.py`. Unit tests: `tests/pipeline/test_dws_rts.py` (6 tests, passing).
Outputs: `data/runs/dws_<app>.csv|md|json`, `data/runs/dws_<app>_map.json` (baseline maps), `data/runs/dws_summary.md`, `data/runs/dws_freeze.sha256`.

## 1. Idea

Coverage and trace RTS select every test that executed a changed line. For access-control regressions that over-selects: a test can only reveal that a guard was removed or weakened if it WITNESSED A DENIAL (HTTP 401/403 raised by the app) at that guard. A test that ran the same guard code on its allow path cannot fail because the guard is gone.

## 2. Algorithm

Baseline (version v0), per test file in one child process (pytest in-process, a small plugin tags the current test via `pytest_runtest_protocol`; `sys.settrace` and `threading.settrace`, since TestClient runs the app in another thread):

1. Per test function: the set of executed lines in files under `<app>/app` (same recorder idea as TRACE-L).
2. Per test function: every denial event = construction of `starlette.exceptions.HTTPException` (the base class of `fastapi.HTTPException`, so one patch sees both) with status 401 or 403. Each event stores the stack of in-app frames: relative file, function name, first line, body-start line, end line.
3. State shared across tests of a file (session/module/class-scoped fixtures, collection-time imports, last-test teardown) is recorded under a shared bucket and attributed to EVERY test of that file. Without this, lines of `create_app()` would be credited only to the first test of the file, which is unsound at function granularity. This is conservative and costs some precision.

Selection on a diff (parent v0, child v1), using `changed_regions` from `trace_rts.py`:

- Files added/removed, or a module-level changed line (outside every def/class): select all tests.
- Otherwise each changed line is attributed to its innermost def/class in v0.
  - Tier 1: if that function body appears as a frame on the stack of some witnessed denial event, select exactly the tests that witnessed such an event.
  - Tier 2: otherwise, select the tests that executed that changed line (TRACE-L).
- Result = union over changed lines.

Baselines at the same granularity: B1 (all test functions), TRACE-L-fn (unchanged `select_trace(..., "line")` over per-function line sets), DWS.

## 3. Safety argument and assumptions

Claim: for a v1 that differs from v0 only inside function bodies, if a test T passes on v0 and fails on v1 because an access-control property broke, then T is selected, provided:

- A1 Guards signal denial by raising 401/403 `HTTPException` (the property is "request X is denied").
- A2 The decision to deny depends only on code on the call stack of the denial event (the guard predicate, its callers, the auth dependency), and on data that the tests hold fixed.
- A3 The tests are deterministic enough that the baseline run exhibits the same denials.

Argument: under A1 and A2, T can only observe a lost denial if its v0 run contained a denial event. That event's outcome is a function of the code on its stack, so a behaviour change must be in a frame of that stack (tier 1 selects T), or in code on no denial stack, which tier 2 handles with line-level coverage by T. Tests that never witnessed a denial and never executed a changed line cannot change behaviour.

Where it is unsound or weak (stated, not hidden):

- Faults that produce no denial in v0 (data scoping such as a removed tenant filter, path guards that return 400, mass assignment, cache headers) are not protected by tier 1. They fall to tier 2, so DWS is then exactly as precise and as safe as TRACE-L, no better.
- A dependency 401/403 stack contains the dependency function but NOT the route handler. A fault that removes a `Depends(auth)` from a handler signature is a change in the handler, which is on no 401 stack, so it falls to tier 2 (def-line coverage). Not exercised by any current mutant; unit-test coverage of this case does not exist.
- Frames of lambdas and dynamically created functions are not resolved to a span (first line is used for body and end); a fault there would reach only tier 2.
- Attribution is by innermost function; a change inside a closure defined in an on-stack function is attributed to the closure.
- Denials produced by non-HTTPException paths (custom exception handlers, middleware returning `Response(status_code=403)`, a response model that does not raise) are not witnessed.
- Any function-body change (including a comment) in a stack function selects all witnesses, even if semantics are unchanged.
- Dynamic dispatch and test non-determinism are only as good as the single baseline run.
- Selection-level hit only: the metric is "selected set intersects the oracle ids that failed on the mutant", not a rerun.

## 4. Evaluation protocol

DWS was developed and debugged on A1 (development app) only. After A1 the code was frozen (`data/runs/dws_freeze.sha256`: `pipeline/dws_rts.py` and `pipeline/trace_rts.py`; verified OK at the end). A2, A3 and A4 were then each run exactly once with the frozen code. No bug fix or change was made after the freeze; no run was repeated. A1's first full evaluation run was the one reported (the only change after it was fixing a wrong line-number fixture inside the unit test file). `sha256sum -c data/runs/selector_freeze_a2a3.sha256` passes (selector.py, trace_rts.py, security_context.py, coverage_rts.py).

Mutants: the validated injected faults of the earlier work (`data/runs/mutant_validation*.csv`; invalid mutants excluded: A2 10-mass-assign-owner, A3 06-delete-doc-skip-guard, A4 13-mass-assign-owner). Hit = selected node ids intersect `failing_oracles`. Three benign controls per app. Wilson 95% intervals in the per-app md files.

## 5. Results (from `data/runs/dws_summary.md`)

Hits on mutants (Wilson 95%) and mean test functions selected on mutants / on controls.

| app | funcs | with denial witness | mutants | B1 hits | TRACE-L-fn hits | DWS hits (Wilson) | B1 mean mut/ctl | TRACE-L-fn mean mut/ctl | DWS mean mut/ctl |
|---|---|---|---|---|---|---|---|---|---|
| A1 (dev) | 16 | 7 | 13 | 13 | 13 | 13 [0.772, 1.000] | 16.00 / 16.00 | 7.38 / 16.00 | 4.23 / 12.00 |
| A2 | 8 | 4 | 9 | 9 | 9 | 9 [0.701, 1.000] | 8.00 / 8.00 | 2.44 / 8.00 | 1.33 / 6.00 |
| A3 | 17 | 8 | 13 | 13 | 13 | 13 [0.772, 1.000] | 17.00 / 17.00 | 3.92 / 17.00 | 1.77 / 12.00 |
| A4 | 11 | 6 | 12 | 12 | 12 | 12 [0.757, 1.000] | 11.00 / 11.00 | 2.50 / 11.00 | 1.50 / 8.33 |

Pooled hits on all 47 valid mutants: B1 47, TRACE-L-fn 47, DWS 47. No selector missed anything, so recall does not separate them; cost does.

Per-operator breakdown (hits/n, mean functions) is in each `data/runs/dws_<app>.md`. Pattern, consistent on all four apps:

- Operators that remove or weaken a denial (delete-ownership-check, invert-ownership-comparison, delete-role-check, skip-guard-on-route, move-check-after-side-effect, relax-authentication) are handled by tier 1. Largest gains: relax-authentication (functions selected, TRACE-L-fn versus DWS: A1 15 vs 2, A2 7 vs 1, A3 16 vs 2, A4 10 vs 2; the auth dependency executes in nearly every test but is denial-witnessed in only a few) and move-check-after-side-effect on A1 (16 vs 1).
- Operators with no denial witness (remove-tenant-filter, remove-path-guards, add-public-cache-header, client-controlled-privileged-field) get no saving: DWS selects the same number of functions as TRACE-L-fn in the per-operator tables. On A1, mass-assignment (module-level change, select all) and public-cache-header (tier 2) select all 16 functions.

## 6. What DWS loses and what the results do not show

- No recall loss was observed on 47 mutants, but the result is on four small apps (8 to 17 test functions), faults authored by us, selection-level hit, intervals are wide (lower bound about 0.70 to 0.77). It is not confirmatory.
- Ties with TRACE-L-fn on every data-scoping, path-guard, header and mass-assignment fault (tier 2 or select-all).
- On benign controls, TRACE-L-fn selects every function on every app (mean equals B1). DWS selects every function for controls that change a non-guard function (version route, title max length; A3 docstring change is module-level, select all), and fewer only when the control is a comment inside a guard function (it selects that guard's witnesses: 4, 2, 2, 3 functions on A1, A2, A3, A4). DWS therefore also gets no benefit on most controls.
- The advantage is partly structural: many tests have a single witnessed denial, so exact-witness selection is small. Suites with denial-heavy tests would show less saving; weak denial tests would push more faults into tier 2.
- Three controls per app are too few for a false-positive-rate claim.
- A2, A3 and A4 were each evaluated once; no tuning.
