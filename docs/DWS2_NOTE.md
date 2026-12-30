# DWS-2 (note)

Code: `pipeline/dws2_rts.py` (reuses `dws_rts` recording and `_stack_index`; `dws_rts.py`, `trace_rts.py` untouched). Tests: `tests/pipeline/test_dws2_rts.py`. Evaluation: `scripts/eval_blind_dws2.py`, results `data/runs/blind_dws2_a1a4.md` (development) and `data/runs/blind_dws2_a5a6.md` (held-out). Freeze: `data/runs/dws2_freeze.sha256`.

## Rule

Identical to DWS (docs/DWS_ALGORITHM.md) except tier 1. For a changed line whose innermost function lies on the stack of a witnessed 401/403 denial, DWS-2 selects the UNION of
(a) the tests that witnessed a denial whose stack includes that function (as DWS), and
(b) the tests that executed that CHANGED LINE (line-level, same recorded traces as TRACE-L).
Tier 2 (function on no denial stack: tests that executed the changed line) and the conservative select-all for module-level changes and added/removed app files are unchanged. DWS-2's selection is always a superset of DWS's.

## Why it repairs a3-b05

a3-b05 changes the upload route to call `require_owned_cabinet(user["id"], ...)` instead of `cabinet_id`. The 5 failing tests are allow-path uploads that now get falsely denied. In v0 they never witnessed a denial through that function, so DWS tier 1 selected only the one test that did, and missed all 5 failures. The changed line is executed by every upload test, including the allow-path ones, so part (b) selects them (6 functions, same as TRACE-L-fn). The general point: an access-control fault can also break the ALLOW path (false denial), and only tests that ran the changed code can see it. DWS's "only denial witnesses can fail" argument assumed the fault removes denials.

## Cost

In a changed function that is on a denial stack, DWS-2 now selects every test that ran the changed line, which is what TRACE-L-fn does there. The saving of DWS over TRACE-L-fn existed exactly in that case, so it is largely given back. Measured: on every valid blind fault of a1..a4 and a5/a6 DWS-2's selected-function count equals TRACE-L-fn's (e.g. a3 mean 5.00 vs DWS 3.38, a1 3.40 vs 2.00, a6 6.29 vs 5.43). What remains different from TRACE-L-fn: tier 1 still selects denial witnesses whose traces did not execute the changed line (can only occur through shared-state attribution, so effectively none observed), and the recording is more expensive (denial hook). On the evidence so far, DWS-2 is TRACE-L-fn with extra recording; no cost advantage was demonstrated.

## What it still cannot catch

- Faults that change nothing on the lines the tests executed: a changed line no test ran (new route with no test, new-route-forgets-guard) is selected by nothing; the oracle also cannot see it.
- Faults whose behaviour change is outside the changed line and function, e.g. a changed constant, config or module-level value (select-all handles module-level, but a value changed in another file that a guard reads is only seen if that line is executed by the test: it is, so covered; a change in data/fixtures or DB seed is not covered).
- Faults with no denial and no test that asserts on them (oracle gaps): mass assignment, header, size-limit faults are tier 2 / select-all as before; no selector can find a fault the suite cannot detect.
- Denials not raised as HTTPException (middleware responses, custom handlers) are not witnessed, so for those the denial-witness part (a) is empty and only part (b) protects.
- Non-determinism and the single baseline run, as for DWS.
- Selection-level hit only (selected set intersects failing tests), authored by one agent, small n.

## Protocol statement

DWS-2 was designed after the a3-b05 miss, so a1..a4 are development data for it; its a1..a4 numbers are not evidence of generalisation. It was frozen (sha256 of dws2_rts.py, dws_rts.py, trace_rts.py) before the a5/a6 results were opened and run once there.
