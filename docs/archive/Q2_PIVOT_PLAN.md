# Pivot plan: from tool note to a journal-grade empirical paper

**Date:** 2026-11-21. **Status:** plan only. No number in this file is a result. Every "expected" outcome is a hypothesis to be tested, and the paper reports whatever comes out.
**Hard rules stay:** loopback and local apps only, no third-party exploits, no tuning on A4, ECC is never the rubric, no invented n, κ, recall or scanner findings.

## 1. Why the current work is not enough

| Gap | Effect on a reviewer |
|---|---|
| n = 1 executed case (n = 6 human patches in an exploratory table) | Anecdote, not evidence |
| 200 agent patches, 0 labelled | Corpus exists, no ground truth |
| Ground truth planned as two human labellers | Slow, and κ on 20–200 items stays weak |
| Selectors are the authors' own; no strong baseline run | No novelty claim is defensible |

A Q2 empirical paper needs: a few hundred ground-truthed transitions, at least one baseline that a reviewer respects (coverage-based RTS), a clear technical contribution, and honest threats. The plan below gets there without waiting for months of manual labelling.

## 2. The pivot in one paragraph

Stop treating human labelling as the only source of ground truth. Build **executable ground truth**: a transition is a verified regression when an independent security oracle passes on the parent and fails on the child. Scale n by **security mutation** (deliberate, reversible authorization faults injected into the apps) on top of the real agent patches. Replace the file-import selector with a **trace-based security selector** that learns which tests actually reach which authorization decision points. Evaluate all selectors on recall at a given cost, with intervals, and report where each one fails. Keep humans for a small **audit sample** that validates the executable labels, so κ is measured on something meaningful.

## 3. Novelty (three claims, ranked by safety)

1. **Security mutation operators for web authorization (benchmark contribution).** A catalogue of reversible operators for FastAPI-style apps: delete an ownership check, widen a role check, drop an auth dependency from a route, remove a tenant filter from a query, move a check after the side effect, relax a path-traversal guard. Each operator yields a patch with a known fault and a known violated ASVS control. This is closest to SEVRA-style reversal in our rubric, but it generates faults rather than only reversing past fixes. Reported separately from natural regressions (`injected: true`), never pooled.
2. **Authorization-sink tracing selector (technique contribution).** Run each test once on the baseline with lightweight tracing (for example `sys.monitoring` or coverage contexts) restricted to *guard* functions and the routes that call them. Build a test→guard→route map. On a diff, select the tests whose recorded guards or routes are touched, directly or through the call graph. This targets the exact failure we observed: `test_idor.py` never imports the handler module, yet it reaches the guard at runtime. The question for the paper is whether it recovers what file-import loses at lower cost than the full suite. We do not know yet; that is the experiment.
3. **Failure taxonomy of selectors (empirical contribution).** For every missed regression, classify why: no import link, route moved, guard in shared helper, history empty, test absent. The taxonomy is the part reviewers cite even if the new selector only partly wins.

If claim 2 does not beat coverage-based RTS (B5), the paper still stands on claims 1 and 3 and says so.

## 4. Research questions and hypotheses (amendment, dated)

Write these into `docs/preregistration.md` as **Amendment 1 dated before any new run**. Do not edit H1–H5 retroactively; state which are retired and why (human labelling infeasible at scale).

- **RQ1** How much verified-regression recall do file-import, changed-file, changed-route, coverage-based (B5) and trace-based selectors lose relative to the full suite, at what cost?
- **RQ2** Which fault classes does each selector miss most, and why (taxonomy)?
- **RQ3** Do agent-written patches break security oracles at a different rate from mutation-injected ones, and does selector recall differ between the two?
- **RQ4** Are executable labels trustworthy? (audit κ on a human-labelled sample)

Hypotheses are directional and falsifiable, for example: H-A the trace-based selector's recall exceeds file-import recall; H-B it is within a stated margin of B1 at lower tests-run. The margin and the cost metric are fixed before running. Report negative results.

## 5. Benchmark design (the "proper benchmarks")

**Apps.** Keep A1–A3 for development. Keep A4 frozen, evaluation only. Add 2–4 more *self-written or permissively licensed benign* FastAPI/Flask apps run locally (for example a RealWorld-style blog backend). Do not import apps that ship known exploit code. Target at least 6 apps in total so that app-level clustering is not k = 4.

**Transitions.**
- *Natural:* the 200 agent patches (two providers). Executable label from the oracles, human audit on a sample.
- *Injected:* mutation operators × routes. Aim for several hundred, stratified by operator and app.
- *Controls:* benign feature patches (no fault) so precision and false-selection cost are measurable.

**Oracles must be independent of the selectors.** Split the property tests into a *selection pool* (what selectors may choose from) and a *verification oracle set* written separately, not read during selector design. Otherwise B1 recall is 1 by construction. Add oracles for BFLA, mass assignment and cache headers on A1 (the optional work in the original brief) as part of this.

**Metrics.** Recall of verified regressions, tests run and wall-clock relative to B1, precision on benign controls, miss reasons. Wilson intervals; app-level cluster bootstrap once k ≥ 10 transitions-clusters are available, otherwise report intervals per app and say clustering is not resolved. Sensitivity: mutation-only vs agent-only.

**Power sanity check (arithmetic, not a result).** With 300 positives and an observed recall near 0.9, a 95% Wilson interval half-width is roughly 0.03. With 30, it is roughly 0.10 or more. The plan therefore targets a few hundred mutation positives plus all agent positives that exist.

## 6. Baselines

B1 full suite; B2 changed-file; B3 changed-route; CAD-A file-import (known miss); B5 coverage-based RTS (already implemented, needs a coverage run per app); random selection at matched cost (cheap and reviewers like it); B6 LLM diff review as a competitor only, never as labels. Scanners (Semgrep, ZAP) go in a separate table and only if installed; skipped means skipped.

## 7. Work packages and order

| Week | Work | Output you can show |
|---|---|---|
| 1 | Run B1 over the 200 agent patches with the existing runner (parent v0 → child), record which patches fail which oracle. Add BFLA, mass-assign, cache-header oracles. | A real table: how many agent patches break a security oracle, by app and provider. This is the first *real* new result. |
| 1 | Write Amendment 1 (RQs, margins, metrics) and commit it before step 2 | Dated pre-registration |
| 2–3 | Implement 6 mutation operators; generate and validate mutants (each must fail exactly one intended oracle on the child and pass on v0) | Mutant catalogue + validity rate |
| 3–4 | Add 2–3 apps; per-app oracles | Benchmark v1 inventory |
| 4–5 | Trace-based selector; B5 coverage runs; random baseline | Selector comparison on dev apps |
| 6 | Freeze selectors, then evaluate on A4 and any held-out apps once | Held-out table |
| 6–7 | Human audit: two people label a stratified sample (about 40–60) with the existing sheets; compute κ and compare to executable labels | RQ4 result |
| 8–10 | Taxonomy of misses, threats, writing | Full draft |
| 11–12 | Replication package, internal review, submit | Submission |

Do not start week 6 until selectors are frozen. If the week-1 table shows almost no agent patch breaks an oracle, say so; the paper then leans on mutation and the taxonomy, and the natural-regression claim is dropped.

## 8. Venue and expectations

- **Realistic:** a Q2-level SE or security-testing journal after weeks 1–10, or a workshop paper now (SECUTE) as an early milestone. Quartile depends on the ranking list and year (JCR vs SCImago differ), so check the current list for any journal before committing. Candidates to check: *Software Quality Journal*, *Journal of Software: Evolution and Process*, *Software Testing, Verification and Reliability*, *Information and Software Technology*, *Journal of Systems and Software*, *IEEE Access*. I have not verified current rankings or turnaround times.
- **Q1** (TSE, TOSEM, EMSE) needs this plan done well plus a larger, more diverse app set and a clear technique win. Treat it as a possible outcome, not the plan.
- **Do not** promise a teacher a venue or a result. Promise a pre-registered pipeline and a week-1 table.

## 9. What to show the teacher in week 1

1. The week-1 table from the 200 agent patches (real, from running the oracles).
2. This plan and Amendment 1.
3. The SECUTE tool-paper draft as the first deliverable, with 1 Feb 2027 as its deadline.
4. The demo video of the tool.

## 10. Risks

| Risk | Mitigation |
|---|---|
| Few agent patches fail an oracle | Mutation carries the benchmark; report agent rate honestly |
| Mutation looks artificial | Report separately, validate each mutant, compare recall on natural vs injected (RQ3) |
| Oracles and selector share assumptions | Independent verification set; disclose authorship overlap |
| Trace selector adds nothing | Publish as negative result plus taxonomy |
| Coverage tracing is slow or flaky | Record once per baseline, cache the map |
| Scope creep | No new tools, no Docker, no Nessus, no third provider |

## 11. Progress log (executed, 2026-11-21)

| Step | Status | Evidence on disk |
|---|---|---|
| Week-1 run: 200 agent patches against A1–A4 oracles | Done | `data/runs/agent_oracle_results.csv`: 89 applied and ran (84 Claude, 5 Nebius), 111 failed to apply (95 Nebius), 1 patch broke an oracle (A3 upload tests; not human-reviewed) |
| New A1 oracles (mass assignment, cache headers) | Done | `apps/a1-notes-api/tests/property/`; 16 oracles pass on v0 |
| Mutation generator and validation | Done | `scripts/make_mutants.py`; 13 injected faults and 3 benign controls all behave as intended (`data/runs/mutant_validation.csv`) |
| Selection on mutants: B1–B3, CAD-A–D | Done | `data/runs/mutant_selection.md`: file-import and changed-route select 0 files and hit 0/13; CAD-B/C/D hit 12/13 at about 6.5 of 7 files |
| Trace-based selector (TRACE-F, TRACE-L) | Done, experimental | `pipeline/trace_rts.py`, `data/runs/mutant_selection_trace.md`: 13/13 hits at 3.2 (function) and 3.7 (line) of 7 files; random at the same cost would expect about 0.59 and 0.65 recall |
| B5 coverage baseline | **Not run**: the `coverage` package is not installed here, so it would only skip | Trace-based selection is a standard-library stand-in, not B5 |

**Caveats that must go in any write-up.**
- The trace selector was designed after the CAD results on these same 13 mutants were seen. Treat A1 mutants as a development set. A fair test needs held-out apps and mutants fixed in advance.
- Faults were written by the authors with knowledge of the code; selection-level hit is not test-run detection.
- Benign controls still select 6 to 7 of 7 files on average, because module-level or app-factory edits run in every test. Precision on benign changes is not yet good.
- One app, n = 13, wide intervals. Do not quote 100% as a result.

**Next:** mutate A2/A3 with the same operators (held-out for the trace selector), install `coverage` in a venv to run the real B5 baseline, then freeze selectors and evaluate on A4 and any new apps.

### 11b. Held-out mutants on A2 and A3 (executed, 2026-11-21, selectors frozen)

Selector files were hashed before any A2/A3 work (`data/runs/selector_freeze_a2a3.sha256`, verified unchanged afterwards). Same operators as A1, no selector edits. Validated with `scripts/make_mutants_multi.py`, evaluated with `scripts/eval_heldout.py`. Selection-level hit, not re-run detection.

| App | Valid mutants | B1 | B2 | B3 / CAD-A | CAD-B/C/D | TRACE-F / TRACE-L |
|---|---|---|---|---|---|---|
| A2 (3 test files) | 9 (1 invalid: no oracle for mass assignment) | 9/9 | 0/9 | 0/9 | 8/9 | 9/9 |
| A3 (4 test files) | 13 (1 invalid: no oracle for cross-user document delete) | 13/13 | 1/13 | 0/13 | 11/13 | 13/13 |

Mean test files selected on mutants: A2 trace 1.67 vs CAD-C/D 2.67 of 3; A3 trace 1.77 vs CAD-C/D 3.38 of 4. A2 and A3 also have wide intervals (about 0.70 to 1.00 for 9/9, 0.77 to 1.00 for 13/13).

Findings to report, including the unflattering ones:
- File-import, changed-route and changed-file selection miss nearly everything on both apps. This repeats the A1 result on two more apps.
- CAD-B/C/D miss the same two classes again: relaxed authentication (A2, A3) and removed upload path guards (A3). The A1 upload-guard miss is the same class.
- TRACE-F/L hit every valid mutant, but on benign controls they select as many or more files than CAD-B (A3: 3.0 and 4.0 of 4 vs 1.3 to 1.7), because module-level edits such as a module docstring run in every test. The precision cost is real.
- Two oracle gaps found by validation (A2 mass assignment, A3 cross-user document delete). Test coverage of the apps, not the selectors, limits what can be evaluated.
- Test suites are tiny (3 and 4 files), so file-level hit is coarse and the matched-cost random baseline is already high (about 0.78 on A2, 0.55 on A3). Finer-grained units (test functions) would be a fairer unit.
- Only 3 app clusters (A1 as a development set). No pooled interval is reported.

### 11c. Real B5 coverage baseline (executed, 2026-11-21)

`coverage` 7.17.4 was installed into an isolated venv (`.venv-b5/`, gitignored, with system site-packages), not into your main Python. `scripts/build_coverage_maps.py` records coverage.py contexts per test file on each app's v0 (`data/coverage/a1.json`, `a2.json`, `a3.json`). B5 is the existing `select_b5`, unmodified, fed that data; it would refuse to run (not record a fake miss) if the data were missing. `scripts/eval_heldout.py` now includes `b5`; tables in `data/runs/heldout_a1.md`, `heldout_a2.md`, `heldout_a3.md`.

| App | Valid mutants | B5 hits | B5 mean files selected | TRACE-F mean files | CAD-C/D mean files |
|---|---|---|---|---|---|
| A1 (dev set) | 13 | 13/13 | 7.00 of 7 | 3.23 | 6.62 |
| A2 | 9 | 9/9 | 3.00 of 3 | 1.67 | 2.67 |
| A3 | 13 | 13/13 | 4.00 of 4 | 1.77 | 3.38 |

Reading: B5 as implemented works at the level of files. On these small apps every test file touches every guard-bearing source file, so B5 selects the whole suite on every mutant and every control. Recall is 1.00 but cost equals B1; it saves nothing here. TRACE-F/L is finer (function body or line) and is the only selector that is both complete on all 35 valid mutants and cheaper than the full suite. A line-level coverage selector would behave much like TRACE-L; that variant has not been run through coverage.py itself. Caveats from 11 and 11b still apply (three apps, authored faults, selection-level hit, TRACE designed after seeing A1).

### 11d. A4 one-shot frozen evaluation (executed, 2026-11-22)

Selector hashes were re-verified unchanged before the run. A4 was evaluated once, no selector edits (`scripts/make_mutants_multi.py a4`, `scripts/eval_heldout.py a4`, `data/runs/heldout_a4.md`). 12 valid mutants (1 invalid: no mass-assignment oracle), 3 controls. Cost is now also counted in test functions.

| Strategy | Hits | Mean test functions run (of 11) |
|---|---|---|
| B1 / B5 | 12/12 | 11.0 |
| B2 | 3/12 | 1.7 |
| B3 / CAD-A | 0/12 | 0.0 |
| CAD-B/C/D | 8/12 | 7.3 to 8.0 |
| TRACE-F / TRACE-L | 12/12 | 5.9 |

CAD-B/C/D hit 12 of 13 on A1, 8 of 9 on A2, 11 of 13 on A3 and drop to 8 of 12 on A4. They miss the ownership-helper deletion, the inverted comparison, the role-check removal and the relaxed authentication, because the ownership check lives in `app/billing/policy.py` and `app/kernel/deps.py`, paths the fixed security-context rules do not recognise. TRACE still hits 12/12 because it follows executed code, not file names. This is the strongest held-out evidence so far, from one app and authored faults; it is not a confirmatory result.

### 11e. VAPT technique: differential access-control matrix probe (executed, 2026-11-22)

`pipeline/authz_matrix.py`: access-control matrix testing (the standard pentest technique behind BOLA/IDOR enumeration and BFLA checks) run in-process on the repo's own apps. Operations come from each app's OpenAPI document, not from hand-written tests. Identities: no token, a clearly invalid token, and an ordinary seeded user; object ids 1 to 3 enumerated. Extra probes: client-controlled privileged fields on create, tenant leakage in list responses, public cache headers on authenticated responses, upload filenames with path separators, and "denied but already deleted" side effects. A regression is a denied cell that stops being denied, or a probe that passes on the parent and fails on the child. No network, no third-party host, no exploit payloads. Evaluation: `scripts/eval_authz.py`, `data/runs/authz_eval.md`.

| App | Faults | Pytest-valid | Probe detects | Probe only (oracle gap filled) | Probe blind | Controls flagged |
|---|---|---|---|---|---|---|
| A1 | 13 | 13 | 13 | 0 | 0 | 0 of 3 |
| A2 | 10 | 9 | 10 | 1 (mass assignment) | 0 | 0 of 3 |
| A3 | 14 | 13 | 14 | 1 (cross-user document delete) | 0 | 0 of 3 |
| A4 | 13 | 12 | 13 | 1 (mass assignment) | 0 | 0 of 3 |

No probe violations on any parent (v0) version.

Honest reading: the probe found all 50 faults and filled all three oracle gaps the hand-written tests had. But the probe classes were written with the same fault taxonomy as the mutants (skip guard, tenant filter, mass assignment, cache, upload name, side effect), so near-complete detection is partly by construction and is not evidence of general vulnerability-finding power. The defensible claims are (1) the probe is independent of the authored pytest oracles because it derives its operations from OpenAPI, and (2) it exposes oracle gaps the tests missed. A proper test needs faults and probes written by different people, or real regressions.

**Not done and not claimed:** change-aware restriction of the probe to the routes a diff touches (the obvious novelty step: run only the matrix cells the trace selector reaches, and measure cost against the full matrix); ZAP, nmap and Semgrep live runs (binaries not installed, skip-honest); any scan of a host other than the repo's own apps.

### 11f. Change-aware probing (executed, 2026-11-22)

`pipeline/authz_change_aware.py` (new module; `authz_matrix.py` unchanged) runs only the matrix cells of operations whose handler code a diff reaches, using a per-operation line trace recorded once on v0 and the function-level diff from `pipeline/trace_rts.py`. Evaluated on all 50 faults and 12 controls by `scripts/eval_authz_change_aware.py` (`data/runs/authz_change_aware.md`). Selector files re-verified unchanged by hash.

| App | Faults | Full probe detects | Change-aware detects | Cells run, full to change-aware | Cell saving |
|---|---|---|---|---|---|
| A1 | 13 | 13 | 12 | 624 to 267 | 57.2% |
| A2 | 10 | 10 | 10 | 390 to 174 | 55.4% |
| A3 | 14 | 14 | 13 | 1218 to 258 | 78.8% |
| A4 | 13 | 13 | 13 | 1170 to 411 | 64.9% |

Detection loss: 2 of 50, both the upload path-guard fault (A1, A3). The baseline trace used a valid filename, so the guard code never ran in the trace and the change matched no operation. Fixing it means tracing the static-probe requests too. No false positives on 12 controls in either mode. For module-level changes (relaxed authentication, mass assignment, cache header) and added or removed files, every operation is selected, so there is no saving on those 13 faults. Wall times came from three parallel workers and include interpreter start, so only the per-fault full versus change-aware ratio is comparable; the one-off baseline trace costs 5 to 8 seconds per app.

### 11g. Independent (blind-authored) faults: tests, probe and static audit (executed, 2026-11-22)

40 faults on A1 to A4 written by a separate agent that never saw the selectors, probe or results (same model family as the rest of the tooling, disclosed; not a human author). Sources: `data/runs/blind_summary_a1a4.md`, `data/runs/authz_blind.md`, `data/runs/static_audit_results.md` (static audit frozen by hash before this run; probe unchanged). Combination computed from those CSVs.

| App (10 faults each) | App tests catch | Probe catches | Static audit catches | Tests + probe | All three |
|---|---|---|---|---|---|
| A1 | 5 | 5 | 4 | 5 | 6 |
| A2 | 6 | 7 | 4 | 7 | 8 |
| A3 | 8 | 7 | 3 | 9 | 9 |
| A4 | 6 | 6 | 2 | 6 | 6 |
| Total | 25/40 | 25/40 | 13/40 | 27/40 | 29/40 |

Among the 15 faults the app tests miss: the probe catches 2, the static audit catches 4, either catches 4. The static audit (19 of 60 over six apps, 0 false positives on the six clean apps) reads structure only and cannot see semantic faults; the probe cannot see token handling, upload size or new unguarded routes it never requests.

What this changes: the earlier "probe caught all 50 faults and filled three test gaps" was measured on faults written with the same taxonomy as the probe. On independent faults the probe catches 25 of 40 and mostly the same faults the tests catch. Quote the independent numbers as the probe's real coverage; keep the 50/50 only as an in-sample check. The faults none of the three methods catch (11 of 40) are mostly semantic: wrong role constants, stale-token trust, token expiry or signature handling, upload size, nested-object binding, and a mass-assignment variant routed through a raw store call.

### 11h. DWS on independent faults, six apps, and the repaired variant (executed, 2026-11-22)

Blind faults for a5 and a6 were written by a separate agent that read only those two apps; the two apps were themselves written by an agent that never saw the selectors. Frozen DWS, line-level trace selection (TRACE-L-fn) and DWS-2 (frozen by hash before a5 and a6 results were opened) were evaluated at test-function level. Sources: `data/runs/blind_summary_a1a4.md`, `data/runs/blind_dws2_a1a4.md`, `data/runs/blind_dws2_a5a6.md`, `docs/DWS2_NOTE.md`.

| App | Valid faults | Full suite | TRACE-L-fn | Frozen DWS | DWS-2 |
|---|---|---|---|---|---|
| A1 | 5 | 5/5 | 5/5, 3.40 fn | 5/5, 2.00 fn | 5/5, 3.40 fn |
| A2 | 6 | 6/6 | 6/6, 1.83 | 6/6, 1.50 | 6/6, 1.83 |
| A3 | 8 | 8/8 | 8/8, 5.00 | 7/8, 3.38 | 8/8, 5.00 |
| A4 | 6 | 6/6 | 6/6, 2.17 | 6/6, 1.83 | 6/6, 2.17 |
| A5 | 4 | 4/4 | 4/4, 3.25 | 4/4, 2.75 | 4/4, 3.25 |
| A6 | 7 | 7/7 | 7/7, 6.29 | 6/7, 5.43 | 7/7, 6.29 |
| Total | 36 | 36/36 | 36/36 | 34/36 | 36/36 |

Conclusion that must be reported: frozen DWS misses 2 of 36 valid independent faults (A3 wrong-id guard; A6 tenant check that exempts staff), both changes in a function on a denial stack whose failing tests are allow-path tests. The repaired DWS-2 hits all 36 but selects exactly as many functions as line-level trace selection on every fault, so DWS's cost saving over line-level selection was the unsound part. The honest contribution is a negative result with an explanation: denial-witness selection trades recall for cost, and the sound version collapses to line-level selection. DWS-2 was designed after seeing the A3 miss, so A1 to A4 are development data for it; A5 and A6 are held out for DWS-2. Do not present DWS as a novel algorithm that wins.

### 11i. Probe on A5 and A6, six-app totals (executed, 2026-11-22)

Only login credentials for A5 and A6 were added to `pipeline/authz_matrix.py` (no logic change; its tests pass). `scripts/eval_authz_blind.py a5 a6`; files `data/runs/authz_blind_a5a6.md|csv`. No probe violations on the clean A5 and A6; 0 of 3 controls flagged on each.

| Group | Faults | App tests | Probe | Static audit | Tests + probe | All three | Test-gap faults: probe / static |
|---|---|---|---|---|---|---|---|
| A1 to A4 | 40 | 25 | 25 | 13 | 27 | 29 | 15: 2 / 4 |
| A5 and A6 | 20 | 11 | 7 | 6 | 13 | 14 | 9: 2 / 3 |
| All six apps | 60 | 36 | 32 | 19 | 40 | 43 | 24: 4 / 7 |

Per app: A5 probe 6 of 10 (2 of 6 test-gap faults); A6 probe 1 of 10 (0 of 3 test-gap faults; 1 of 7 test-caught). The probe catches almost nothing on A6, the multi-organisation helpdesk. Its identities (no token, bad token, one ordinary user) and object ids 1 to 3 do not exercise cross-organisation or role-within-organisation rules, which is where A6's faults sit. This is a generalisation limit of the probe: it fits ownership-style authorization (A1 to A4, partly A5) and not tenant or role hierarchies unless it is extended with more identities. Across six apps the three detectors together catch 43 of 60 (71.7%); the app tests alone catch 36 of 60.

### 11j. Replication with a second blind AI author (executed, 2026-11-22)

`data/fixtures/blind/blind_faults_human.json` was submitted as the human fault author's file. Its own author note reads "independent fault author (AI assistant)", the covering message named the project owner, and the wording of the report reads like an AI assistant's. The user later stated that a real person wrote it, and the covering message names the project owner. Recorded provenance: written by the project owner with AI assistance (per the file's own note). The author is a member of the project team who knows the tools, so this set is NOT independent of the project team (36 faults and 12 benign controls, six faults and two controls per app, no deleted checks; the author reports opening only the six app folders). It is a useful third fault source. The independent human author the critical review asked for is still missing. All tools ran unchanged (selector, DWS, DWS-2 and static-audit freeze hashes verified; the probe file changed only by the A5/A6 login credentials added earlier). Files: `data/runs/ai3/`, `data/runs/ai3_dws2_summary.md`.

| Measure (36 faults, six apps) | Result |
|---|---|
| Detected by the apps' own tests | 18 of 36 (the other 18, half, are test gaps) |
| Probe | 15 of 36; 0 of the 18 test-gap faults; 0 of 3 on A6 |
| Static audit | 14 of 36, including 9 of the 18 test-gap faults; 0 of 12 controls flagged |
| Tests + probe | 18 of 36 |
| All three | 27 of 36 (75%) |

Test selection on the 18 detectable faults: full suite and DWS-2 and line-level trace selection all 18/18; frozen DWS 17/18 (miss: A6 tenant-isolation bypass, the same fault class as the earlier A6 miss, a change in a denial-stack function whose failing tests never saw a denial). DWS-2 selected exactly as many functions as line-level selection on every fault. Benign controls: DWS and line-level selection still selected the whole suite on A1, A2, A4 and A6 (mean 16 of 16 on A1 and A6).

What replicates: tests miss a large share of independent faults; the probe adds little beyond the tests (here nothing); the static audit adds more than the probe on test-gap faults (9 of 18 here, 4 of 15 earlier); DWS loses recall on the tenant-isolation class and its repaired form equals line-level selection. Two blind AI authors plus one project-owner author with AI assistance now agree; an author outside the project team is still needed.

### 11k. Human fault set from a classmate outside the project (executed, 2026-11-22)

`data/fixtures/blind/blind_faults_ext1.json` (renamed from `blind_faults_human.json`, which was overwritten with this content at 21:17; the earlier 36-fault file of section 11j no longer exists, so that set's results are kept in `data/runs/ai3/` but its fault definitions cannot be re-run, and its ids `h1-*` collide with this file's ids). Author note "ashitah". Provenance: written by a classmate outside the project team, as reported by the project owner; the classmate states that no forbidden folder was opened (self-reported). 36 faults and 12 benign controls, six faults and two controls per app, none a deleted check. All tools unchanged (freeze hashes verified). Files: `data/runs/ext1/`.

| Measure (36 faults, six apps) | Result |
|---|---|
| App tests catch | 26 of 36 (10 test gaps) |
| Probe | 23 of 36; 0 of the 10 test-gap faults |
| Static audit | 13 of 36; 1 of the 10 test-gap faults; 0 of 12 controls flagged |
| All three together | 27 of 36 (75%) |
| Missed by all three | 9 |

Test selection on the 26 detectable faults: full suite, line-level trace selection and DWS-2 all 26/26 (DWS-2 selects exactly the line-level number of functions on every app); frozen DWS 25/26, missing one A6 fault again (3 of 4 on A6). Benign controls: selection still picked the whole suite on A1 and A6.

New finding: 7 of the 9 faults that no detector catches are the same class, trusting a client-supplied query parameter (`user_id`, `owner_id`, `org_id`, `target_user_id`) as the filter or target (h1-a1-04, a2-04, a3-04, a4-04, a4-06, a5-04, a6-04); the other two are a disabled JWT signature check (h1-a1-06) and a wrong-field comparison on A5 (h1-a5-02). The probe sends no query parameters, the static audit's mass-assignment rule looks at request bodies, and the apps' tests never send them. This is a concrete extension for the probe (parameter tampering on query parameters named like owner or user identifiers) and the audit. It was found on held-out data; the probe and audit were not changed in response.

Across all fault sources the same pattern holds: tests miss a quarter to a half of independent faults, the probe adds almost nothing beyond the tests, the static audit adds more, and denial-witness selection loses recall on tenant-style faults while its repaired form equals line-level selection.
