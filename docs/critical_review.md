# Critical review of the CAD-VAPT evaluation (peer-review style)

Reviewer stance: skeptical but constructive. Scope: `paper/conference_paper.md` (CP), `paper/secute2027_tool_paper.md` (TP), `docs/Q2_PIVOT_PLAN.md` sections 11 to 11f, `docs/VAPT_TECHNIQUES.md`, `docs/WHAT_IS_REAL.md`, `data/runs/heldout_a1..a4.md`, `authz_eval.md`, `authz_change_aware.md`, `mutant_validation*.csv`, and the scripts `make_mutants.py`, `make_mutants_multi.py`, `eval_heldout.py`, `eval_authz.py`, plus `pipeline/selector.py` (CAD-A). I did not rerun anything. All numbers below are read from those files or computed by hand from them (the Wilson intervals I computed are marked "computed").

The paper is unusually candid about its limits, and that is to its credit. The criticisms below are mostly about things the candour does not fix: the design, not the wording.

---

## 0. Data versus interpretation (what the evidence actually is)

Data (facts on disk): on 50 author-written single-edit faults in four small FastAPI apps (47 valid), selection rules behave as in `heldout_a*.md`; the probe diff flags 50 of 50 faults and 0 of 12 controls (`authz_eval.md`); the change-aware probe runs 55 to 79 percent fewer cells and loses 2 of 50 faults (`authz_change_aware.md`).

Interpretation (what the paper layers on top, and I think is not yet supported): that a "trace-based security selector" is a contribution; that file-import and route rules "lose the test that guards the changed code" as a general phenomenon; that tracing "recovers every authored fault at about half the files". Each of these depends on the points below.

Exploratory versus confirmatory: the paper says it is exploratory, and I agree it must stay that way. But it is then structured like a confirmatory paper (hypothesis-shaped contributions, a "held-out" app, frozen hashes, Wilson intervals). A reader will read the held-out label as confirmatory. Either drop the held-out framing or make it real (see C2).

---

## CRITICAL

### C1. The fault set, the oracles, the selectors and the probe all come from one taxonomy and one set of authors (circularity)

Quote (CP, Section VII): "All 50 faults were written by the project authors, with knowledge of the code and of the oracles." And (CP, V-C): "near-complete detection is partly by construction."

The paper discloses this and then still reports 47/47 TRACE hits and 50/50 probe detections as headline results (abstract, conclusion). Disclosure does not remove the circularity, because it affects three separate claims, not one:

1. Faults are defined as "an oracle fails", and the oracles were written by the same authors for the same ASVS classes (idor, roles, unauth, upload...). `mutant_validation*.csv` shows 19 of 50 faults are one operator (skip-guard-on-route) and 10 operator classes in total. This is a taxonomy of the authors' own design, not a sample of faults.
2. The probe classes (skip guard, tenant filter, mass assignment, cache header, upload filename, side effect) are the operator list. 50/50 is a closed-book exam where the examiner wrote both the questions and the answer key. The paper says so, but then Table IV and the abstract still present "flagged all 50 injected faults and none of 12 controls". The proper statement is that the probe's recall on this benchmark is uninformative.
3. The oracle suites for A1 were extended to fit the mutants. `Q2_PIVOT_PLAN.md` section 11: "New A1 oracles (mass assignment, cache headers) ... Done", and `test_mass_assign.py` and `test_cache_headers.py` are untracked new files. A1 therefore reports "Invalid mutants: none" (`heldout_a1.md`) while A2 and A4 report mass assignment as INVALID (no oracle). The validity protocol is applied inconsistently: on A1 the oracle gap was closed after seeing the mutants, on the other apps it was left open and the fault excluded. A1 results are inflated relative to A2 to A4 for exactly the two mutants (11, 12) that are TRACE-selects-everything cases.

Recommendation: (a) have at least one person who has not seen the apps, the oracles or the selectors write faults (or use real CVE-style regressions or an existing authorization benchmark such as mutants from public bug-fix commits reversed); (b) have a different person write a probe or oracle set blind to the operator list; (c) report A1 oracle growth as a protocol deviation or remove mutants 11 and 12 from A1 summaries; (d) state the probe result as "not evidence of power".

### C2. The "held-out" and "frozen" claims do not support what the paper uses them for

Quote (CP, III-A): "A4 is a frozen hold-out ... no selector rule was fit to its code, tests or fixtures, and it was evaluated once with the selectors unchanged." CP III-C: "TRACE was designed after the CAD results on A1 had been seen".

Problems, in order of severity:

- The freeze protects only the *selector code*. The A4 app, its oracles, and the A4 mutants were all authored by the same people, with the same operator list that was already known from A1 to A3 (the make_mutants_multi.py header says explicitly that it ports "the A1 mutation operators"). The held-out property is "selector not retuned", which is trivially satisfied by a rule-based selector with no learned parameters, and tells us nothing about whether the *design decisions* (which operators, which fault shapes) were made with A4 in mind.
- The freeze evidence is self-attested and not tamper-evident. `selector_freeze_a2a3.sha256` lists four files (`selector.py`, `trace_rts.py`, `security_context.py`, `coverage_rts.py`) but not `configs/security_context.json`, which `A4_HOLD_OUT_FREEZE.json` itself names as the rule input for CAD-C/D. And `git status` shows `pipeline/trace_rts.py` and the mutant scripts as untracked: there is no commit timestamp for the freeze. A4 was frozen on 2026-10-18 (`A4_HOLD_OUT_FREEZE.json`) but TRACE was written on 2026-11-21 or later (plan section 11), i.e. after the freeze date; the A4 freeze never constrained TRACE at all.
- A1 is a development set but is still reported in Table II beside the held-out columns; the 13/13 on A1 should not count in any headline total. The conclusion's "47 valid injected faults" includes the 13 A1 dev faults.
- "Evaluated once" is a process claim with no log. If the A4 run was repeated for bug fixes in `eval_heldout.py` (the script now contains B5 plumbing and test-function counts added after the first apps), say so.

Recommendation: commit the selectors, the mutant generator and the oracles with signed tags before the held-out run; add `configs/security_context.json` to the hash list; report A1 separately in every headline number; treat A2 to A4 as the same-author, same-taxonomy replication it is, not as hold-out.

### C3. The headline selection metric ("hit at file level") is too coarse and too easy on suites of 3 to 7 files

Quote (`eval_heldout.py` header): "Hit = plan selects at least one test FILE that holds an oracle failing on the mutant."

Why this is a weak criterion here:

- Suite sizes are 7, 3, 4 and 3 files (`heldout_a*.md`). On A2 and A4, 3 files; many mutants fail oracles in 2 of the 3 files (from the `failing_oracles` columns: A2, 6 of 9 valid faults fail in 2 files; A4, 7 of 12; A1, 7 of 13 fail in 2 or 3 of 7). A random pick of one file from 3 hits any mutant that fails in 2 files with probability 2/3. The paper gives the matched-cost random expectation (0.78, 0.55, 0.59, 0.67) and then says TRACE hit 100 percent. 100 percent against a floor of 55 to 78 percent, on 9 to 13 faults each, is not separable from "the selector is slightly better than random" given the interval widths the paper itself reports (lower bounds 0.70 to 0.77 for 9/9 and 13/13).
- A hit is credited if *any* failing oracle file is selected, not the oracle that targets the fault. `test_sql_probes_do_not_cross_tenant` (in `test_roles.py` or `test_injection.py`) appears in the failing lists of many IDOR-family mutants (see `mutant_validation_a2/a3/a4.csv`): it is a collateral failure that rescues selectors which would have missed the intended IDOR oracle. A strict hit (the intended oracle file selected) would lower all selector hit rates, and probably lower CAD-B/C/D and TRACE differently.
- Function-level hit (11 test functions on A4) is the unit that matters for a security gate, and is reported only for A2 and A4 means.

Recommendation: report strict hit (intended oracle), any-failing-oracle hit, and test-function-level recall and cost; report them per operator class; rerun the selected tests (end-to-end detection), which the paper itself says it did not do.

### C4. "Selecting almost every file" is counted as a win, and the cost measure hides it

Evidence: B5 selects 7.00/7, 3.00/3, 4.00/4, 3.00/3 files (`heldout_a*.md`), recall 1.00, and the paper's own Discussion treats this as "complete but costs the full suite". But CAD-B/C/D at 6.46 to 6.62 of 7 files on A1 (92 to 95 percent of the suite) get a hit rate of 12/13 and are presented as "better, but app-dependent". On A1, three of 13 TRACE mutants (10, 11, 12) select all 7 files, and 5 more select 3 to 4 (`mutant_selection_trace.md`); on controls TRACE selects 6.00 and 7.00 of 7 (A1), 3.00 and 4.00 of 4 (A3). In other words TRACE saves tests only when the edit is localised in a function and costs the full suite otherwise.

Consequences:

- The "about half the files" claim (CP VI) is a property of *where the author put the edit* (single route handler) and not of security. Faults 03 to 07 and 13 in A1 are one-line edits in one route handler; those drive the saving. The 19 skip-guard mutants (38 percent of the benchmark) are the cheap ones. Controls are module-level edits (docstring, comment, version route) that are selected everywhere. Fault-versus-control is therefore confounded with edit location (function-level versus module-level): the data cannot show a security-specific effect.
- Cost is "mean files selected" with no wall-clock, no tracing overhead, and no analysis cost. On tests that run for fractions of a second with a ~5 to 8 s one-off trace build (`authz_change_aware.md` notes), the selector might cost more than running the suite. The change-aware probe table is more careful: the wall-time saving is 37 percent on A1 (113.0 s to 71.6 s) while the cell saving is 57.2 percent, because of fixed start-up cost; the paper (CP) does not report any of this for the test selector.

Recommendation: report cost-weighted recall (recall at fixed budget, APFD-style or "selected fraction at 100 percent safety"), time including map-building, and break results out by edit locality and operator. A fair headline is "TRACE equals safe dynamic RTS: complete, at the cost implied by edit locality".

### C5. The TRACE selector is existing dynamic RTS; the novelty claim is not defensible as written

Quote (CP, II): "Our B5 baseline and TRACE selector follow the same dynamic-dependency idea in Python and at test-file granularity." And (CP, V-B): "TRACE-L is the closest analogue [of line-level coverage] and it is not B5."

Traced-then-diffed test selection is Ekstazi (file-level), FineRTS and the JcgEks work the paper cites (method-level), and, for Python, per-test dependency tracking tools such as `pytest-testmon` do the same by function checksum. Selecting tests whose recorded executed lines intersect the diff is, by definition, line-level coverage-based RTS (Rothermel and Harrold style). The paper acknowledges the idea and builds the contribution on the domain (security property tests), but:

- The central result, "TRACE hits every valid fault", is the *safety guarantee* of dynamic RTS: if a deterministic test fails because of a changed executed line, a trace-based selector selects it. 100 percent recall is a theorem (modulo added code never executed on the parent and nondeterminism), not an empirical finding. The interesting quantity is cost, and that is the weak side (C4).
- The baseline that should be beaten is a *line-level* coverage selector via coverage.py (a real existing tool), not the file-level B5. The paper admits this was not run. B5 selecting everything is an artefact of using whole-file coverage on tiny apps, which makes B5 a strawman for the comparison with TRACE. A function-level coverage-context selector (`coverage.py` dynamic contexts with a changed-function filter) and `pytest-testmon` are the correct comparators.
- Nothing in TRACE is security-specific (no guard identification, no authorization semantic). The pivot plan section 3, claim 2, promised "tracing restricted to guard functions"; the implementation, as the paper describes it, is generic function/line tracing. The abstract and title still say "change-aware security regression testing".

Recommendation: either (a) drop "TRACE" as a contribution and present the study as an empirical evaluation of existing RTS families on security tests (which is honest and publishable), or (b) add a technique that is security-specific and show it beats line-level coverage RTS and testmon on cost at equal safety. The DWS algorithm must address this (see the last section).

---

## IMPORTANT

### I1. Baselines are partly strawmen, and some zeros are definitional

- B3 "changed-route" selects tests by *routes changed relative to the parent's application model*. A fault that edits a handler body, a helper, or a dependency does not change the route set, so B3 = 0/N by construction on every injected fault (0/13, 0/9, 0/13, 0/12). That is a definitional zero, not an experimental finding, and it is repeated four times as if it were evidence.
- CAD-A (`pipeline/selector.py`, `select_cad_a`) calls `source_touches_changed(test_rel, source, changeset.files)` on the test file's own source text: a direct reference check on each test file, not the transitive import closure. A property test that reaches the app through a conftest or fixture is invisible to it. An import-graph tool that follows imports transitively (as Ekstazi does with class dependencies) would select every test, as B5 does. The paper's statement "file-import ... selected no tests" is true for this implementation only; the abstract generalises to "file-import".
- CAD-C and CAD-D are identical in every table (same hits, same files). CAD-B differs slightly. The "history" component (CAD-D) is inert on this benchmark, and CAD-C's "security-context" rules add 0 hits over CAD-B. A reader will conclude the extra rules do nothing; the abstract still lists four rule-based selectors.
- The CAD-B/C/D A4 misses are attributed to "paths the fixed security-context rules do not recognise" (CP) but "we have not verified this attribution by an ablation." Without ablation this is a story.

### I2. Mutants are easy: single-site, local, reversible edits that fail an oracle written for them

All 50 faults are one or two textual replacements (`make_mutants.py` replacement lists), each of a class the oracles were written to check; the validation filter *requires* an oracle to fail, so faults that no oracle catches are excluded by construction (three were). Features that make real authorization regressions hard are absent: multi-file or multi-commit faults, second-order IDOR, a guard bypassed through a new route, an inherited-permission change, a semantic change inside a shared helper that only some routes use, regressions that pass the existing oracle. Mutant 07 is, in TRACE-F, 1 file but in TRACE-L 7 files (`mutant_selection_trace.md`), a hint of how sensitive results are to how a fault is written. Mutation research also warns about equivalent and trivial mutants and about clustering of mutants in the same function (mutants of the same helper are not independent).

### I3. No cluster-aware statistics, and the intervals are mis-targeted

- The unit of analysis is the app (4), but the interval is a per-fault Wilson interval on 9 to 13 mutants. Faults within an app share code, oracles, and selectors; they are not independent. Wilson 95% per app treats them as independent Bernoulli draws.
- The paper (correctly) refuses to pool. But the abstract and conclusion then summarise "13/13, 9/9, 13/13, 12/12" as consistent success. Pooled over 47 faults the computed Wilson interval for 47/47 would be [0.924, 1.000], which looks much stronger than it is (4 clusters, same authors). Not reporting it is right; the "consistency across four apps" reading in the Discussion should be dropped or tempered because the apps are four instances of one template (seeded users, `require_owned_*` helper, admin/manager role).
- Multiple comparisons: 10 strategies, 4 apps, several metrics; no correction or ranking-stability analysis is stated. Intervals are Wilson (reasonable for small n), but for a 0/N result the paper should say "upper bound", and for "TRACE vs random" there is no test, only a comparison of 1.00 to an expected random value; a paired comparison per fault (McNemar or exact sign test) or a bootstrap with fault clustered by app would be more appropriate, and with 4 apps it will still be inconclusive.
- The "random at same k" baseline is computed with the number of failing oracle *files* (`n_oracle_files_failing`) of the actual child: this is an oracle-informed reference, generous to random, and it is a useful sanity floor, but it is reported without its own interval and is used in prose as "the relevant reference".

### I4. Benign controls cannot estimate precision

Three controls per app (12 total), picked by the authors (version route, comment, title length). A version route also changes a route. No control exercises refactoring, dependency bumps, renames, test-only changes, large feature additions, or any change that touches a guard but is safe (e.g. a refactor of the guard that preserves behaviour). The probe's "0 of 12 controls flagged" is a specificity claim based on 12 trivially benign diffs, and is not informative. Likewise TRACE selects 6.00 and 7.00 of 7 files on A1 controls: its practical value on an arbitrary PR is unmeasured, and the paper rightly says so (VI, VII); the abstract should say it too.

### I5. Construct validity of "security regression" and "detection"

- A fault is "an authored textual edit that makes a pytest oracle fail". That is mutation detection by an existing test, i.e. regression test *selection* safety, not security-regression detection. The title "Change-Aware Security Regression Testing" promises more than the evaluation shows. "Detect" in the abstract ("The probe flagged all 50 injected faults") invites the reading that unknown vulnerabilities are found; the paper disclaims it in the Introduction, but the abstract and the DWS-style name "probe" still read as detection.
- Selection-level hit is not run-level detection (the paper says so). Running the selected tests end to end is cheap here (seconds) and was not done: this is the single most easily fixed construct gap.
- The probe diff (denied on parent, not denied on child) detects *behaviour change*, not *vulnerability*: it would flag a legitimate permission relaxation as a regression. There is no control for an intended, authorised permission change (a feature that adds sharing, as in TP's own case study).

### I6. Contamination, leakage, and an unfalsifiable A1

A1 is contaminated in at least three ways: the app is the one on which CAD and TRACE were designed (CP III-C), the oracles were extended after the mutants were written (C1), and TP's case study uses an A1 patch written by the authors that was the original motivation for the whole work ("the failure mode that motivated the work", CP V-B). The paper treats A1 as "development set", which is right, but it still appears in Table II and in the headline "recovers every authored fault" sentence. Note also that A1 has 7 property test files (disk and CP) while the TP case study refers to "five property-test files" and a 5/5 result (stale; see mismatches).

### I7. Change-aware probe: the evaluation is in-sample and the numbers are partly confounded

- 48 of 50 faults detected (computed Wilson 95%: [0.865, 0.989]); both losses are the upload-guard class. The explanation "the baseline trace used a valid filename" is plausible and fixable, but fixing it after seeing the evaluation is tuning on the test set; if fixed, the result must be reported as development-set only and re-evaluated on new faults.
- The savings come from the 37 localised faults; for the 13 module-level faults (authentication relaxation, mass assignment, cache header, plus the removed files) the saving is zero. The weighted average cell saving (55 to 79 percent per app) is thus a function of how many faults the authors made function-local. Control change-aware cost (e.g. A1 84 of 147 cells, A3 201 of 261) shows lower savings on controls than on faults.
- Wall time came from three parallel workers (note in `authz_change_aware.md`): the A1 ratio is 113.0 s to 71.6 s. The paper should not convert the 57 to 79 percent cell saving into a time claim.
- The change-aware probe consumes the output of the function-level diff of the trace selector, so a bug or limitation of TRACE is inherited; they are not two independent contributions.

### I8. Inconsistencies between the two papers and the status documents (see numeric section)

TP says A1 has five property-test files and reports a 5/5 result; CP and disk say seven. TP lists "a held-out evaluation on A4" as future work while CP presents it as done. `WHAT_IS_REAL.md` says "14 tests on secure v0" for A1 while the plan says 16 oracles after the additions. The 200-patch agent corpus appears in both papers and still has 0 human labels and 1 patch that newly fails 2 oracles; it supports no claim and should be removed from any journal version or clearly relegated to an appendix. A journal reviewer will ask why a corpus that supports nothing is in the paper.

### I9. Literature and related work

Missing or thin: security-focused mutation testing for web applications (including authorization-focused mutation), test-selection tools and benchmarks for Python (pytest-testmon, coverage-based Python RTS), regression test prioritisation evaluation conventions (safety, precision, inclusiveness, efficiency as in Rothermel and Harrold), and published authorization-testing tools (e.g. automated BOLA/IDOR testers and access-control matrix testers). Several references carry "to be re-verified" notes. The absence-of-literature sentence ("found no peer-reviewed paper ...") rests on a self-described non-systematic search dated 2026-10-17. For a journal this must be a documented search protocol, or be removed.

---

## MINOR

- M1. Abstract lists "file-import, changed-file, changed-route, coverage-based (B5) and four rule-based selectors (CAD-A to CAD-D)": CAD-A is the file-import selector, so file-import is double-counted; CAD-C/D give identical rows.
- M2. "Statistical treatment": the Wilson intervals are fine for small n, but they are asymmetric and the paper should note the lower bound as the claim (for example "recall at least 0.77 with 95 percent confidence at A1, as a per-fault interval").
- M3. Over-claiming verbs: "recovers every authored fault" (VI), "selected a failing test on every valid fault" (headline), "flagged all 50", "The probe found all 50 faults, including the three that the hand-written suites could not fail". The three are faults of the same classes the probe was written to cover; "found" is not the right verb. Prefer "was designed to flag, and flagged".
- M4. "Probe only (oracle gap filled)": the label "gap" implies the oracle suites are deficient. They are deficient with respect to the authors' own list; no independent measure of oracle adequacy (for example mutation score of the oracle suite on non-authorization mutants) is given.
- M5. The A4 miss attribution (policy.py, deps.py) is a post-hoc story without ablation (the paper says so); still, it is in the Results section rather than flagged as hypothesis.
- M6. Reproducibility: the freeze file lists selectors but not `scripts/`; the results depend on Windows, one machine, one Python and one coverage version (7.17.4); no CI replication or seed/time stability (the tracer under `sys.settrace` and thread pools may differ across runs). Whether TRACE maps are deterministic across runs is not stated.
- M7. Style: the paper's discussion section is two short paragraphs; the taxonomy of misses that the pivot plan promised as the third contribution (RQ2, "failure taxonomy of selectors") has been reduced to a paragraph of anecdotes. This is the contribution reviewers would cite and it is under-developed.
- M8. Ethics and AI-use: `VAPT_TECHNIQUES.md` section D notes the AI-assisted authorship; a journal requires this in the AI-use disclosure and the AI contributions to code and analysis should be mentioned in the paper, not only in a side doc. "Authors withheld" papers produced mostly by an assistant also raise a reproducibility question: who verified the oracles?
- M9. `VAPT_TECHNIQUES.md` labels 15 techniques as "executed and evaluated"; techniques 1, 5, 8, 9, 10 are components of one in-process probe, and technique 15 has only unit tests, no evaluation on data. "Evaluated" overstates.

---

## Verification of numbers against the data files

I checked these against the data. Items 1 to 12 match.

1. 50 faults = 13 + 10 + 14 + 13, 47 valid = 13 + 9 + 13 + 12, 12 controls (3 per app): matches `mutant_validation*.csv` (row counts 16, 13, 17, 16) and `authz_eval.md`.
2. Table II hit counts and Wilson intervals for B1, B2, B3, CAD-A, CAD-B, CAD-C/D, B5, TRACE-F/L: match `heldout_a1..a4.md` (for example B2 on A1 10/13 [0.497, 0.918]; CAD-B on A4 8/12 [0.391, 0.862]).
3. Mean files selected (Table II) for every cell I checked (A1 TRACE-F 3.23, TRACE-L 3.69; A2 1.67; A3 1.77; A4 1.50; CAD-B 6.46/2.56/3.23/2.00): match.
4. Table III random expectations (0.591, 0.778, 0.551, 0.667) and TRACE-F control means (6.00, 2.67, 3.00, 2.67) and TRACE-L control means (7.00, 3.00, 4.00, 3.00): match.
5. CAD-B control cost 1.33 of 4 on A3 and 0.67 of 3 on A4: match.
6. A4 11 test functions, TRACE 5.9 of 11: match (`heldout_a4.md`).
7. A4 CAD miss list (01-idor-helper, 02-invert-owner-compare, 10-bfla-require-finance, 12-unauth-fallthrough): match.
8. Operator classes: 10 distinct operators among the 50 faults (computed from the CSVs): matches. Distribution: skip-guard-on-route 19, delete-ownership-check 5, invert-ownership-comparison 4, move-check-after-side-effect 4, delete-role-check 4, remove-tenant-filter 4, relax-authentication 4, client-controlled-privileged-field 3, remove-path-guards 2, add-public-cache-header 1. The paper does not report this skew; it matters (19/50 = 38 percent is one operator, 1 operator class has n = 1).
9. Probe Table IV: matches `authz_eval.md` exactly.
10. Agent corpus: 200 patches, 89 ran, 111 failed to apply; by provider: Claude 84 ran and 16 failed, second provider 5 ran and 95 failed; exactly one patch (A3) newly failed 2 oracles (`agent_oracle_results.csv`): matches.
11. Change-aware probe cell savings: 57.2 percent (624 to 267), 55.4 percent (390 to 174), 78.8 percent (1218 to 258), 64.9 percent (1170 to 411); 2 of 50 lost: matches (I recomputed the percentages).
12. kappa = 1.00 on 6 items with LLM stand-ins: matches `labeling/agreement.md`.

Mismatches or inconsistencies found:

- M-A. TP Section III: "A1 ... five property-test files"; Table I shows "5 / 5". Disk and CP: A1 has 7 property test files (cache_headers, idor, injection, mass_assign, no_secrets, unauth, upload). The 5/5 case-study row predates the two files added in the pivot; either re-run the case study on the current A1 (7 files) or state it was run on the earlier 5-file suite.
- M-B. TP Section VI lists "a held-out evaluation on A4" as future work, and TP Section IV says "no selector parameter has been tuned on it"; CP reports the A4 evaluation as completed (`heldout_a4.md`, 2026-11-22). The two papers disagree about the project's state.
- M-C. `WHAT_IS_REAL.md`: "ASVS-style pytest property tests (14 tests on secure v0)" for A1; `Q2_PIVOT_PLAN.md` section 11 says 16 oracles pass on v0 after the new files. Stale in one of them. (The agent run recorded 14 oracles passing on A1 v0, which was before the additions.)
- M-D. `Q2_PIVOT_PLAN.md` section 11d: "CAD-B/C/D drop from 11 of 13 and 12 of 13 on A1 to A3 down to 8 of 12 on A4": the A1 to A3 values are 12/13, 8/9, 11/13; the sentence omits 8/9 and is easy to misread. Minor.
- M-E. `Q2_PIVOT_PLAN.md` section 11 (earlier row) says CAD-B/C/D hit "about 6.5 of 7 files" and trace "3.2 (function) and 3.7 (line) of 7": matches; but section 11c says "TRACE-F/L ... the only selector that is both complete on all 35 valid mutants and cheaper": B5 and B1 are also complete, and CAD-B/C/D are cheaper but incomplete, so "only" is true only for A1 to A3, and now 47 valid; the text is stale by one app.

No fabricated numbers found. Every numeric claim I traced exists in a file.

---

## Which concerns the new algorithm (docs/DWS_ALGORITHM.md, not yet written when I reviewed) must address

I could not read it. Whatever it is, it must:

1. Be **security-specific**, not generic trace-diff (C5): state what it knows about authorization (guards, identities, object ownership) that testmon-style RTS does not, and show it beats a line-level coverage selector (coverage.py contexts) and pytest-testmon at **equal safety** on cost.
2. Be evaluated on faults and oracles **written by someone else**, or on real regressions (C1, C2); fix its design before looking at them and commit hashes/tags in git first.
3. Report **strict hit, function-level recall and cost, wall-clock including analysis and map build**, and break results out by operator and by edit locality (C3, C4); show it is not just exploiting that most mutants are one-route edits.
4. Report **precision on a larger, non-trivial control set** (refactors, renames, dependency changes, safe guard refactors) (I4).
5. Handle **module-level and added-code changes** without degrading to "select everything", since these are exactly the 13 faults and 12 controls where TRACE has no saving (C4, I7).
6. Use **cluster-aware statistics** (app as the unit, at least 6 to 10 apps; the plan itself said at least 6) and a paired comparison against baselines with multiple-comparison control (I3).
7. Not be tuned on the same faults it is evaluated on; the two upload-guard misses of change-aware probing and CAD-B/C/D must not be "fixed" and re-reported on the same set (I7).
8. Run the selected tests end to end and report detection, not selection-level hit (I5).

---

## Overall assessment: would a Q2 software-engineering journal accept this?

As it stands, no. A reviewer at a Q2 SE journal (for example the ones listed in the pivot plan) would most likely return "reject" or "major revision with resubmission" for these reasons: (1) the benchmark is author-written, single-edit, and shares one taxonomy with the oracles, the probe and the selectors, so every positive result is close to a tautology (C1); (2) the main technical idea is existing dynamic regression test selection, with the safety property accounting for the 100 percent recall (C5); (3) the evaluation unit (test file) and suites (3 to 7 files) are too small and coarse for the metric to discriminate, with a 55 to 78 percent random floor (C3); (4) cost is selected files, not time, and the saving is a function of where the author put the edit (C4); (5) four apps from one template, no cluster-aware inference.

What is good and worth keeping: the honest exploratory framing; the observation that direct-import and route-only selection can drop the guarding test (as an observation about weak baselines, which is a short paper or workshop result, consistent with the SECUTE plan); the oracle-gap finding (three real gaps); the differential access-control matrix as an engineering tool; the careful reporting of skipped scanners and unlabeled agent patches.

What is missing for acceptance, in priority order:

1. Independently authored faults (other people, or real/CVE-derived regressions) and independently authored oracles or probes, with the design frozen in git before evaluation.
2. At least 6 to 10 apps, ideally including existing open-source FastAPI/Flask/Django apps with their own test suites and real authorization fixes (reverse-applied), so that suites have tens to hundreds of tests and the unit can be the test function.
3. The right baselines: line-level coverage-context RTS, pytest-testmon, transitive import-closure selection, a "security-keyword" selector (select tests whose names or paths mention idor, authz, roles), and random at matched cost.
4. End-to-end reruns, wall-clock cost including analysis, strict hit and per-operator/per-locality breakdown, cluster-aware intervals, and a pre-registered analysis plan with the amendment dated before the held-out run.
5. A technique contribution that is security-specific (see DWS list), or a reframing as an empirical study of RTS safety/cost on security tests.
6. Larger, non-trivial benign controls and a measure of false-selection and false-alarm rates on real diffs (including the agent patches after human labelling and the audit kappa).
7. A systematic literature search, corrected references, and the AI-use disclosure inside the paper.

A realistic outcome: accept as a SECUTE-style workshop/tool paper now; for a Q2 journal, only after items 1 to 4 are done and the claims are rewritten as "an empirical comparison, with a negative result for import/route-based selection and a safe-but-conditional cost reduction for trace-based selection".
