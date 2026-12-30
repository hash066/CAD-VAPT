# Change-Aware Security Regression Testing with Execution Traces and a Differential Access-Control Matrix

*DRAFT, exploratory status. Target format: IEEE conference, two-column, 6 to 8 pages (convert to IEEEtran before submission). Authors, affiliation and repository URL are placeholders.*

**Author One, Author Two** (`[affiliation withheld]`) -- `[email withheld]`

---

## Abstract

When coding agents or developers change a web service, teams want to rerun only the security tests that matter for the diff. We study how well common selection rules keep authorization faults in the selected set. We contribute (1) a mutation benchmark of authorization faults injected into four small FastAPI applications (50 injected faults, 47 of which fail at least one hand-written pytest oracle, plus 12 benign controls); (2) a trace-based test selector that records which test files execute which source functions or lines on the parent version and selects tests whose recorded code overlaps a diff, compared against file-import, changed-file, changed-route, coverage-based (B5) and four rule-based selectors (CAD-A to CAD-D); and (3) a differential access-control matrix probe, an established VAPT technique (object-level and function-level authorization enumeration, mass assignment, tenant leakage, cache headers and upload filename checks) executed in-process on the repository's own applications. At selection level, file-import and changed-route rules select no tests for nearly all faults on all four apps. The trace selector selected a test that fails on every valid fault on each app (13/13, 9/9, 13/13, 12/12) while running fewer test files than the full suite. Coverage-based B5, as implemented, selected the full suite on every mutant because every test file touches every guard-bearing source file. The probe flagged all 50 injected faults and none of 12 controls. These results are exploratory: faults were authored by the project authors, the trace selector was designed after seeing the first app's results, suites have 3 to 7 test files, and we report four app-level clusters without pooling. Selection-level hit is not test-run detection.

**Keywords:** security regression testing, regression test selection, access control, BOLA/IDOR, mutation, FastAPI.

---

## I. Introduction

Authorization faults, such as a deleted ownership check or a route that lost its authentication dependency, are among the most common web application defects, and they are easy to reintroduce when code changes. A property test of the form "user A gets a denial on user B's object" exercises an HTTP route through a test client. Such a test usually imports the application factory, not the handler module where the check lives. A selector that chooses tests by import overlap with the diff can then choose nothing for a change that deletes the check. In this paper we ask how often that happens, which rules avoid it, and at what cost in tests run.

We do not claim a new detection capability for unknown vulnerabilities, and we do not claim a rate at which developers or agents introduce faults. We study selection on a controlled, authored benchmark and report where each selector fails.

**Contributions.** Each is limited to what the data in this repository support.

1. **A validated mutation benchmark of authorization faults.** Ten operator classes appear across the benchmark (delete-ownership-check, invert-ownership-comparison, skip-guard-on-route, move-check-after-side-effect, delete-role-check, remove-tenant-filter, relax-authentication, client-controlled-privileged-field, add-public-cache-header, remove-path-guards). Applied to four small FastAPI apps (A1 to A4) they yield 50 injected faults. Validation requires the pytest oracle suite to pass on the parent and fail on the child; 47 faults pass this check and 3 do not because the hand-written suite had no oracle for that fault (mass assignment on A2 and A4, cross-user document delete on A3). Twelve benign controls (three per app) are included.
2. **A trace-based security-test selector and a comparison with eight other selectors.** `pipeline/trace_rts.py` records, per test file on the parent, the source functions (TRACE-F) or lines (TRACE-L) executed, and selects test files whose recorded code intersects the diff. We compare it with full suite (B1), changed-file (B2), changed-route (B3), file-import (CAD-A), three rule-based planners (CAD-B to CAD-D) and a coverage-based selector (B5).
3. **A differential access-control matrix probe**, a standard VAPT technique, run in-process on the repository's own apps. It derives operations from each app's OpenAPI document, enumerates identities and object ids, adds fixed probes for mass assignment, tenant leakage, cache headers, upload filenames and side effects of denied calls, and reports regressions against the parent version. It flagged all 50 injected faults and none of 12 controls; because the probe taxonomy mirrors the fault taxonomy this is partly by construction (Section VII).

**Status.** The work is exploratory. There are four app clusters, test suites of 3 to 7 files, and faults written by the authors. We do not report pooled statistics. The remainder of the paper follows the order background, approach, evaluation, threats, conclusion.

---

## II. Background and Related Work

**Regression test selection (RTS).** Dynamic RTS tools select tests whose recorded dependencies intersect a change. FineRTS (Liu et al., ISSTA 2023) works at method level for Java; JcgEks (Zhang et al., ASE 2024) combines file-level and method-level dependences and reports lower end-to-end time and fewer selected test classes than Ekstazi without safety loss on 1,000 CI revisions of 20 open-source projects. Greca et al. (ACM CSUR 2023) review the practical applicability of regression testing research. These works target functional JVM test suites; none applies selection to security-property tests of running web apps. Our B5 baseline and TRACE selector follow the same dynamic-dependency idea in Python and at test-file granularity.

**Security regression testing.** Felderer and Fourneret (2015) classify security regression testing approaches. Laverdière and Merlo (SANER 2018) and Laverdière et al. (IST 2021) detect *protection-impacting changes* in PHP applications statically; they identify which changes alter access-control protection, with 93.4% of the tracked root causes lying inside the identified changes in the 2021 study of WordPress and MediaWiki fix commits. They do not select tests or measure missed regressions. EvoTaint (Guo and Cai, TOSEM 2026) and incremental CodeQL (Szabó, FSE 2023) scope security *analysis* to changes and measure time against full re-analysis; both address static analysis, not dynamic test selection. Scrooge (Büsser et al., ICISSP 2025) detects changes in web applications but does not select tests. Our literature log (search date 2026-10-17, not an index sweep) found no peer-reviewed paper that selects security tests from web-app changes and reports verified-fault recall against a full rescan; this absence is a statement about our search, not a proof.

**Security of generated code.** BaxBench (Vero et al., 2025) and SusVibes (Zhao et al., arXiv 2512.03262) evaluate the security of code written by language models. We use agent-written patches only as a corpus to exercise our harness (Section V-D); we make no claim about agent fault rates.

**Access-control testing in VAPT.** Enumerating object ids across identities (BOLA/IDOR), calling privileged functions as ordinary users (BFLA), submitting privileged fields on create (mass assignment), checking tenant boundaries in list responses and inspecting cache headers on authenticated responses are routine penetration-testing steps. Our probe automates these in-process for apps in this repository. We do not propose them as new; the question we ask is whether they find faults that a hand-written oracle suite misses.

---

## III. Approach

### A. Applications and oracles

Four small FastAPI applications with seeded users and ASVS-style pytest property tests: A1 notes (7 test files), A2 tasks (3), A3 documents (4), A4 billing (3 files, 11 test functions). A4 is a frozen hold-out (`data/runs/A4_HOLD_OUT_FREEZE.json`): no selector rule was fit to its code, tests or fixtures, and it was evaluated once with the selectors unchanged. The pytest properties double as the verification oracle. They were written by the authors and are not independent of the benchmark designers (Section VII).

### B. Mutation benchmark

`scripts/make_mutants.py` and `scripts/make_mutants_multi.py` apply reversible source edits to the secure parent version. Each fault is labelled with an operator, a CWE and an ASVS control. A fault is *valid* when the parent passes all oracles and the child fails at least one; otherwise it is *invalid* (an oracle gap) and excluded from selector evaluation, and counted separately. Controls are benign edits (for example a version route, a comment, a field length) that should not be flagged. Injected faults are reported separately from any natural regression and never pooled with them.

### C. Selectors

- **B1** full suite. **B2** tests that touch changed files or are related to them. **B3** tests for routes changed relative to the parent's application model.
- **CAD-A** file-import: tests that import a changed file. **CAD-B** adds route mapping; **CAD-C** adds a security-context impact set (fixed rules recognising authentication and authorization paths); **CAD-D** adds re-selection from recorded history. These rules are constants; no learned weights.
- **B5** coverage-based: coverage.py contexts per test file, recorded on each parent (`scripts/build_coverage_maps.py`). If coverage data are missing the selector refuses to run rather than reporting a miss.
- **TRACE-F / TRACE-L** (`pipeline/trace_rts.py`): a standard-library tracer records, per test file on the parent, the set of source functions (F) or lines (L) executed. Given a diff, a test file is selected if its recorded set intersects the changed functions or lines. The map is built once per parent and cached. TRACE was designed after the CAD results on A1 had been seen, so A1 is a development set. The files of the selectors and coverage selector were hashed before any A2/A3 work (`data/runs/selector_freeze_a2a3.sha256`) and re-verified unchanged afterwards; A4 was evaluated once after the freeze.

Two metrics are reported at selection level: *hit* (the selected set contains at least one test file that fails on the child) and *mean files selected* (and, for A2 to A4, mean test functions run). A random selector at the same selected-set size gives the expected hit rate for matched cost. Hit is not detection by an executed test run, because we do not rerun the selected tests under each strategy in this analysis.

### D. Differential access-control matrix probe

`pipeline/authz_matrix.py` takes an application and its OpenAPI document and builds a matrix of operations by identities. Identities are: no token, an invalid token and an ordinary seeded user; object ids 1 to 3 are enumerated. A cell is *denied* if the response is 401/403/404-class; a regression is a cell that is denied on the parent and not denied on the child. Additional fixed probes: client-controlled privileged fields on create (mass assignment), tenant leakage in list responses, public cache headers on authenticated responses, upload filenames containing path separators, and "denied but already deleted" side effects. The probe makes calls only through the application object in-process. It issues no network traffic, scans no host other than the repository's own seeded applications and contains no exploit payloads.

---

## IV. Experimental Setup

All evaluations ran locally on the four repository apps (parents v0 and mutated children), on one Windows machine, with pytest as the oracle. Selection tables are in `data/runs/mutant_selection.md`, `mutant_selection_trace.md` and `heldout_a1.md` to `heldout_a4.md`; the probe table is in `data/runs/authz_eval.md`. Intervals are 95% Wilson intervals, as given in those files. We report per app and do not pool across apps, because we have four clusters. The coverage package (version 7.17.4) was installed into an isolated environment to run B5. Semgrep, OSV-Scanner, OWASP ZAP and nmap were not installed; we report no finding from any of them. Docker was not used.

---

## V. Evaluation

### A. Benchmark (contribution 1)

| App | Injected faults | Valid (fail a pytest oracle) | Invalid (oracle gap) | Controls |
|---|---|---|---|---|
| A1 | 13 | 13 | 0 | 3 |
| A2 | 10 | 9 | 1 (mass assignment) | 3 |
| A3 | 14 | 13 | 1 (cross-user document delete) | 3 |
| A4 | 13 | 12 | 1 (mass assignment) | 3 |

*Table I. Benchmark inventory (`mutant_validation*.csv`, `authz_eval.md`). Faults are authored; this is not a sample of real vulnerabilities.*

### B. Selection results (contribution 2)

Hits out of valid faults; Wilson 95% interval in brackets where the source gives one; mean test files selected on faults, out of suite size.

| Selector | A1 (dev, 7 files) | A2 (3 files) | A3 (4 files) | A4 (3 files) |
|---|---|---|---|---|
| B1 full suite | 13/13 [0.77, 1.00]; 7.00 | 9/9 [0.70, 1.00]; 3.00 | 13/13 [0.77, 1.00]; 4.00 | 12/12 [0.76, 1.00]; 3.00 |
| B2 changed-file | 10/13 [0.50, 0.92]; 2.92 | 0/9 [0.00, 0.30]; 0.11 | 1/13 [0.01, 0.33]; 0.62 | 3/12 [0.09, 0.53]; 0.42 |
| B3 changed-route | 0/13 [0.00, 0.23]; 0.00 | 0/9 [0.00, 0.30]; 0.00 | 0/13 [0.00, 0.23]; 0.00 | 0/12 [0.00, 0.24]; 0.00 |
| CAD-A file-import | 0/13 [0.00, 0.23]; 0.00 | 0/9 [0.00, 0.30]; 0.00 | 0/13 [0.00, 0.23]; 0.00 | 0/12 [0.00, 0.24]; 0.00 |
| CAD-B | 12/13 [0.67, 0.99]; 6.46 | 8/9 [0.57, 0.98]; 2.56 | 11/13 [0.58, 0.96]; 3.23 | 8/12 [0.39, 0.86]; 2.00 |
| CAD-C / CAD-D | 12/13 [0.67, 0.99]; 6.62 | 8/9 [0.57, 0.98]; 2.67 | 11/13 [0.58, 0.96]; 3.38 | 8/12 [0.39, 0.86]; 2.17 |
| B5 coverage | 13/13 [0.77, 1.00]; 7.00 | 9/9 [0.70, 1.00]; 3.00 | 13/13 [0.77, 1.00]; 4.00 | 12/12 [0.76, 1.00]; 3.00 |
| TRACE-F | 13/13 [0.77, 1.00]; 3.23 | 9/9 [0.70, 1.00]; 1.67 | 13/13 [0.77, 1.00]; 1.77 | 12/12 [0.76, 1.00]; 1.50 |
| TRACE-L | 13/13 [0.77, 1.00]; 3.69 | 9/9 [0.70, 1.00]; 1.67 | 13/13 [0.77, 1.00]; 1.77 | 12/12 [0.76, 1.00]; 1.50 |

*Table II. Selection-level hits and mean test files selected on injected faults. Source: `heldout_a1.md` to `heldout_a4.md`, `mutant_selection_trace.md`. A1 is a development set (TRACE designed after its CAD results); A2 and A3 were run with selectors frozen; A4 was run once. No pooled interval is given.*

**File-import and route rules miss almost everything.** CAD-A and B3 selected no test file for any valid fault on any app. B2 hit 10/13 on A1 but 0/9, 1/13 and 3/12 on A2, A3 and A4. This repeats on three further apps the failure mode that motivated the work: the tests that exercise the check do not import the module that contains it.

**Rule-based planners are better but app-dependent.** CAD-B/C/D hit 12/13, 8/9, 11/13 and 8/12 on A1 to A4. The misses cluster in two fault classes, relaxed authentication (A2, A3, A4) and removed upload path guards (A1, A3). On A4, they also missed the ownership-helper deletion, the inverted ownership comparison and the role-check removal (4 misses: 01-idor-helper, 02-invert-owner-compare, 10-bfla-require-finance, 12-unauth-fallthrough). The project's analysis attributes these to the ownership check living in `app/billing/policy.py` and `app/kernel/deps.py`, paths the fixed security-context rules do not recognise; we have not verified this attribution by an ablation.

**B5 as implemented is complete but costs the full suite.** B5 selected every test file on every fault and control. On these small apps every test file touches every guard-bearing source file, so file-level coverage cannot discriminate. We did not run a line-level coverage selector through coverage.py; TRACE-L is the closest analogue, and it is not B5.

**TRACE selected a failing test on every valid fault at lower cost.** On A1 to A4 TRACE-F selected 3.23, 1.67, 1.77 and 1.50 files on average, against 7, 3, 4 and 3 for the full suite, and on A4 ran 5.9 of 11 test functions on average. Table III shows the hit rate a random selector of the same size would be expected to reach, which is the relevant reference at this scale.

| App | TRACE-F mean files | Random at same k, expected hit | TRACE-F mean files on controls |
|---|---|---|---|
| A1 | 3.23 of 7 | 0.591 | 6.00 |
| A2 | 1.67 of 3 | 0.778 | 2.67 |
| A3 | 1.77 of 4 | 0.551 | 3.00 |
| A4 | 1.50 of 3 | 0.667 | 2.67 |

*Table III. Matched-cost random baseline and benign-control cost for TRACE-F (TRACE-L controls: 7.00, 3.00, 4.00, 3.00 files). Source: `mutant_selection_trace.md`, `heldout_a*.md`.*

Two observations temper the TRACE result. First, the intervals for 9/9 to 13/13 hits are wide: the lower bounds are 0.70 to 0.77. Second, on benign controls TRACE selects almost as many files as the full suite (for example 6.00 and 7.00 of 7 on A1; 3.00 and 4.00 of 4 on A3 for TRACE-F and TRACE-L) while CAD-B selected 1.33 of 4 files on A3 controls and 0.67 of 3 on A4 controls. The authors' reading is that module-level edits such as a docstring change run in every test; we did not test this by fixing the selector. Precision on benign changes is therefore currently worse for TRACE than for some rule-based planners, and the cost advantage on injected faults should not be read as an advantage on arbitrary diffs.

### C. Access-control matrix probe (contribution 3)

| App | Faults | Pytest-valid | Probe detects | Probe only (oracle gap filled) | Probe blind | Controls flagged |
|---|---|---|---|---|---|---|
| A1 | 13 | 13 | 13 | 0 | 0 | 0 of 3 |
| A2 | 10 | 9 | 10 | 1 (mass assignment) | 0 | 0 of 3 |
| A3 | 14 | 13 | 14 | 1 (cross-user document delete) | 0 | 0 of 3 |
| A4 | 13 | 12 | 13 | 1 (mass assignment) | 0 | 0 of 3 |

*Table IV. Probe versus pytest oracles. Source: `data/runs/authz_eval.md`. Detection means at least one regression versus the parent. No probe violation was recorded on any parent.*

The probe found all 50 faults, including the three that the hand-written suites could not fail, and flagged none of 12 controls. We interpret this narrowly. The probe's classes (skip guard, tenant filter, mass assignment, cache header, upload filename, side effect) were written with the same taxonomy as the fault operators, so near-complete detection is partly by construction and says little about power against faults outside the taxonomy. The two defensible claims are that its operations come from OpenAPI rather than from the authored pytest files, and that it exposed three oracle gaps that validation of the benchmark had revealed. We did not evaluate a change-aware restriction of the probe to the cells that a diff touches; that is the natural next step and is not done here.

### D. Agent patches (a harness exercise, not an evidence base)

A separate corpus holds 200 non-empty patches from two coding-agent providers across A1 to A4 (inventory `data/runs/agent_inventory.json`; `docs/WHAT_IS_REAL.md`). Running each patch against its app's oracles (`data/runs/agent_oracle_results.csv`), 89 applied and ran (84 from one provider and 5 from the other), 111 failed to apply (95 from the second provider), and one patch (an A3 upload change) newly failed two oracles. That patch has not been reviewed by a human. No human labelled any of the 200 patches, so none enters the selection analysis and no rate of agent-introduced regressions can be inferred. A patch that fails to apply tells us nothing about security, and the count of non-applying patches mainly reflects patch formatting by the second provider.

An earlier agreement check between two labellers on six transitions reported kappa = 1.00; both labellers were LLM stand-ins, not people, so we do not present it as inter-rater reliability. Human double labelling of an audit sample has not been done.

---

## VI. Discussion

At this scale the most robust observation is negative: selection rules that look at the diff's file names, imports or routes lose the test that guards the changed code, and they did so on all four apps. The most promising observation is that tracing what each test actually executes recovers every authored fault at about half the files of the full suite on the evaluated apps (mean selected files at 1.50 to 3.23, against suites of 3 to 7). Whether this holds for larger suites, for natural changes and for faults written by others is open. Because the suites are tiny, any selector that picks one file out of three already has high chance recall, as the matched-cost random column shows (0.55 to 0.78). The coverage-based B5 result shows a granularity effect: at file level it is exactly as costly as running everything. The probe complements the selectors rather than competing with them: it needs no hand-written oracle for the classes it covers, which is where selection evaluation was limited by the suite rather than by the selector.

---

## VII. Threats to Validity

**Authored faults and probe taxonomy.** All 50 faults were written by the project authors, with knowledge of the code and of the oracles. The probe's fault classes mirror the operator taxonomy, so its detection of all 50 faults is partly by construction. Independent fault authors, or real regressions, are needed for any claim of general detection power.

**Development set and designer knowledge.** TRACE was designed after the A1 selection results were seen; A1 results are development-set results. A2 and A3 were evaluated with selector files frozen by hash, and A4 once; this limits tuning on those apps but does not remove the authors' prior familiarity with the operator classes and apps.

**Oracle independence.** The pytest oracles that define "valid" were written by the same authors who designed the faults and selectors. B1 recall is 1.00 by construction. The selection hit also depends on the oracle suite: where no oracle fails, a fault cannot be evaluated, which excluded three faults.

**Selection-level hit is not detection.** We count whether a selected test file fails on the child, not whether running the selected set under each strategy detected the fault in a full end-to-end run.

**Cost measures.** Cost is mean test files (and, for A2 to A4, test functions) selected, not wall-clock. TRACE's tracing overhead on the parent and the cost of building the map are not part of the comparison.

**External validity.** Four small FastAPI apps, tiny suites (3 to 7 files), one framework. Wilson intervals for a perfect hit rate on 9 to 13 faults still extend down to 0.70 to 0.77. We do not pool apps and do not offer a clustered interval, because four clusters do not support one. No result generalises to other frameworks or to larger codebases.

**Controls.** Benign controls are three per app and chosen by the authors; they do not estimate false-selection or false-alarm rates in practice. TRACE selects nearly all files on controls that change module-level code.

**Probe scope.** The probe runs in-process against the repository's own seeded apps. It performs no network scanning and says nothing about deployed systems.

**Tooling.** Semgrep, OSV-Scanner, OWASP ZAP and nmap were not run (binaries not installed); no finding from them is reported, and skipped must not be read as clean. Docker was not run.

**Agent corpus.** The 200 patches are unlabeled, and only 89 applied. They are not evidence of agent regression rates. The earlier kappa came from two LLM stand-ins.

---

## VIII. Conclusion

On four small FastAPI apps and 47 valid injected authorization faults, selecting security tests by import or route overlap with the diff selected no relevant test for nearly all faults. A selector that follows what tests execute (TRACE) selected a failing test for every valid fault on every app at fewer files than the full suite, and a differential access-control matrix flagged all 50 faults and three that the hand-written oracles could not fail. The evidence is exploratory: authored faults, a development app, tiny suites, selection-level hits and no pooled inference. Next steps in order: faults written by people other than the authors; additional applications beyond four; end-to-end reruns of the selected tests; a change-aware restriction of the matrix probe; a line-level coverage baseline; and human labelling of an audit sample.

---

## Data Availability Statement

Code, the four applications, mutation scripts, selectors, the probe, validation CSVs and selection tables (`data/runs/`) are in the artifact repository `[URL withheld for review]`. The 200 agent patches are included with `unlabeled` sidecars. API keys and raw run logs are excluded. All commands operate on isolated copies of repository apps in-process or on loopback only; nothing scans an external host. Selector freeze hashes: `data/runs/selector_freeze_a2a3.sha256`; hold-out record: `data/runs/A4_HOLD_OUT_FREEZE.json`.

---

## References

[1] M. Felderer and E. Fourneret, "A systematic classification of security regression testing approaches," *Int. J. Softw. Tools Technol. Transfer*, 2015. *(Carried over from the project literature log; title and venue to be re-verified.)*
[2] M.-A. Laverdière and E. Merlo, "Detection of protection-impacting changes during software evolution," in *Proc. SANER*, 2018, doi:10.1109/SANER.2018.8330230.
[3] M.-A. Laverdière, K. Julien, and E. Merlo, "RBAC protection-impacting changes identification: A case study of the security evolution of two PHP applications," *Inf. Softw. Technol.*, vol. 139, 2021, doi:10.1016/j.infsof.2021.106630.
[4] Y. Liu, J. Zhang, P. Nie, M. Gligoric, and O. Legunsen, "FineRTS," in *Proc. ISSTA*, 2023, pp. 664-676. *(Full title to be confirmed.)*
[5] G. Zhang, L. Liu, Z. Chen, and J. Wang, "Hybrid regression test selection by integrating file and method dependences," in *Proc. ASE*, 2024, pp. 1557-1569, doi:10.1145/3691620.3695525.
[6] R. Greca, B. Miranda, and A. Bertolino, "State of practical applicability of regression testing research: A live systematic literature review," *ACM Comput. Surv.*, vol. 55, no. 13s, art. 274, 2023, doi:10.1145/3579851.
[7] J. Guo and H. Cai, "EvoTaint: Incremental static taint analysis of evolving Android apps," *ACM Trans. Softw. Eng. Methodol.*, vol. 35, no. 4, art. 99, 2026, doi:10.1145/3743132.
[8] T. Szabó, "Incrementalizing production CodeQL analyses," in *Proc. ESEC/FSE (Industry)*, 2023, doi:10.1145/3611643.3613860.
[9] F. Büsser, J. Kressebuch, M. Ochoa, V. Zahnd, and A. Trammell, "Scrooge," in *Proc. ICISSP*, vol. 2, 2025, pp. 48-59, doi:10.5220/0013139600003899. *(Full title to be confirmed.)*
[10] M. Vero et al., "BaxBench: Can LLMs generate correct and secure backends?" *PMLR* 267, arXiv:2502.11844.
[11] S. Zhao et al., "SusVibes," arXiv:2512.03262. *(Cite the v4/ICML numbers if quantities are used.)*

---

## Claims checklist (every numeric claim and its source file)

| Claim | Source |
|---|---|
| 4 apps; test files A1 7, A2 3, A3 4, A4 3; A4 11 test functions | `data/runs/heldout_a1.md` to `heldout_a4.md` |
| 50 faults: A1 13, A2 10, A3 14, A4 13; valid 13, 9, 13, 12; 3 controls per app | `data/runs/authz_eval.md`; `data/runs/heldout_a*.md`; `data/runs/mutant_validation*.csv` (row counts 16, 13, 17, 16 including controls) |
| 10 distinct operator classes in the benchmark | `data/runs/mutant_validation*.csv` (operator column, kind = mutant) |
| Invalid: A2 and A4 mass assignment, A3 cross-user document delete | `data/runs/heldout_a2.md`, `heldout_a3.md`, `heldout_a4.md`; `authz_eval.md` |
| Selector hits, Wilson intervals, mean files (Table II) | `data/runs/heldout_a1.md` to `heldout_a4.md` |
| TRACE-F/L A1 3.23 and 3.69 files; random expected 0.591 and 0.646; A1 controls 6.00 and 7.00 | `data/runs/mutant_selection_trace.md`, `heldout_a1.md` |
| A2, A3, A4 TRACE means 1.67, 1.77, 1.50; random 0.778, 0.551, 0.667; controls 2.67/3.00, 3.00/4.00, 2.67/3.00 | `data/runs/heldout_a2.md`, `heldout_a3.md`, `heldout_a4.md` |
| A4 TRACE 5.9 of 11 test functions | `data/runs/heldout_a4.md` |
| CAD-B controls 1.33 of 4 (A3), 0.67 of 3 (A4) | `data/runs/heldout_a3.md`, `heldout_a4.md` |
| A4 CAD miss list (four faults) | `data/runs/heldout_a4.md` |
| B5 selects 100% of files; coverage 7.17.4; no line-level coverage run | `docs/Q2_PIVOT_PLAN.md` section 11c; `data/runs/heldout_a*.md` |
| Selector freeze (hash file) before A2/A3; A4 once | `data/runs/selector_freeze_a2a3.sha256`; `data/runs/A4_HOLD_OUT_FREEZE.json`; `docs/Q2_PIVOT_PLAN.md` sections 11b, 11d |
| Probe results (Table IV); no parent violations | `data/runs/authz_eval.md`; `docs/Q2_PIVOT_PLAN.md` section 11e |
| 200 agent patches; 89 ran (84 and 5); 111 failed to apply (95 from second provider); 1 patch newly failed 2 oracles | `data/runs/agent_oracle_results.csv`; `docs/Q2_PIVOT_PLAN.md` section 11; `docs/WHAT_IS_REAL.md` |
| kappa = 1.00 on 6 items by two LLM stand-ins (not reliability) | `labeling/agreement.md` |
| Related work figures (JcgEks 1,000 revisions and 20 projects; PIC 93.4%) | `docs/literature-matrix.md` (A3, A13) |
| No Docker, no Semgrep/OSV/ZAP/nmap findings | `docs/WHAT_IS_REAL.md`; `docs/Q2_PIVOT_PLAN.md` section 11e |
