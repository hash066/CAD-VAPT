# Denial-Witness Stack Dependence: Selecting Security Regression Tests by Where an Application Denied a Request, with a Differential Access-Control Probe

*DRAFT v2, status: exploratory. Target format: IEEE conference or journal, two-column, 8 to 10 pages (convert to IEEEtran before submission). Authors, affiliation and repository URL are placeholders.*

**[Author One], [Author Two]** ([affiliation withheld]), [email withheld]

---

## Abstract

When a developer or coding agent changes a web service, teams want to rerun only the security tests the diff affects. We study this for access-control regressions in small FastAPI applications. We propose Denial-Witness Stack Dependence (DWS): on the parent version it records the call stack of every HTTP 401/403 denial each test function witnesses, and it selects the witnessing tests when a diff changes a function on such a stack, falling back to line-level trace selection otherwise. At test-function granularity on four apps (8 to 17 test functions each) with 47 valid author-written faults, the full suite, a line-level trace selector (TRACE-L-fn) and DWS all reach 47/47 hits, so recall does not separate them. DWS selected fewer functions than TRACE-L-fn on faults on every app (for example 4.23 against 7.38 on A1, 1.50 against 2.50 on A4), but on benign controls it still selected 6 to 12 functions per app. We also describe a differential access-control matrix probe, whose change-aware variant ran 55.4% to 78.8% fewer cells and lost 2 of 50 faults. One author team wrote the faults, oracles, probe and selectors, so all results are exploratory and unpooled.

**Keywords:** security regression testing, regression test selection, access control, BOLA/IDOR, mutation, FastAPI.

---

## I. Introduction

Authorization faults, such as a deleted ownership check or a route that lost its authentication dependency, are easy to reintroduce when code changes, including when a coding agent changes it. A property test of the form "user A is denied on user B's object" reaches the guard through an HTTP route. Such a test usually imports the application factory, not the module where the check lives. A selector that chooses tests by import or route overlap with the diff can then select nothing for a change that deletes the check. In this paper we ask how often that happens, which selection rules avoid it, and what each rule costs in tests run.

Generic dynamic regression test selection (RTS) already solves the safety half of this problem: tests that executed a changed line are selected. Its weakness for access control is cost. The authentication dependency runs in nearly every test, so a change to it selects nearly every test. Our observation is narrower. A test can only reveal that a guard was removed or weakened if, on the parent version, it saw that guard deny a request. A test that ran the guard only on its allow path cannot fail because the guard is gone.

We do not claim a new detection capability for unknown vulnerabilities, and we do not claim a rate at which developers or agents introduce faults. We evaluate selection on a controlled, author-written benchmark and report where each selector fails or ties.

**Contributions.** Each is limited to what the data in this repository support.

1. **DWS, a selector keyed on denial call stacks.** To our knowledge, we are the first to select regression tests using the call stacks at which a web application raised an authorization denial (HTTP 401/403), falling back to line-level trace selection. Prior security-specific RTS (Hwang et al., ASE 2012) selects on access-control policy diffs, and generic RTS (Ekstazi, STARTS, FineRTS) selects on coverage dependencies. We do not claim trace or line-level selection as new, and we do not claim the first security RTS. This is based on a limited search (Section II).
2. **A function-level comparison of DWS, TRACE-L-fn and the full suite** on four small apps. All three reach 47/47 hits. The finding concerns cost: DWS selected fewer functions than TRACE-L-fn on faults on all four apps, and ties with it on fault classes that produce no denial.
3. **A differential access-control matrix probe with a change-aware mode.** We combine, in one regression harness, an OpenAPI-derived identity x operation x object-id matrix evaluated on parent and child commits (flagging denied-to-allowed flips) with a change-aware mode that runs only operations whose handler code is reached by the diff. The matrix and the techniques it implements are standard VAPT practice (Section IV-B). Only the change-aware selection of operations, driven by a code diff, looked unoccupied in our limited search.
4. **A mutation benchmark of authorization faults.** We contribute a benchmark of seven authorization-fault mutation operators (skip guard, delete ownership check, invert comparison, remove tenant filter, move check after side effect, relax authentication, mass assignment) instantiated on small FastAPI applications. The benchmark also contains three further classes (delete role check, add public cache header, remove path guards). We do not claim first authorization mutation operators or first security mutant benchmark.

**Status.** The work is exploratory. There are four apps, suites of 8 to 17 test functions, and faults, oracles, probe and selectors written by one team. We report per app and do not pool. The paper follows the order: background, problem, approach, evaluation, threats, discussion, conclusion.

---

## II. Background and Related Work

**Regression test selection.** Class-level dynamic RTS (Ekstazi) and static RTS (STARTS) select tests by dependency on changed classes; FineRTS adds method-level granularity (Liu et al., ISSTA 2023). JcgEks (Zhang et al., ASE 2024) combines file-level and method-level dependences and reports lower end-to-end time and fewer selected test classes than Ekstazi without safety loss on 1,000 CI revisions of 20 open-source projects. Greca et al. (ACM CSUR 2023) review the practical applicability of regression testing research. HyRTS, TestSage and RTS++ are further selectors we know only from a search summary. These works target functional test suites, mostly on the JVM. We did not compare against pytest-testmon or any other deployed Python RTS tool (Section VII). Our TRACE-L-fn baseline records executed lines per test function and is a stand-in for line-level coverage selection; we claim nothing new for it.

**Security-specific RTS.** Hwang et al. (ASE 2012) select system tests after XACML-style policy changes using rule-test correlation from mutation analysis and the policy diff. Huang et al. (ISA 2009) do selective regression testing for RBAC systems (we saw a bibliographic record only). Both work on policy-level changes, not on application code, and neither uses runtime denial call stacks. Felderer and Fourneret (2015) classify security regression testing approaches. Laverdière and Merlo (SANER 2018) and Laverdière et al. (IST 2021) detect protection-impacting changes in PHP applications statically; they do not select tests. EvoTaint (Guo and Cai, TOSEM 2026) and incremental CodeQL (Szabó, FSE 2023) scope static analysis to changes. Scrooge (Büsser et al., ICISSP 2025) detects changes in web applications but does not select tests. Our searches for selection keyed on 401/403 denial stacks found nothing. This describes a limited search (12 web searches, not an index sweep, log in `docs/novelty_prior_art.md`, and an earlier log dated 2026-10-17), not a proof of absence.

**Differential and matrix-based access-control testing.** AuthMatrix (Burp) is a tester-defined users x roles x requests matrix; Autorize and Auth Analyzer replay requests with a lower-privileged session. Xiang et al. (ACtests, arXiv 2505.12770, not peer reviewed as far as we saw) run requests under the old and new access-control configuration and report allow/deny flips; this is the closest precedent for flagging flips across versions, but it targets configuration changes. Noseevich and Petukhov (AcCoRuTe, 2011 workshop, unconfirmed) did differential access analysis per state. OpenAPI-driven BOLA/IDOR and mass-assignment testing exist as research (Corradini et al., ICSE 2023; LightMass, EASE 2024, unconfirmed) and as tools (apidor, peerigon access-control-testing, Trickest, Unit 42 BOLABuster, Escape). RESTler's security checkers (Godefroid et al., ICST 2020, unconfirmed) include a namespace rule that is a tenant-isolation check and a use-after-free checker. We therefore do not present the identity x operation matrix, OpenAPI-driven BOLA/IDOR probing, mass-assignment detection, tenant-leak checks or differential allow/deny comparison as new. We found no work on a code-diff-driven change-aware variant, on cache-header probes or on upload-filename probes as a regression suite, in a limited search.

**Authorization mutation.** AutoMutSec defines ten authorization-specific mutation operators for Spring Security annotations and configuration (year unconfirmed). Martin and Xie (NCSU TR-2006-12) and Xu et al. (SACMAT 2020) mutate XACML policies. SecMutBench (a Hugging Face dataset; no paper confirmed) offers 339 Python samples across 30 CWE types with 1,869 pre-generated security mutants. Mutation Analysis for Security (arXiv 1309.6149, authors unconfirmed) frames removal of authentication and access-rights checks as security mutants. We have not checked whether any of our operators is already among AutoMutSec's ten.

**Security of generated code.** BaxBench (Vero et al., 2025) and SusVibes (Zhao et al., arXiv 2512.03262) evaluate the security of model-written code. We use agent-written patches only to exercise our harness (Section V-E) and make no claim about agent fault rates.

---

## III. Problem and Threat Model

**Setting.** A web service has a parent version v0 whose security property tests pass, and a child version v1 produced by a developer or a coding agent. A security gate must decide, from the diff, which tests to run. The property tests are pytest functions that call the app through an in-process HTTP test client.

**Regression of interest.** An access-control regression is a change after which a request that v0 denied (401, 403, or a 404 used as denial) is served, or after which a protection that v0 provided (tenant filter, privileged-field filter, cache headers, upload filename check) no longer holds. Examples: a deleted ownership check, an inverted ownership comparison, a route that lost its authentication dependency, a handler that deletes the object before it denies the request.

**Adversary and scope.** There is no external attacker in this study. The threat is an unintended edit that weakens a guard. We model it with single-site source edits (Section IV-C). Everything runs in-process on the repository's own seeded apps. No network scan, no exploit payload, no third-party host.

**Selection goal.** Safety first: select every test that would fail on v1 because of the regression. Cost second: select few tests. We measure safety as selection-level hit (the selected set intersects the oracle tests that fail on v1) and cost as test functions selected. A hit is not a rerun detection.

---

## IV. Approach

### A. Denial-Witness Stack Dependence (DWS)

**Intuition.** Coverage and trace RTS select every test that executed a changed line. For access control this over-selects. A test can only reveal that a guard was removed if it witnessed a denial at that guard on v0.

**Baseline recording (on v0, per test file in one child process).** A small pytest plugin tags the current test via `pytest_runtest_protocol`. We use `sys.settrace` and `threading.settrace`, because the test client runs the app in another thread.

1. For each test function, record the set of executed lines in files under `<app>/app`.
2. For each test function, record every denial event. A denial event is the construction of `starlette.exceptions.HTTPException` (the base class of `fastapi.HTTPException`, so one patch sees both) with status 401 or 403. Each event stores the stack of in-app frames: relative file, function name, first line, body-start line and end line.
3. State shared across the tests of a file (session, module and class-scoped fixtures, collection-time imports, last-test teardown) goes to a shared bucket that we attribute to every test of that file. Without this, lines of `create_app()` would be credited only to the first test of the file, which is unsound at function granularity. It is conservative and costs some precision.

**Selection on a diff (v0 to v1).** We use `changed_regions` from `pipeline/trace_rts.py`.

```
select(diff):
  if a file is added or removed, or a changed line is module-level
     (outside every def/class):                     return ALL tests
  S = {}
  for each changed line l, attributed to its innermost def/class f in v0:
      if body(f) appears as a frame on the stack of some witnessed
         denial event:                              # tier 1
          S += { tests that witnessed such an event }
      else:                                         # tier 2
          S += { tests that executed line l }       # TRACE-L
  return S
```

**Safety argument.** Claim: for a v1 that differs from v0 only inside function bodies, if a test T passes on v0 and fails on v1 because an access-control property broke, then T is selected, provided three assumptions hold.

- A1: guards signal denial by raising a 401/403 `HTTPException`, and the property under test is "request X is denied".
- A2: the decision to deny depends only on code on the call stack of the denial event (the guard predicate, its callers, the auth dependency) and on data the tests hold fixed.
- A3: the tests are deterministic enough that the baseline run shows the same denials.

Under A1 and A2, T can only observe a lost denial if its v0 run contained a denial event. That event's outcome is a function of the code on its stack. A behaviour change is therefore either in a frame of that stack (tier 1 selects T) or in code on no denial stack, which tier 2 handles with line-level coverage by T. A test that never witnessed a denial and never executed a changed line cannot change behaviour. This is an argument, not a mechanised proof, and it has not been tested outside the benchmark.

**Where DWS is unsound or no better than TRACE-L.** These cases come from `docs/DWS_ALGORITHM.md`.

- Faults that produce no denial on v0 (data scoping such as a removed tenant filter, path guards that return 400, mass assignment, cache headers) get no tier-1 protection. They fall to tier 2, so DWS is then exactly as precise and as safe as TRACE-L, not better.
- A dependency 401/403 stack contains the dependency function but not the route handler. A fault that removes `Depends(auth)` from a handler signature is a change in the handler, which is on no 401 stack, so it falls to tier 2. No current mutant exercises this case, and no unit test covers it.
- Frames of lambdas and dynamically created functions are not resolved to a span, so a fault there reaches only tier 2.
- Attribution is by innermost function; a change inside a closure defined in an on-stack function is attributed to the closure.
- Denials produced by non-`HTTPException` paths (custom exception handlers, middleware returning `Response(status_code=403)`) are not witnessed.
- Any function-body change in a stack function, including a comment, selects all its witnesses.
- Dynamic dispatch and test non-determinism are covered only as well as the single baseline run.
- DWS is security-specific only through step 2 (the 401/403 trigger). We have not shown it beats pytest-testmon or a coverage.py context selector, because we did not run them.

### B. Differential access-control matrix probe and its change-aware variant

**Probe.** `pipeline/authz_matrix.py` reads an app's OpenAPI document and builds a matrix of operations by identities. Identities are: no token, an invalid token and an ordinary seeded user. Object ids 1 to 3 are enumerated. A cell is denied if the response is 401/403/404-class. A regression is a cell denied on v0 and not denied on v1, or a fixed probe that passes on v0 and fails on v1. Fixed probes cover privileged fields on create, tenant leakage in list responses, public cache headers on authenticated responses, upload filenames with path separators, and "denied but already deleted" side effects. Calls go only through the application object in-process.

**Change-aware variant.** `pipeline/authz_change_aware.py` records a per-operation line trace on v0 once, takes the function-level diff from `pipeline/trace_rts.py`, and runs only the cells (and static probes) of operations whose handler code the diff reaches. Module-level changes and added or removed files select all operations. The baseline trace uses one valid filename for upload operations, which explains the two lost faults (Section V-D).

Table I lists the VAPT techniques the probe implements, as recorded in `docs/VAPT_TECHNIQUES.md`.

| # | Technique | Maps to | Standard practice? |
|---|---|---|---|
| 1 | OpenAPI attack-surface enumeration | OWASP WSTG info gathering | Yes |
| 2 | Identity x operation x object-id access-control matrix | ASVS V4.1, V4.2; WSTG authorization testing | Yes (AuthMatrix, Autorize) |
| 3 | Object-id enumeration, ids 1 to 3 (BOLA/IDOR) | API1:2023; CWE-639 | Yes |
| 4 | Low-privilege user on admin/manager routes (BFLA) | API5:2023; CWE-285 | Yes |
| 5 | Unauthenticated sweep, invalid-token handling | ASVS V2.1; CWE-306 | Yes |
| 6 | Mass-assignment probe (privileged fields on create) | API3:2023; CWE-915 | Yes (Corradini et al.; LightMass) |
| 7 | Tenant-isolation probe on list endpoints | ASVS V4.2.1; CWE-639 | Yes (RESTler namespace rule) |
| 8 | Cache-control check on authenticated responses | ASVS V8.2; CWE-525 | Routine pentest step; no prior regression-suite use found |
| 9 | Upload-filename probe (path separators, traversal names) | ASVS V12.3; CWE-22 | Routine pentest step; no prior regression-suite use found |
| 10 | Delete-before-deny side-effect check | CWE-639 variant | Related to RESTler checkers; different property |
| 11 | Differential run on parent and child, flag denied-to-allowed | security regression testing | Concept in ACtests (configuration changes) |
| 12 | Change-aware probing from a code diff | this project | The only part that looked unoccupied |

*Table I. Techniques implemented by the probe. Mappings are copied from `docs/VAPT_TECHNIQUES.md` and `docs/novelty_prior_art.md`. The ASVS requirement numbers were not independently verified against the ASVS text (the prior-art check did not search ASVS), so they are to be re-verified. Also in the repository but not in this table: techniques 13 to 15 of that file (mutation testing, pytest oracles, static diff analysis); technique 15 has unit tests only and no evaluation on data, so we do not call it evaluated.*

**What is standard and what is new.** Techniques 1 to 11 are standard or have close precedent. We do not propose them. The narrow addition is technique 12, together with the code-diff (rather than configuration) trigger. Scanners wired into the repository's `--retest` command (Semgrep, OSV-Scanner, OWASP ZAP, nmap) were not installed, so they were skipped, and we report no finding from them. Nessus is not started by the tool. External-facing scanning, exploit development, credential attacks, payload fuzzing, SQL injection exploitation and JWT signature attacks were not done.

### C. Mutation benchmark of authorization faults

`scripts/make_mutants.py` and `scripts/make_mutants_multi.py` apply reversible source edits to the secure parent. Each fault has an operator label, a CWE and an ASVS control. A fault is valid when the parent passes all oracles and the child fails at least one; otherwise it is invalid (an oracle gap), excluded from selector evaluation and counted separately. Controls are benign edits (a version route, a comment, a field length, a docstring) that should not be flagged.

The benchmark holds 50 faults, 47 of them valid, and 12 controls. Ten operator classes appear. The distribution is skewed: according to the critical review, which computed it from the validation CSVs, skip-guard-on-route accounts for 19 of 50 faults, one class (add-public-cache-header) has one fault, and the rest range from 2 to 5. Faults are single or double textual edits of classes the oracles were written to check. Faults that no oracle catches are excluded by construction (three were). Section VII discusses what this means for the results.

### D. Selectors compared

- **B1** full suite. **B2** changed-file. **B3** changed-route. **CAD-A** file-import: a test is selected if its own source text references a changed file (a direct reference check, not a transitive import closure). **CAD-B** adds route mapping, **CAD-C** a security-context impact set (fixed rules), **CAD-D** re-selection from recorded history. **B5** file-level coverage.py contexts per test file (coverage 7.17.4). **TRACE-F / TRACE-L** record executed functions or lines per test file. **TRACE-L-fn** is the same line-level selection over per-test-function line sets. **DWS** as above.
- B3 selects by changed routes; a fault that edits a handler body, helper or dependency does not change the route set, so B3 scores 0 on every injected fault by definition. CAD-C and CAD-D produce identical rows on this benchmark, so the history component adds nothing here.
- The earlier file-level selectors (B1 to B5, CAD, TRACE-F/L) were evaluated at test-file granularity. DWS and TRACE-L-fn were evaluated at test-function granularity (pytest node ids), which is the finer unit and the one that matters for a gate.

---

## V. Evaluation

### A. Setup

Four FastAPI apps with seeded users and ASVS-style pytest property tests: A1 notes (7 test files, 16 test functions), A2 tasks (3 files, 8 functions), A3 documents (4 files, 17 functions), A4 billing (3 files, 11 functions). All runs were local, on one Windows machine, with pytest as the oracle. Intervals are 95% Wilson intervals, as given in the data files. We do not pool across apps. Hit means the selected set intersects the oracle ids that failed on the child; it is not a rerun. Semgrep, OSV-Scanner, OWASP ZAP and nmap were not run, and Docker was not used.

**Research questions.**

- RQ1: At test-function granularity, what recall and cost do DWS, TRACE-L-fn and B1 reach on valid faults and on benign controls?
- RQ2: How does the matrix probe compare with the hand-written oracles?
- RQ3: What does the change-aware probe save, and what does it lose?
- RQ4: What do the 200 agent patches show when run against the oracles?

**Protocol and its weaknesses.** DWS was developed and debugged on A1 only. The DWS code was then frozen by hash (`data/runs/dws_freeze.sha256`, covering `pipeline/dws_rts.py` and `pipeline/trace_rts.py`). A2, A3 and A4 were each run once with the frozen code, with no bug fix or repeated run afterwards. The only change after the first full A1 evaluation was a wrong line-number fixture in the unit test file. The earlier selector freeze (`selector_freeze_a2a3.sha256`) passes verification. We call A2 to A4 a frozen-selector replication, not a held-out test, for the reasons in Section VII. A1 is a development set and is shown separately from the other apps.

### B. Benchmark inventory

| App | Injected faults | Valid | Invalid (oracle gap) | Controls |
|---|---|---|---|---|
| A1 (dev) | 13 | 13 | 0 | 3 |
| A2 | 10 | 9 | 1 (mass assignment) | 3 |
| A3 | 14 | 13 | 1 (cross-user document delete) | 3 |
| A4 | 13 | 12 | 1 (mass assignment) | 3 |

*Table II. Benchmark inventory (`authz_eval.md`, `heldout_a*.md`). Faults are author-written; this is not a sample of real vulnerabilities. On A1 the oracle suite was extended with mass-assignment and cache-header tests (`test_mass_assign.py`, `test_cache_headers.py`) after the faults were written, which closed the gap that stayed open on A2 and A4. A1 numbers for faults 11 and 12 should be read with that deviation in mind.*

### C. RQ1: selection at test-function granularity

| App (functions; with denial witness) | Mutants | B1 hits | TRACE-L-fn hits | DWS hits [Wilson 95%] | B1 mean mut/ctl | TRACE-L-fn mean mut/ctl | DWS mean mut/ctl |
|---|---|---|---|---|---|---|---|
| A1 dev (16; 7) | 13 | 13 | 13 | 13 [0.772, 1.000] | 16.00 / 16.00 | 7.38 / 16.00 | 4.23 / 12.00 |
| A2 (8; 4) | 9 | 9 | 9 | 9 [0.701, 1.000] | 8.00 / 8.00 | 2.44 / 8.00 | 1.33 / 6.00 |
| A3 (17; 8) | 13 | 13 | 13 | 13 [0.772, 1.000] | 17.00 / 17.00 | 3.92 / 17.00 | 1.77 / 12.00 |
| A4 (11; 6) | 12 | 12 | 12 | 12 [0.757, 1.000] | 11.00 / 11.00 | 2.50 / 11.00 | 1.50 / 8.33 |

*Table III. Hits on valid faults and mean test functions selected on faults (mut) and on benign controls (ctl). Source: `data/runs/dws_summary.md`, `dws_a1.md` to `dws_a4.md`. Not pooled.*

Recall does not separate the selectors. B1, TRACE-L-fn and DWS hit 47 of 47 valid faults (the pooled count is given in `dws_summary.md`; it is a sum of four per-app results, not an interval). Any claim for DWS therefore concerns cost.

On faults, DWS selected fewer functions than TRACE-L-fn on every app: 4.23 against 7.38 on A1, 1.33 against 2.44 on A2, 1.77 against 3.92 on A3, 1.50 against 2.50 on A4. Against the full suite it selected 4.23 of 16, 1.33 of 8, 1.77 of 17 and 1.50 of 11 functions. The saving depends on the operator (Table IV).

| Operator class | TRACE-L-fn vs DWS, mean functions selected |
|---|---|
| relax-authentication (n=1 per app) | A1 15.0 vs 2.0; A2 7.0 vs 1.0; A3 16.0 vs 2.0; A4 10.0 vs 2.0 |
| skip-guard-on-route (n = 4, 3, 5, 6) | A1 2.5 vs 1.2; A2 1.7 vs 1.0; A3 2.2 vs 1.0; A4 1.3 vs 1.0 |
| move-check-after-side-effect (n=1 per app) | A1 16.0 vs 1.0; A2 1.0 vs 1.0; A3 1.0 vs 1.0; A4 1.0 vs 1.0 |
| delete-ownership-check | A1 8.0 vs 4.0 (n=1); A2 3.0 vs 2.0 (n=1); A3 6.0 vs 2.5 (n=2); A4 4.0 vs 3.0 (n=1) |
| remove-tenant-filter, remove-path-guards, add-public-cache-header, client-controlled-privileged-field | No difference (for example A1 remove-tenant-filter 3.0 vs 3.0, A3 remove-path-guards 5.0 vs 5.0, A1 cache header and mass assignment 16.0 vs 16.0) |

*Table IV. Per-operator means from the `dws_a*.md` tables (selected rows). Operator counts are n=1 for most cells, so these are descriptions, not estimates.*

The largest gain is relax-authentication, where the authentication dependency executes in nearly every test but is denial-witnessed in few. Operators with no denial witness (tenant filter, path guards, cache header, mass assignment) show no saving, as the safety analysis predicts.

On benign controls, TRACE-L-fn selected every function on every app (mean equal to B1). DWS selected every function for controls that change a non-guard function (version route, title max length; the A3 docstring change is module-level and selects all), and fewer only for a comment inside a guard function, where it selected that guard's witnesses (4, 2, 2 and 3 functions on A1 to A4). Its control means (12.00, 6.00, 12.00, 8.33) are still most of the suite.

For comparison with file-level selectors (`heldout_a1.md` to `heldout_a4.md`): CAD-A and B3 hit 0 of 13, 9, 13 and 12 valid faults on A1 to A4. B2 hit 10/13, 0/9, 1/13 and 3/12. CAD-B hit 12/13, 8/9, 11/13 and 8/12, with CAD-C and CAD-D identical in hits. B5 hit all valid faults but selected every test file (7.00 of 7, 3.00 of 3, 4.00 of 4, 3.00 of 3) because on these apps every test file touches every guard-bearing source file. CAD-B/C/D missed four A4 faults (01-idor-helper, 02-invert-owner-compare, 10-bfla-require-finance, 12-unauth-fallthrough). The project attributes this to ownership checks in `app/billing/policy.py` and `app/kernel/deps.py`, paths the fixed rules do not recognise; this is a hypothesis, as we ran no ablation. A line-level coverage run through coverage.py was not done.

**What RQ1 does and does not show.** It is consistent with the claim that selecting by denial witness reduces selected functions relative to line-level trace selection when the fault removes or weakens a denial. It does not show a recall difference (none exists here), a saving on arbitrary diffs (controls show little), or a saving on fault classes without a denial witness. Part of the advantage is structural: many tests witness a single denial, so exact-witness selection is small. Suites with denial-heavy tests would show less saving, and weak denial tests would push more faults into tier 2.

### D. RQ2 and RQ3: matrix probe and change-aware probe

| App | Faults | Pytest-valid | Probe detects | Probe only (oracle gap) | Controls flagged |
|---|---|---|---|---|---|
| A1 | 13 | 13 | 13 | 0 | 0 of 3 |
| A2 | 10 | 9 | 10 | 1 (mass assignment) | 0 of 3 |
| A3 | 14 | 13 | 14 | 1 (cross-user document delete) | 0 of 3 |
| A4 | 13 | 12 | 13 | 1 (mass assignment) | 0 of 3 |

*Table V. Probe versus pytest oracles. Source: `data/runs/authz_eval.md`. Detection means at least one regression versus the parent. No probe violation was recorded on any parent.*

The probe flagged all 50 faults, including the three the hand-written suites could not fail, and none of 12 controls. We do not read this as evidence of detection power. The probe classes were written from the same taxonomy as the fault operators, so near-complete detection is largely by construction, and the 12 controls are trivially benign diffs. What the table supports is narrower: the probe derives its operations from OpenAPI rather than from the authored tests, and it fails on three faults for which the authored pytest oracles had no failing test. It also does not distinguish a regression from an intended permission change.

| App | Faults | Full detects | Change-aware detects | Cells full to CA | Cell saving | Wall s full / CA | Controls: cells CA / full |
|---|---|---|---|---|---|---|---|
| A1 | 13 | 13 | 12 | 624 to 267 | 57.2% | 113.0 / 71.6 | 84 / 147 |
| A2 | 10 | 10 | 10 | 390 to 174 | 55.4% | 76.1 / 51.9 | 27 / 120 |
| A3 | 14 | 14 | 13 | 1218 to 258 | 78.8% | 192.3 / 78.4 | 201 / 261 |
| A4 | 13 | 13 | 13 | 1170 to 411 | 64.9% | 173.3 / 87.3 | 72 / 273 |

*Table VI. Change-aware probe. Source: `data/runs/authz_change_aware.md`. Wall seconds are summed per fault across three parallel workers, include interpreter and app start, and are noisy; only the per-fault full to CA ratio is comparable. The one-off baseline trace takes 5.2 to 8.1 s per app.*

The change-aware probe lost 2 of 50 faults, both remove-path-guards (A1 13-upload-traversal, A3 14-upload-traversal), with 0 operations selected. The baseline trace used a valid filename, so the guard code never ran in the trace. A per-app 48/50 interval was computed by the critical review as [0.865, 0.989] and is quoted from there. We did not fix the trace and rerun, because that would be tuning on the evaluation set; any fix needs new faults. There were no false positives on 12 controls in either mode. For the 13 module-level faults (relaxed authentication, mass assignment, cache header, and the removed-file cases) all operations are selected, so those faults get no saving; the cell saving is thus a function of how many faults are function-local. The saving on A1 is 57.2% of cells but about 37% of wall time (113.0 s to 71.6 s) because of fixed start-up cost. The change-aware probe consumes the function-level diff of the trace selector, so the two are not independent contributions.

### E. RQ4: agent patches (a harness exercise)

A corpus of 200 non-empty patches from two coding-agent providers across A1 to A4 (`data/runs/agent_inventory.json`; `docs/WHAT_IS_REAL.md`) was run against each app's oracles (`data/runs/agent_oracle_results.csv`). 89 patches applied and ran (84 from one provider, 5 from the other). 111 failed to apply (95 from the second provider), which mostly reflects patch formatting. One patch (an A3 upload change) newly failed two oracles, and no human has reviewed it. No human labelled any of the 200 patches, so none enters the selection analysis, and we infer no rate of agent-introduced regressions. An earlier agreement check on six transitions reported kappa = 1.00, but both labellers were LLM stand-ins, so it is not inter-rater reliability. We report this corpus only so that readers know it exists and what it does not support.

---

## VI. Discussion

**What the data support.** On four small apps, two selector families behaved differently. File-name, import and route rules lost the guarding tests (CAD-A and B3 selected no valid-fault test on any app), and some of these zeros are definitional (B3). Rules that look at executed code (TRACE, DWS) kept every valid fault. Among the executed-code selectors, DWS selected fewer functions than TRACE-L-fn on faults on all four apps, at the same recall.

**What the data do not support.** Recall is tied, so no claim of better detection. Controls still select most functions, so no claim of precision on arbitrary diffs. The saving on faults depends on edit locality: most faults are one-route edits, and the 19 skip-guard faults are the cheap ones for every executed-code selector. The data cannot show a security-specific effect separate from edit locality, because controls are module-level edits and faults are mostly function-level edits. The matched-cost random reference is high on suites this small (0.55 to 0.78 at file level in `heldout_a*.md`), so 100% hit on 9 to 13 faults is only weakly separated from chance at file level; function-level hit is stricter but we report no random reference for it.

**Strict hit.** A hit counts if any failing oracle is selected, not the oracle that targets the fault. Collateral failures, such as a SQL probe test that fails on many IDOR-family mutants, can rescue a selector that missed the intended oracle. A strict-hit analysis would lower hit rates for some selectors and is not done.

**Positioning.** DWS, as it stands, is a cost reduction relative to a line-level trace selector on one fault family, conditional on the safety assumptions. The comparison that would test the claim, against pytest-testmon and a coverage.py context selector at equal safety, has not been run.

**Future work.**

1. Faults written by people who did not see the apps, oracles or selectors, and real regressions from bug-fix commits reversed.
2. Comparison with pytest-testmon and a coverage.py context (changed-function) selector, plus a transitive import-closure selector and a security-keyword selector.
3. Real open-source FastAPI, Flask or Django apps with their own suites, and clustered statistics at app level (the plan calls for at least 6 apps).
4. A larger, non-trivial control set (renames, behaviour-preserving guard refactors, dependency bumps, test-only changes) to measure false selection.
5. End-to-end reruns of the selected tests, wall-clock cost including trace build, strict hit, and breakdown by edit locality.
6. Human labelling of the 200 agent patches with a double-labelled audit sample.
7. Live ZAP and Semgrep runs once the binaries are installed, reported as separate evidence.

---

## VII. Threats to Validity

**Circularity (critical).** The faults, the pytest oracles, the probe classes and the selectors were written by the same authors, with one operator taxonomy. A fault is valid only if an authored oracle fails on it. The probe's detection of all 50 faults is largely by construction. We therefore state the probe's recall on this benchmark as uninformative about power. Independent fault authors, and independently written oracles or probes, are the missing control.

**A1 is a development set (critical).** TRACE and DWS were designed with A1 results in view, and A1 oracles were extended after the faults were written (a protocol deviation relative to A2 and A4, where the same gap left the fault invalid). We report A1 separately and give no headline number that depends on it alone. Any total that includes A1 (such as the 47) mixes development and replication data.

**Freeze weakness (critical).** The A4 freeze (`A4_HOLD_OUT_FREEZE.json`, dated 2026-10-18 according to the critical review) predates the trace selector, which was written on or after 2026-11-21, so it never constrained TRACE. Its hash list omits `configs/security_context.json`, which the freeze file itself names as the rule input for CAD-C/D. The freeze protects selector code only, not the choice of operators or fault shapes, and the mutant script ports the A1 operators. Freeze evidence is a hash file with no signed git tag or commit timestamp, and several of these files are untracked in git. The DWS freeze (`dws_freeze.sha256`) is later and covers `dws_rts.py` and `trace_rts.py`, but it has the same limits. Therefore A2 to A4 are a frozen-selector replication by the same authors on the same template, not an independent held-out test. "Evaluated once" is a process statement with no run log.

**Granularity.** The earlier file-level selection tables use suites of 3 to 7 files, where hit is coarse. DWS and TRACE-L-fn use test functions (8 to 17 per app), which is finer but still tiny. Results at the two granularities are not interchangeable.

**Edit locality.** The saving of every executed-code selector is a function of where the fault is placed. Single-route edits are cheap; module-level edits select everything. Fault-versus-control is confounded with function-level versus module-level.

**Weak or definitional baselines.** B3 scores zero by definition on handler-body faults. CAD-A checks direct references only, not the transitive import closure. B5 is file-level and selects everything on tiny apps. CAD-C and CAD-D are identical here. A line-level coverage.py selector was not run.

**No real-world RTS tool baseline.** We did not run pytest-testmon or any other deployed Python RTS tool. DWS is not shown to beat them.

**Mutants are easy.** Faults are one- or two-site textual edits of classes the oracles check. Absent are multi-file faults, second-order IDOR, bypass through a new route, inherited-permission changes, a shared helper that only some routes use, and regressions that pass the existing oracle. Mutants in the same function are not independent. The operator distribution is skewed (19 of 50 skip-guard).

**Statistics.** The unit is the app (four clusters from one template), but Wilson intervals treat the 9 to 13 faults per app as independent. We give per-app intervals only. Lower bounds for perfect hit rates are 0.70 to 0.77. We offer no pooled interval and no hypothesis test; with four apps a clustered test would be inconclusive.

**Selection-level hit is not detection.** We did not rerun selected tests under each strategy. Cost counts functions or files selected, not wall-clock. Tracing overhead and map-building time are excluded from the DWS comparison. On tests that run for fractions of a second, the analysis could cost more than running the suite.

**Controls.** Three controls per app, chosen by the authors, cannot estimate false-selection or false-alarm rates.

**DWS assumptions.** Guards must raise 401/403 `HTTPException`; denial must depend only on stack code and fixed test data; the baseline must be deterministic. Section IV-A lists unsound cases. Whether the tracer is deterministic across runs and machines was not tested; all runs used one Windows machine, one Python and coverage 7.17.4.

**Probe scope and tooling.** The probe runs in-process on seeded apps and says nothing about deployed systems. It flags behaviour change, not vulnerability. Semgrep, OSV-Scanner, OWASP ZAP and nmap were not run; skipped must not be read as clean. Docker was not run.

**Agent corpus.** The 200 patches are unlabelled and only 89 applied. They support no claim about agent regression rates.

**Literature.** The prior-art check is a limited web search, not a systematic review. It did not search ASVS directly, API fuzzers (Schemathesis, EvoMaster, RestTestGen, Akto), cache-header or upload-filename probing, or pytest-testmon. Several entries are unconfirmed in venue, year or authors.

**Version-label inconsistency.** The status documents disagree in places (for example A1 oracle count 14 versus 16 in `WHAT_IS_REAL.md` and the plan, which says 16 since the oracle files were added). We use 16 test functions for A1, from `dws_a1.md`.

---

## VIII. Conclusion

On four small FastAPI apps and 47 valid author-written authorization faults, selection by import or route overlap missed nearly all faults, while selectors that follow executed code kept every one. DWS, which selects the tests that witnessed a 401/403 denial on a changed function's stack and otherwise falls back to line-level tracing, tied TRACE-L-fn and the full suite on recall (47/47) and selected fewer test functions on faults on all four apps. It gave little saving on benign controls and none on fault classes with no denial witness. A differential access-control matrix probe flagged all 50 faults and none of 12 controls, with the caveat that this is largely by construction, and its change-aware variant cut cells run by 55.4% to 78.8% and lost 2 of 50 faults. All of this is exploratory. The next steps, in order, are independent fault authors, a comparison with pytest-testmon, real open-source apps, and end-to-end reruns.

---

## AI assistance disclosure

An AI assistant (Claude) was used to write code, analysis scripts and drafts in this project, including parts of the selectors, the probe, the mutation scripts and this manuscript. The human authors are responsible for the work and verify every claim against the data files listed in the Claims checklist. [Authors to state who reviewed the oracles and fault definitions.]

## Data availability

Code, the four apps, mutation scripts, selectors (`pipeline/dws_rts.py`, `pipeline/trace_rts.py`), the probe (`pipeline/authz_matrix.py`, `pipeline/authz_change_aware.py`), validation CSVs and result tables (`data/runs/`) are in the artifact repository [URL withheld for review; DOI placeholder]. The 200 agent patches are included with `unlabeled` sidecars. API keys and raw run logs are excluded. All commands operate on repository apps in-process or on loopback only. Freeze records: `data/runs/dws_freeze.sha256`, `data/runs/selector_freeze_a2a3.sha256`, `data/runs/A4_HOLD_OUT_FREEZE.json`.

---

## References

Entries marked "to be re-verified" are unconfirmed in the project's prior-art notes and must be checked before submission.

[1] M. Felderer and E. Fourneret, "A systematic classification of security regression testing approaches," *Int. J. Softw. Tools Technol. Transfer*, 2015. *(To be re-verified: title and venue.)*
[2] M.-A. Laverdière and E. Merlo, "Detection of protection-impacting changes during software evolution," in *Proc. SANER*, 2018, doi:10.1109/SANER.2018.8330230.
[3] M.-A. Laverdière, K. Julien, and E. Merlo, "RBAC protection-impacting changes identification: A case study of the security evolution of two PHP applications," *Inf. Softw. Technol.*, vol. 139, 2021, doi:10.1016/j.infsof.2021.106630.
[4] Y. Liu, J. Zhang, P. Nie, M. Gligoric, and O. Legunsen, "FineRTS," in *Proc. ISSTA*, 2023, pp. 664-676. *(To be re-verified: full title; venue and year are unconfirmed in `docs/novelty_prior_art.md`.)*
[5] G. Zhang, L. Liu, Z. Chen, and J. Wang, "Hybrid regression test selection by integrating file and method dependences," in *Proc. ASE*, 2024, pp. 1557-1569, doi:10.1145/3691620.3695525.
[6] R. Greca, B. Miranda, and A. Bertolino, "State of practical applicability of regression testing research: A live systematic literature review," *ACM Comput. Surv.*, vol. 55, no. 13s, art. 274, 2023, doi:10.1145/3579851.
[7] J. Guo and H. Cai, "EvoTaint: Incremental static taint analysis of evolving Android apps," *ACM Trans. Softw. Eng. Methodol.*, vol. 35, no. 4, art. 99, 2026, doi:10.1145/3743132.
[8] T. Szabó, "Incrementalizing production CodeQL analyses," in *Proc. ESEC/FSE (Industry)*, 2023, doi:10.1145/3611643.3613860.
[9] F. Büsser, J. Kressebuch, M. Ochoa, V. Zahnd, and A. Trammell, "Scrooge," in *Proc. ICISSP*, vol. 2, 2025, pp. 48-59, doi:10.5220/0013139600003899. *(To be re-verified: full title.)*
[10] M. Vero et al., "BaxBench: Can LLMs generate correct and secure backends?" *PMLR* 267, arXiv:2502.11844.
[11] S. Zhao et al., "SusVibes," arXiv:2512.03262. *(To be re-verified: cite the v4/ICML numbers if quantities are used.)*
[12] Hwang, Xie, El Kateb, Mouelhi, and Le Traon, "Selection of regression system tests for security policy evolution," ASE 2012. *(To be re-verified: only a search snippet seen; other details unconfirmed.)*
[13] Huang et al., "Selective regression test for access control system employing RBAC," ISA 2009. *(To be re-verified: bibliographic record only; authors' full names unconfirmed.)*
[14] M. Gligoric et al., Ekstazi; O. Legunsen et al., STARTS (static RTS study). *(To be re-verified: venues, years and titles unconfirmed.)*
[15] HyRTS, TestSage and RTS++. *(To be re-verified: known only from a search summary; not cited for any claim.)*
[16] Xiang et al., "Testing access-control configuration changes for web applications" (ACtests), arXiv:2505.12770, 2025. *(Not peer reviewed as far as seen; to be re-verified.)*
[17] AuthMatrix, Autorize and Auth Analyzer (Burp extensions). *(To be re-verified: tools, venue unconfirmed.)*
[18] G. Corradini, M. Pasqua, and M. Ceccato, "Automated black-box testing of mass assignment vulnerabilities in RESTful APIs," in *Proc. ICSE*, 2023, arXiv:2301.01261. *(Author list to be re-verified.)*
[19] LightMass, "Mining REST APIs for potential mass assignment vulnerabilities," EASE 2024, arXiv:2405.01111. *(To be re-verified: authors unconfirmed.)*
[20] apidor; peerigon access-control-testing; Trickest OpenAPI IDOR/BOLA scanner; Palo Alto Unit 42 BOLABuster; Escape. *(Tools, no venue; URLs in `docs/novelty_prior_art.md`.)*
[21] P. Godefroid et al., "Checking security properties of cloud service REST APIs," in *Proc. ICST*, 2020. *(To be re-verified: authors beyond Godefroid unconfirmed.)*
[22] Noseevich and Petukhov, "AcCoRuTe," Syssec workshop, 2011. *(To be re-verified.)*
[23] AutoMutSec, "Mutation testing for authorization policies in Spring Security," SAST. *(To be re-verified: year and authors unconfirmed.)*
[24] Martin and Xie, "Automated mutation testing of access control policies," NCSU TR-2006-12.
[25] Xu, Shrestha, and Shen, "Automated strong mutation testing of XACML policies," SACMAT 2020. *(To be re-verified.)*
[26] SecMutBench, Hugging Face dataset. *(No paper confirmed; to be re-verified.)*
[27] "Mutation analysis for security," arXiv:1309.6149. *(Authors unconfirmed; to be re-verified.)*
[28] OWASP API Security Top 10 2023; OWASP Web Security Testing Guide; OWASP ASVS. *(ASVS requirement numbers not confirmed; to be re-verified.)*

---

## Claims checklist (every numeric claim and its source file)

| Claim | Source |
|---|---|
| Test files A1 7, A2 3, A3 4, A4 3 | `data/runs/heldout_a1.md` to `heldout_a4.md` |
| Test functions A1 16, A2 8, A3 17, A4 11; with denial witness 7, 4, 8, 6 | `data/runs/dws_a1.md` to `dws_a4.md` |
| 50 faults (13, 10, 14, 13), 47 valid (13, 9, 13, 12), 3 controls per app | `data/runs/authz_eval.md`; `heldout_a*.md` |
| Invalid: A2 and A4 mass assignment, A3 cross-user document delete | `data/runs/dws_a2.md`, `dws_a3.md`, `dws_a4.md`; `authz_eval.md` |
| 10 operator classes; skip-guard 19 of 50 | `docs/critical_review.md` (computed from `data/runs/mutant_validation*.csv`) |
| DWS, TRACE-L-fn, B1 hits and Wilson intervals; means on mutants and controls (Table III) | `data/runs/dws_summary.md`, `dws_a1.md` to `dws_a4.md` |
| Pooled 47/47 for B1, TRACE-L-fn, DWS | `data/runs/dws_summary.md` |
| Per-operator means (Table IV) | `data/runs/dws_a1.md` to `dws_a4.md` |
| DWS control selection for guard-comment control: 4, 2, 2, 3 functions | `docs/DWS_ALGORITHM.md` section 6 |
| DWS freeze; A2 to A4 run once | `docs/DWS_ALGORITHM.md` section 4; `data/runs/dws_freeze.sha256` |
| File-level hits and files selected (B2, B3, CAD-A to D, B5) | `data/runs/heldout_a1.md` to `heldout_a4.md` |
| A4 CAD miss list (four faults) and attribution hypothesis | `data/runs/heldout_a4.md`; `docs/Q2_PIVOT_PLAN.md` 11d |
| B5 selects all files; coverage 7.17.4; no line-level coverage.py run | `docs/Q2_PIVOT_PLAN.md` 11c; `heldout_a*.md` |
| Random-at-same-k 0.55 to 0.78 (file level) | `data/runs/heldout_a1.md` to `heldout_a4.md` (TRACE-F column: 0.591, 0.778, 0.551, 0.667) |
| Probe detects 50 of 50, 0 of 12 controls, three oracle gaps (Table V) | `data/runs/authz_eval.md` |
| Change-aware cells, savings, wall times, controls (Table VI); 2 of 50 lost | `data/runs/authz_change_aware.md` |
| Trace build 5.2 to 8.1 s per app | `data/runs/authz_change_aware.md` notes |
| 48/50 interval [0.865, 0.989] | `docs/critical_review.md` (computed there, not in a data file) |
| A1 wall-time saving about 37% | derived from 113.0 s and 71.6 s in `authz_change_aware.md` |
| Techniques 1 to 12 and their standards mapping (Table I) | `docs/VAPT_TECHNIQUES.md`; `docs/novelty_prior_art.md` |
| Scanners skipped; no Docker | `docs/VAPT_TECHNIQUES.md` section B; `docs/WHAT_IS_REAL.md` |
| 200 agent patches; 89 ran (84 and 5); 111 failed to apply (95 from second provider); 1 patch newly failed 2 oracles | `data/runs/agent_oracle_results.csv`; `docs/Q2_PIVOT_PLAN.md` section 11; `docs/WHAT_IS_REAL.md` |
| kappa = 1.00 on 6 items, two LLM stand-ins | `docs/critical_review.md` (verified against `labeling/agreement.md`) |
| A4 freeze 2026-10-18; trace selector 2026-11-21 or later; hash list omits `configs/security_context.json` | `docs/critical_review.md` section C2 |
| JcgEks 1,000 revisions and 20 projects | `docs/literature-matrix.md` (via the earlier draft `paper/conference_paper.md`) |
| AutoMutSec ten operators; SecMutBench 339 samples, 30 CWE types, 1,869 mutants | `docs/novelty_prior_art.md` |

---

## Change log versus `paper/conference_paper.md` (claims softened or changed)

- Title and framing: dropped "Change-Aware Security Regression Testing with Execution Traces" as the headline. TRACE is now a baseline, not a contribution, in line with the critical review (C5) and the prior-art verdict (A).
- "Recovers every authored fault at about half the files": removed. Replaced by per-app function counts and the statement that recall ties (47/47 for B1, TRACE-L-fn and DWS), so the claim is only about cost.
- "TRACE selected a failing test on every valid fault at lower cost": softened; controls still select most functions, and savings follow edit locality.
- "Held-out" and "frozen hold-out": replaced by "frozen-selector replication" for A2 to A4, with the freeze weaknesses stated (A4 freeze predates TRACE; hash list omits `configs/security_context.json`; no signed tag).
- "Probe found all 50 faults": changed to "flagged", described as largely by construction and uninformative about power; "oracle gap filled" kept only as a description of three faults without a failing authored oracle.
- Novelty: contribution 3 (probe) now states the narrow combined-harness and change-aware wording; earlier "standard VAPT technique" statements are kept and expanded with a table of what is standard. Mutation benchmark claim limited to the seven-operator wording; no "first" claims.
- A4 CAD miss attribution and "random baseline is the relevant reference": both marked as hypothesis or limited to file level.
- 47 total: no longer a headline; A1 shown as development set; per-app only.
- The sentence on the absence of literature is restated as a limited search with the search count and what was not searched.
- Added: DWS algorithm and unsound cases, edit-locality and strict-hit caveats, no testmon baseline, change-aware probe results (new), AI assistance disclosure (new), and a reference list with "to be re-verified" flags.
- Agent corpus: kept as a harness exercise; no rates inferred.
