# What Do Tests, Access-Control Probes and Static Audits Each Miss? An Empirical Study with Independently Authored Authorization Faults, and a Negative Result on Denial-Witness Test Selection

**[Author One], [Author Two]** ([affiliation withheld]), [email withheld]

---

## Abstract

Teams use property tests, access-control probes and static audits to catch authorization regressions, but little data shows what each one misses. We built a benchmark of authorization faults in six small FastAPI apps. It has two fault sources: 50 faults we wrote on four apps, and 60 faults written blind by a separate AI agent of the same model family (40 on the same four apps, 20 on two further apps), plus three benign controls per app. On the 40 independent faults on four apps, the apps' own tests catch 25, a differential access-control matrix probe catches 25, and a static source audit catches 13. Tests plus probe catch 27, and all three catch 29. Among the 15 faults the tests miss, the probe catches 2 and the static audit 4. The probe's 50 of 50 result on our own faults does not carry over. We also report a negative result. Denial-Witness Stack Dependence (DWS) selects fewer test functions than line-level trace selection but missed 2 of 36 valid independent faults. The repaired variant, DWS-2, hit 36 of 36 and selected as many functions as line-level selection on every fault. A change-aware probe ran 55.4% to 78.8% fewer matrix cells and lost 2 of 50 authored faults. A witness-first ordering of the DWS-2 set (DWS-P) gave no measurable gain in the rank of the first failing test (1.94 against 1.94, post-hoc). All results are exploratory: tiny apps, AI-authored faults, no real-world selection tool as baseline.

**Keywords:** authorization testing, BOLA/IDOR, regression test selection, static analysis, mutation, negative result, FastAPI.

---

## I. Introduction

Authorization faults are easy to introduce when code changes: a deleted ownership check, a guard that compares the wrong id, a route that lost its authentication dependency. Three families of tool address them. Property tests assert that user A is denied on user B's object. Access-control probes, a standard penetration-testing technique, send an identity-by-operation matrix of requests and compare responses. Static audits read source for missing guards. Each is cheap to run on a small service. What is missing is data on which faults each one misses, and on whether the cost of running them can be cut safely.

Our earlier drafts (`paper/paper_v2.md`) reported a probe that flagged 50 of 50 faults and a test selector, DWS, that saved test functions at full recall. A critical review of those drafts (`docs/critical_review.md`) named the cause: the faults, oracles, probe and selectors came from one team and one taxonomy, so the results were close to circular. We then collected faults written by a separate agent that had not seen our tools. The results changed. This paper reports the independent results and the earlier results side by side.

**Research questions.**

- **RQ1.** What do the apps' own tests, a differential access-control probe and a static source audit each detect among independently authored faults, and how do their detections overlap?
- **RQ2.** Does selecting tests by denial witness (DWS) preserve recall relative to line-level trace selection?
- **RQ3.** Can the probe be restricted to the operations a code diff reaches without losing detections?

**Contributions.** Each is limited to what the data in this repository support.

1. **A benchmark of authorization faults on six small FastAPI apps with two fault sources.** Fifty faults were written by the tool authors on A1 to A4; they are in-sample for the probe. Sixty faults (40 on A1 to A4, 20 on A5 and A6) and three benign controls per app were written blind by a separate AI agent of the same model family. A5 and A6 were also written by a blind agent. No fault is human-written (Section III).
2. **A measured comparison of three detectors on the independent faults.** On A1 to A4: tests 25/40, probe 25/40, static audit 13/40, tests plus probe 27/40, all three 29/40. Among the 15 faults the tests miss, the probe catches 2 and the static audit 4. The earlier 50/50 in-sample probe result does not generalise (Section V-A).
3. **A negative result on test selection.** DWS selected fewer test functions than line-level selection but missed 2 of 36 valid independent faults. DWS-2 hit 36/36 at exactly the cost of line-level trace selection, so the saving was the unsound part (Section V-B). We also report the change-aware probe (Section V-C), a comparison with static selectors on the authored faults, and an unlabelled corpus of 200 agent patches (Section V-D).

We do not claim a new selection algorithm, a detection rate for real vulnerabilities, or a rate at which agents introduce faults. The paper follows the order: background, subjects, methods, results by research question, discussion, threats, conclusion.

---

## II. Background and Related Work

Related work is limited to the entries in `docs/novelty_prior_art.md` and `docs/literature-matrix.md`. The prior-art check was a limited web search (12 searches, log in the first file), not a systematic review. Entries marked unconfirmed there are marked unconfirmed here.

**Regression test selection (RTS).** Ekstazi (file-level, dynamic) and STARTS (static) select tests by dependency on changed classes. FineRTS adds method-level granularity (Liu et al., ISSTA 2023). JcgEks (Zhang et al., ASE 2024) combines file-level and method-level dependences. Greca et al. (ACM CSUR 2023) review practical applicability. HyRTS, TestSage and RTS++ are known to us only from a search summary. These works target functional tests, mostly on the JVM. We did not run pytest-testmon or any other deployed Python RTS tool. Line-level trace selection is established dynamic RTS; we use it as a baseline and claim nothing new for it.

**Security-specific RTS.** Hwang et al. (ASE 2012) select system tests after XACML-style policy changes. Huang et al. (ISA 2009) do selective regression testing for RBAC systems (bibliographic record only). Felderer and Fourneret (2015) classify security regression testing. Laverdière and Merlo (SANER 2018) detect protection-impacting changes in PHP statically. EvoTaint and incremental CodeQL scope static analysis to changes. Our searches found no selection keyed on 401/403 denial stacks. That is a statement about a limited search.

**Access-control and BOLA testing.** AuthMatrix, Autorize and Auth Analyzer (Burp) are identity-by-request matrices. ACtests (Xiang et al., arXiv 2505.12770, not peer reviewed as far as we saw) flags allow/deny flips between access-control configurations. Corradini et al. (ICSE 2023) and LightMass (EASE 2024, authors unconfirmed) test mass assignment from OpenAPI documents. The tools apidor, peerigon access-control-testing, Trickest, BOLABuster and Escape probe BOLA/IDOR from API descriptions. RESTler's security checkers (Atlidakis et al., ICST 2020, partly unconfirmed) include a namespace rule that is a tenant-isolation check. AcCoRuTe (Noseevich and Petukhov, 2011, unconfirmed) did differential access analysis. We present none of the matrix, OpenAPI-driven BOLA probing, mass-assignment probing, tenant-leak checks or differential allow/deny comparison as new.

**Authorization mutation.** AutoMutSec (ten operators for Spring Security, year unconfirmed), Martin and Xie (NCSU TR-2006-12) and Xu et al. (SACMAT 2020) mutate authorization policies. SecMutBench (a dataset, no paper confirmed) has 339 Python samples across 30 CWE types with 1,869 mutants. We have not checked whether any of our fault classes is already among AutoMutSec's ten.

**Generated code.** BaxBench and SusVibes evaluate the security of model-written code. We use agent patches only to exercise our harness (Section V-D).

---

## III. Subjects and Fault Sources

### A. The six apps

A1 notes, A2 tasks, A3 documents and A4 billing were written by the tool authors from one template (seeded users, an ownership helper, admin or manager roles). A5 (library) and A6 (helpdesk) were written by an agent that had not seen the selectors, probe or earlier results. Each app has ASVS-style pytest property tests run in-process through the Starlette test client. Table I gives suite sizes.

| App | Test files | Test functions | Source |
|---|---|---|---|
| A1 notes | 7 | 16 | `heldout_a1.md`, `dws_a1.md` |
| A2 tasks | 3 | 8 | `heldout_a2.md`, `dws_a2.md` |
| A3 documents | 4 | 17 | `heldout_a3.md`, `dws_a3.md` |
| A4 billing | 3 | 11 | `heldout_a4.md`, `dws_a4.md` |
| A5 library | not recorded | 16 | `blind_dws2_a5a6.md` (B1 mean) |
| A6 helpdesk | not recorded | 16 | `blind_dws2_a5a6.md` (B1 mean) |

*Table I. Subject apps. Test function counts for A5 and A6 are the full-suite size reported as the B1 mean.*

### B. Fault sources and authorship protocol

**Source 1: authored faults (A1 to A4).** The tool authors wrote 50 single- or double-site source edits with ten operator classes (13, 10, 14 and 13 faults per app), validated by scripts: a fault is valid when the parent passes all oracles and the child fails at least one. Forty-seven are valid (13, 9, 13, 12). Three have no failing authored oracle (A2 and A4 mass assignment, A3 cross-user document delete). Twelve benign controls (three per app) accompany them. The faults, the oracles, the probe classes and the selectors share one taxonomy. We treat this set as in-sample for the probe and for DWS.

**Source 2: blind faults (A1 to A6).** A separate agent wrote 10 faults and 3 benign controls per app, sixty faults and eighteen controls in all. For A1 to A4 the agent did not see the selectors, the probe or earlier results. For A5 and A6 the faults were written by an agent that read only those two apps. A fault is valid when at least one app test fails on it; otherwise it is a test gap. No fault was broken or unusable (`blind_summary_a1a4.md`, `blind_summary.md`). Of the 60 faults, 36 are valid and 24 are test gaps (Table II).

| App | Faults | Valid (tests catch) | Test gaps |
|---|---|---|---|
| A1 | 10 | 5 | 5 |
| A2 | 10 | 6 | 4 |
| A3 | 10 | 8 | 2 |
| A4 | 10 | 6 | 4 |
| A5 | 10 | 4 | 6 |
| A6 | 10 | 7 | 3 |

*Table II. Blind faults per app. Sources: `blind_summary_a1a4.md`, `blind_summary.md`. Not pooled across apps beyond the explicit A1 to A4 totals (25 valid, 15 gaps).*

**Blindness limits.** The blind author is an AI agent of the same model family as the assistant that produced the tools (Section IX). It is not a human author and not independent in the sense of a different team. We have one blind author per fault set. The agent's fault classes (wrong role constant, stale-token trust, token expiry, jwt signature, upload size, nested binding, new route without guard) overlap only partly with our authored operators, which is the point of the set, but we did not measure the overlap. We do not call any fault human-written.

---

## IV. Methods

### A. Detectors

**D1, the apps' own property tests.** pytest functions that call the app in-process. A fault is caught if at least one test fails on the child.

**D2, differential access-control matrix probe** (`pipeline/authz_matrix.py`). The probe reads the app's OpenAPI document and builds a matrix of operations by identities (no token, an invalid token, an ordinary seeded user), enumerating object ids 1 to 3. A cell is denied if the response is in the 401, 403 or 404 class. Fixed probes cover privileged fields on create, tenant leakage in list responses, public cache headers on authenticated responses, upload filenames with path separators, and deletion before denial. A regression is a cell denied on the parent and not denied on the child, or a fixed probe that passes on the parent and fails on the child. Calls go only through the app object in-process. The probe was not changed after the blind results were seen (`authz_blind.md`). Table III maps each probe to the standards recorded in `docs/VAPT_TECHNIQUES.md`.

| # | Technique | OWASP API Top 10 / CWE | ASVS 4.0.3 | Standard practice? |
|---|---|---|---|---|
| 1 | OpenAPI attack-surface enumeration | WSTG information gathering | none | Yes |
| 2 | Identity x operation x object-id matrix | WSTG authorization testing | V4.1, V4.2 | Yes (AuthMatrix, Autorize) |
| 3 | Object-id enumeration, ids 1 to 3 (BOLA/IDOR) | API1:2023; CWE-639 | none | Yes |
| 4 | Low-privilege user on admin routes (BFLA) | API5:2023; CWE-285 | none | Yes |
| 5 | Unauthenticated sweep, invalid token | CWE-306 | V4.1.1 | Yes |
| 6 | Mass-assignment probe | API3:2023; CWE-915 | none in the table | Yes (Corradini et al.; LightMass) |
| 7 | Tenant-isolation probe on lists | CWE-639 | V4.2.1 | Yes (RESTler namespace rule) |
| 8 | Cache-control check on authenticated responses | CWE-525 | V8.2 (not re-verified in detail) | Routine pentest step |
| 9 | Upload-filename probe | CWE-22 | V12.3 (not re-verified in detail) | Routine pentest step |
| 10 | Delete-before-deny side effect | CWE-639 variant | none | Related to RESTler checkers |
| 11 | Differential run on parent and child | security regression testing | none | Concept in ACtests |
| 12 | Change-aware probing from a code diff | this project | none | Looked unoccupied in a limited search |

*Table III. Techniques implemented by the probe. Mappings are copied from `docs/VAPT_TECHNIQUES.md` and `docs/novelty_prior_art.md`. ASVS numbers refer to ASVS 4.0.3 and were checked against the OWASP ASVS repository on 2026-11-22 (`docs/verification_asvs.md`); ASVS 5.0.0 renumbers all requirements. Rows marked "not re-verified in detail" kept their earlier ids. API Top 10 and CWE ids were checked against the OWASP and MITRE pages; two category mappings (API2 and API8) were not confirmed as the best fit.*

**D3, static source-code authorization audit** (`pipeline/static_authz_audit.py`). A plain AST analysis of the app directory that never imports or runs app code. It builds a function table, enumerates routes, resolves calls by name to a closure depth of three hops, treats constant-false branches as dead code, and applies ten rules: `missing-auth`, `missing-object-guard`, `missing-role-guard`, `mass-assignment`, `public-cache`, `check-after-effect`, `inverted-owner-compare`, `owner-compare-constant`, `dead-check`, and `unscoped-list`. Detection is differential: a fault is detected when the child has a finding whose (rule, route) pair is absent from the parent. The audit was developed on the six parent apps and the earlier authored mutants without opening any blind fixture, frozen by hash (`static_audit_freeze.sha256`), and run once on the blind faults. It produced 0 findings on all six parent apps. It reports structure only and cannot see semantic faults. The file lists its false-negative risks per rule.

**Tool artifact: report generator.** `pipeline/vapt_report.py` turns a parent and child probe diff into a Markdown report with a project-defined qualitative severity rubric (not CVSS), mappings and retest steps. `docs/PENTEST_ENGAGEMENT.md` sets the scope (the repository's own apps, in-process or loopback only) and phases. `docs/sample_vapt_report_a1.md` is its output on two faulty A1 builds: 5 findings, all rated High by the project rubric. We treat the generator as an engineering artifact. It is not evaluated. Semgrep, OSV-Scanner, OWASP ZAP and nmap were not installed, so they were skipped, and we report no scanner finding. A skip is not a clean scan.

### B. Test selectors

Selectors work at test-function granularity (pytest node ids), except the file-level selectors used for the authored faults.

- **B1** runs the full suite. **TRACE-L-fn** records executed lines per test function on the parent and selects the tests that executed a changed line. State shared across the tests of a file (session fixtures, collection-time imports) is attributed to every test of that file.
- **DWS** adds a recording of every denial event on the parent. A denial event is the construction of `starlette.exceptions.HTTPException` with status 401 or 403, stored with the stack of in-app frames. For a diff it applies the following steps (`docs/DWS_ALGORITHM.md`):
  1. Compute changed regions between parent v0 and child v1.
  2. If a file is added or removed, or a changed line is module-level, select all tests.
  3. Attribute each other changed line to its innermost function or class in v0.
  4. Tier 1: if that function body appears as a frame on the stack of some witnessed denial, select exactly the tests that witnessed such a denial.
  5. Tier 2: otherwise select the tests that executed the changed line.
  6. The result is the union over changed lines.
- **DWS-2** (`docs/DWS2_NOTE.md`) is identical except step 4. For a changed line whose function is on a denial stack, it selects the union of (a) the denial witnesses and (b) the tests that executed the changed line. Its selection is a superset of DWS's.
- File-level selectors on the authored faults: **B2** changed-file, **B3** changed-route, **CAD-A** file-import (a direct reference check on the test file's source, not a transitive closure), **CAD-B/C/D** route mapping plus fixed security-context rules and history, and **B5** coverage.py 7.17.4 contexts per test file.

**Safety argument for DWS and where it fails.** DWS assumed that a test can only reveal a lost guard if it witnessed a denial at that guard on v0. That assumes a fault removes denials. A fault can also break the allow path and cause a false denial, or change a guard so that allowed requests are now denied. Tests that fail then are allow-path tests that never witnessed a denial through that function. DWS-2 adds part (b) to cover them.

### C. Probe restriction (change-aware probing)

`pipeline/authz_change_aware.py` records a per-operation line trace on the parent once, takes the function-level diff from the trace selector, and runs only the cells and fixed probes of operations whose handler the diff reaches. Module-level changes and added or removed files select all operations. The baseline trace uses one valid upload filename.

### D. Protocol, metrics, statistics

Hit means the selected test set intersects the tests that fail on the child. It is a selection-level hit, not a rerun. Cost is mean test functions selected. Intervals are 95% Wilson intervals as printed in the data files, per app. We pool only the explicit A1 to A4 totals and the 36 valid independent faults. Frozen DWS code and `trace_rts.py` were fixed by hash (`dws_freeze.sha256`) before the blind evaluation; DWS-2 was frozen (`dws2_freeze.sha256`) before the A5 and A6 results were opened and run once there.

---

## V. Results

### A. RQ1: what each detector catches among independent faults

| App | Faults | Tests | Probe | Static audit | Tests + probe | All three |
|---|---|---|---|---|---|---|
| A1 | 10 | 5 | 5 | 4 | 5 | 6 |
| A2 | 10 | 6 | 7 | 4 | 7 | 8 |
| A3 | 10 | 8 | 7 | 3 | 9 | 9 |
| A4 | 10 | 6 | 6 | 2 | 6 | 6 |
| A1 to A4 | 40 | 25 | 25 | 13 | 27 | 29 |

*Table IV. Independent faults caught by each detector. Sources: `blind_summary_a1a4.md`, `authz_blind.md`, `static_audit_results.md`; the two combination columns are computed from those CSVs (`docs/Q2_PIVOT_PLAN.md` 11g). No benign control was flagged by the probe (0 of 3 per app) or the static audit (0 of 18).*

The tests and the probe each catch 25 of 40. Their overlap is large. Among the 25 faults the tests catch, the probe catches 23 (A1 5/5, A2 6/6, A3 6/8, A4 6/6). Among the 15 faults the tests miss, the probe catches 2 (A2 1/4, A3 1/2, A1 0/5, A4 0/4) and the static audit catches 4 (A1 1/5, A2 2/4, A3 1/2, A4 0/4). The static audit catches 9 of the 25 test-caught faults. Adding the probe to the tests raises coverage from 25 to 27 of 40, and adding the static audit raises it to 29 of 40. Eleven faults are caught by none of the three.

| App | Faults | Tests catch | Static audit catches | Static among test-caught | Static among test gaps |
|---|---|---|---|---|---|
| A5 | 10 | 4 | 3 | 1 of 4 | 2 of 6 |
| A6 | 10 | 7 | 3 | 2 of 7 | 1 of 3 |

*Table V. A5 and A6 independent faults (static audit columns). Source: `static_audit_results.md`, `blind_summary.md`. Over all six apps the static audit detected 19 of 60 faults and flagged 0 of 18 controls.*

**Probe on A5 and A6.** After the first draft we ran the probe on the two newer apps, adding only login credentials for them (no logic change). It catches 6 of 10 faults on A5 (2 of the 6 test-gap faults) and 1 of 10 on A6 (0 of the 3 test-gap faults), and flags none of the 3 controls on either app (`authz_blind_a5a6.md`). A6 is multi-organisation with role hierarchies, and the probe's identities (no token, an invalid token, one ordinary user) and object ids 1 to 3 do not exercise cross-organisation rules. The probe therefore fits ownership-style authorization and needs more identities to cover tenant and role rules. Over all six apps (60 independent faults) the app tests catch 36, the probe 32, the static audit 19, tests plus probe 40 and all three together 43 (71.7%). Of the 24 faults the tests miss, the probe catches 4 and the static audit 7 (computed from `authz_blind_a1a4.csv`, `authz_blind_a5a6.csv` and `static_audit_results.csv`).

**Replication with a second blind author.** The project owner, with AI assistance (the file's author note reads 'AI assistant'), wrote 36 faults and 12 benign controls for the six apps with no deleted checks (`blind_faults_human.json`, file name kept for provenance; see `docs/Q2_PIVOT_PLAN.md` section 11j). With every tool unchanged: the apps' tests catch 18 of the 36, the probe 15 (none of the 18 faults the tests miss; 0 of 3 on A6), the static audit 14 (9 of the 18 test-gap faults, 0 of 12 controls flagged), and all three together 27 of 36 (75%). For test selection on the 18 detectable faults, frozen DWS missed 1 (an A6 tenant-isolation bypass, the same class as the earlier A6 miss), while DWS-2 and line-level trace selection hit all 18 at identical cost. This set is not independent of the project team, because its author knows the tools. The ranking of detectors and the negative DWS result are consistent across the two blind AI authors and this set; an author outside the project team is covered by the next set (`docs/HUMAN_FAULT_AUTHOR_TASK.md`).

**Human fault set from a classmate outside the project.** A classmate outside the project team wrote a further 36 faults and 12 benign controls, six faults and two controls per app, none of them a deleted check (`blind_faults_ext1.json`; provenance reported by the project owner; the classmate states that no forbidden folder was opened, which we cannot verify). With every tool unchanged: the apps' tests catch 26 of 36, the probe 23 (none of the 10 faults the tests miss), the static audit 13 (1 of the 10; 0 of 12 controls flagged), and all three together 27 of 36 (75%). Frozen DWS hit 25 of the 26 detectable faults, missing one on A6 again, while DWS-2 and line-level trace selection hit all 26 at identical cost. Seven of the nine faults that no detector catches are one class: trusting a client-supplied query parameter (`user_id`, `owner_id`, `org_id`, `target_user_id`) as a filter or target. The probe sends no query parameters, the static audit's mass-assignment rule reads request bodies, and the tests never send them, so this is a concrete extension for both tools; we did not change either tool in response. An earlier 36-fault file was overwritten by this one, so its results are preserved but its fault definitions are not (`docs/Q2_PIVOT_PLAN.md` sections 11j and 11k).

**The in-sample result does not generalise.** On the 50 faults we wrote, the probe flagged 50 of 50 and none of 12 controls (`authz_eval.md`). That set shares a taxonomy with the probe, so the result was close to by construction. On the 40 independent faults the probe catches 25, mostly the faults the tests already catch. We state the 25/40 figure as the probe's coverage on this benchmark and keep 50/50 only as an in-sample check.

**What nobody catches.** The 11 faults missed by all three detectors are semantic or outside the probe's requests: stale-token role trust (A1-b06, A4-b10), token expiry not verified (A1-b07), jwt signature not verified (A2-b10), upload size unbounded (A1-b08), nested-object binding dropped (A4-b07), a new route that forgets the guard (A4-b09), and mass-assignment variants (A1-b09, A2-b07, A3-b07, A4-b06). The static audit has a mass-assignment rule, but its false-negative notes say values routed through dicts or other paths are not modelled. The 4 mass-assignment misses are not explained further in the project files, so we do not attribute a cause.

**Complementary blind spots.** Wrong role constants were caught by the tests on all five instances (A2-b02, A3-b02, A4-b02, A5-b01, A6-b01) and missed by the static audit on all five. The probe did not miss any of the three on A2 to A4; on the wrong role constant it caught A5-b01 and missed A6-b01. Faults that compare the wrong field or object were caught by tests and missed by the static audit (A1-b01, A2-b01, A3-b01, A4-b01 and A3-b05). We did not inspect which rules produced the static audit's four test-gap catches, so we make no claim about them.

### B. RQ2: denial-witness selection (negative result)

| App | Valid faults | Full suite | TRACE-L-fn | Frozen DWS [Wilson 95%] | DWS-2 |
|---|---|---|---|---|---|
| A1 | 5 | 5/5, 16.00 fn | 5/5, 3.40 fn | 5/5, 2.00 fn [0.566, 1.000] | 5/5, 3.40 fn |
| A2 | 6 | 6/6, 8.00 | 6/6, 1.83 | 6/6, 1.50 [0.610, 1.000] | 6/6, 1.83 |
| A3 | 8 | 8/8, 17.00 | 8/8, 5.00 | 7/8, 3.38 [0.529, 0.978] | 8/8, 5.00 |
| A4 | 6 | 6/6, 11.00 | 6/6, 2.17 | 6/6, 1.83 [0.610, 1.000] | 6/6, 2.17 |
| A5 | 4 | 4/4, 16.00 | 4/4, 3.25 | 4/4, 2.75 [0.510, 1.000] | 4/4, 3.25 |
| A6 | 7 | 7/7, 16.00 | 7/7, 6.29 | 6/7, 5.43 [0.487, 0.974] | 7/7, 6.29 |
| Total | 36 | 36/36 | 36/36 | 34/36 | 36/36 |

*Table VI. Selection on the independent valid faults at test-function level; mean test functions selected. Sources: `blind_summary_a1a4.md`, `blind_summary.md`, `blind_dws2_a1a4.md`, `blind_dws2_a5a6.md`. Wilson intervals are those printed for DWS in the data files; the interval for 5/5 and 6/6 on a single app is wide.*

Frozen DWS selected fewer functions than TRACE-L-fn on every app (for example A1 2.00 against 3.40, A3 3.38 against 5.00), and it missed 2 of 36 valid faults: the A3 wrong-id guard (a3-b05, class check-on-wrong-object-id) and the A6 tenant check that exempts staff (a6-b02). Both are changes in a function on a denial stack whose failing tests are allow-path tests. In a3-b05 the upload route now passes `user["id"]` where it passed `cabinet_id`. Five allow-path uploads now get falsely denied, none of them witnessed a denial through that function on v0, and DWS selected the one test that did (1 function against 6 for TRACE-L-fn).

DWS-2 hit all 36. On every valid fault its selected-function count equals TRACE-L-fn's (`blind_dws2_a1a4.md`, `blind_dws2_a5a6.md`). On benign controls it also selects no fewer than TRACE-L-fn; the mean on A5 is 3.3 against 3.0. In plain terms, DWS-2 is TRACE-L-fn with an extra recording step. The saving of DWS over TRACE-L-fn existed exactly in the case that was unsound.

**Evidence status for DWS-2.** DWS-2 was designed after the A3 miss, so A1 to A4 are development data for it and its 8/8 on A3 is not evidence of generalisation. A5 and A6 are its only held-out data. There it recovered the one frozen-DWS miss (a6-b02), giving 7/7 on A6. That is one repaired fault, on one app, and the repair follows from the same allow-path reasoning that the A3 miss prompted.

**Authored faults, for comparison.** On the 47 valid authored faults DWS, TRACE-L-fn and the full suite all hit 47 of 47, and DWS selected fewer functions than TRACE-L-fn on faults on each of A1 to A4 (4.23 against 7.38 on A1, 1.33 against 2.44 on A2, 1.77 against 3.92 on A3, 1.50 against 2.50 on A4) (`dws_summary.md`). On benign controls DWS selected 6 to 12 functions per app on average, still most of the suite (12.00, 6.00, 12.00 and 8.33), and TRACE-L-fn selected the full suite. Both selectors tie on fault classes with no denial witness (tenant filter, path guards, cache header, mass assignment). The authored set therefore showed the saving and hid the recall loss. The independent set showed the recall loss.

**Static selectors on the authored faults.** The selectors in Table VII work at file level on the 47 valid authored faults (`heldout_a1.md` to `heldout_a4.md`).

| App (test files) | Valid | B2 changed-file | B3 / CAD-A | CAD-B (C, D equal in hits) | B5 coverage.py | TRACE-L |
|---|---|---|---|---|---|---|
| A1 (7) | 13 | 10/13 | 0/13 | 12/13 | 13/13, 7.00 of 7 files | 13/13, 3.69 |
| A2 (3) | 9 | 0/9 | 0/9 | 8/9 | 9/9, 3.00 of 3 | 9/9, 1.67 |
| A3 (4) | 13 | 1/13 | 0/13 | 11/13 | 13/13, 4.00 of 4 | 13/13, 1.77 |
| A4 (3) | 12 | 3/12 | 0/12 | 8/12 | 12/12, 3.00 of 3 | 12/12, 1.50 |

*Table VII. File-level hits on valid authored faults, with mean files selected for B5 and TRACE-L. Not pooled. B3 scores zero by definition on handler-body faults, because a body edit does not change the route set.*

File-import (CAD-A) and changed-route (B3) selection chose no test on any valid authored fault. File-level coverage.py (B5) selected every test file on every fault and control, because on these apps every test file executes every guard-bearing source file. B5's recall is 1.00 at the cost of the full suite. We did not run a line-level coverage.py selector or pytest-testmon. The A4 misses of CAD-B/C/D (01-idor-helper, 02-invert-owner-compare, 10-bfla-require-finance, 12-unauth-fallthrough) may come from ownership checks in `app/billing/policy.py` and `app/kernel/deps.py`; that is a hypothesis, since we ran no ablation.

### C. RQ3: change-aware probing

| App | Faults | Full probe detects | Change-aware detects | Cells full to CA | Cell saving |
|---|---|---|---|---|---|
| A1 | 13 | 13 | 12 | 624 to 267 | 57.2% |
| A2 | 10 | 10 | 10 | 390 to 174 | 55.4% |
| A3 | 14 | 14 | 13 | 1218 to 258 | 78.8% |
| A4 | 13 | 13 | 13 | 1170 to 411 | 64.9% |

*Table VIII. Change-aware probing on the 50 authored faults. Source: `authz_change_aware.md`. Controls: 0 flagged in either mode. One-off baseline trace: 5.2 to 8.1 s per app. The probe's 50/50 detection is in-sample.*

The change-aware probe ran 55.4% to 78.8% fewer cells and lost 2 of 50 authored faults, both upload path-guard faults (A1 13-upload-traversal, A3 14-upload-traversal) with 0 operations selected. The baseline trace used a valid filename, so the guard code never ran in the trace. We did not fix this and rerun, because that would tune on the evaluation set. The 13 module-level faults (relaxed authentication, mass assignment, cache header, removed files) select all operations and gain nothing, so the saving depends on how many faults are function-local. A1's cell saving is 57.2% but wall time falls from 113.0 s to 71.6 s because of fixed start-up cost, and wall times come from three parallel workers. The change-aware probe consumes the function-level diff of the trace selector, so the two are not independent. We did not evaluate change-aware probing on the independent faults.

### D. Agent patches, as a harness exercise

We ran 200 non-empty patches from two coding-agent providers over A1 to A4 against the apps' oracles (`agent_oracle_results.csv`). Of these, 89 applied and ran (84 from one provider, 5 from the other), 111 failed to apply (95 from the second provider), and 1 patch (an A3 upload change) newly failed 2 oracles. Nobody has reviewed that patch. No patch is labelled by a human, and these counts are not agent regression rates. An earlier agreement check on six items reported kappa = 1.00, but both labellers were AI stand-ins, so we do not read it as inter-rater reliability.

---

### E. Stack-exposure checks against 2026 advisories

We also checked the six apps against published 2026 advisories for the packages they run on (`docs/RECENT_VULNS_CHECK.md`). We found no advisory dated October 2026 for these packages; the ones found date from May to September 2026. Three PyJWT advisories need mixed signing algorithms or JWK keys; all six apps pin one algorithm (HS256) and use no JWK code, so they do not apply. Two further Starlette advisories concern `HTTPEndpoint` and `StaticFiles`, which the apps do not use; their details rest on search summaries because the NVD pages could not be read. Two behaviours were confirmed in-process. First, on the three apps with an upload route (A1, A3, A5), an unauthenticated urlencoded body is parsed before authentication: 3.2 s at 200,000 fields on A1 against 0.03 s on a route without form parameters, growing linearly, because the installed Starlette 1.0.0 urlencoded parser has no field or size limit (this matches the mechanism of CVE-2026-54283, read on a Docker Scout page). In an isolated environment with Starlette 1.10.0 the same requests are rejected with a 400 in about 0.02 s and the 84 app tests still pass. Second, a foreign `Host` header turns every trailing-slash request into a 307 redirect to that host on all six apps, before and after the upgrade; `TrustedHostMiddleware` removed it in a test on A1. We did not confirm whether this is the BadHost CVE.

### F. Witness-first ordering of the sound selection (DWS-P, post-hoc)

DWS-2 is sound but costs what line-level selection costs. We tested one further idea that keeps its recall: order the DWS-2 set so that the tests frozen DWS would select run first, then the remaining tests, each group in sorted order (`pipeline/dws_p.py`). Selection is unchanged, so recall equals DWS-2's. The metric, declared before the run (`docs/DWSP_PREREG.md`), is the rank of the first failing test in the run order. The code was frozen by hash and run once on the 36 valid independent faults. These faults had been opened in earlier work, so this is a post-hoc, exploratory evaluation, not a confirmatory one.

| Order | Mean rank of first failing test (36 faults) |
|---|---|
| DWS-P (witness first) | 1.94 |
| DWS-2, sorted | 1.94 |
| TRACE-L-fn, sorted | 1.94 |
| Full suite, sorted | 6.42 |
| DWS-2, random order (expected) | 1.88 |

*Table. First-failure rank by run order (`data/runs/dwsp_summary.md`).*

DWS-P reached the first failure earlier than the sorted DWS-2 order on 1 fault, tied on 34, and was later on 1 (a6-b02, tenant check that exempts staff: rank 2 against 1). It did not beat the expected rank of a random order of the same set (1.88). The result is null. The suites are small (8 to 17 test functions) and the DWS-2 set is already small, so first failures are found at rank 1 or 2 whatever the order. Almost all of the gain over the full suite (6.42 to 1.94) comes from selection, not from ordering. We therefore report no benefit from witness-first ordering on this data.

## VI. Discussion

**Soundness versus cost.** DWS offers a cost saving that follows from a narrow safety assumption: that failing tests are the ones that saw a denial. The authored faults mostly removed denials, so the saving looked free. The blind faults included two that made the allow path fail, and the saving disappeared when we made the selector safe for them. The sound variant equals line-level selection on cost. Any further saving must come from a different source than denial witnessing, and we did not find one. We think the more useful finding is the mechanism: a security-aware shortcut over generic coverage is only as sound as its model of how faults fail, and a fault author with a different taxonomy exposed that model.

**Evaluation lessons.** The result flipped between the authored and the independent sets: the probe from 50/50 to 25/40, DWS from 47/47 to 34/36. Evaluating a security tool on faults that share its authors' taxonomy overstated both. We recommend reporting independent faults first and the in-sample set as a sanity check.

**Complementarity.** The probe and the tests overlap heavily (23 shared of 25), so adding the probe to tests gives 2 more faults. The static audit overlaps less with the tests on the test-gap faults (4 of 15 against the probe's 2), but it misses most semantic faults. The three detectors together still leave 11 of 40 faults. Those are faults a tester would need domain knowledge to write assertions for: which role constant is right, whether a token expires, whether a signature is verified, how large an upload may be, whether a nested object binds a privileged field.

**What the static audit adds.** It had no false positives on the six parent apps or the 18 controls, and it catches 4 of the 15 test-gap faults on A1 to A4, against 2 for the probe. Its cost is that it cannot see wrong constants or wrong fields.

**Limits of the selection result.** We did not run pytest-testmon [26] (MIT license; it records per-test dependencies with Coverage.py and reruns tests whose changed files or methods they touch, with no security signal) or a coverage.py line-level selector. The suites are 8 to 17 test functions, so the absolute savings are a few functions. Hit is selection-level, not a rerun, and a hit counts if any failing test is selected, not the targeted one. A strict-hit analysis would lower some hit rates and is not done.

**Future work.**

1. Human-written faults and real regressions from reversed bug-fix commits, with more than one blind author.
2. Real open-source FastAPI, Flask or Django apps with suites of tens to hundreds of tests.
3. A comparison with pytest-testmon and a coverage.py line-level selector, and end-to-end reruns with wall-clock cost including trace build.
4. Probe identities for tenant and role hierarchies (the probe caught 1 of 10 faults on A6), and change-aware probing on the independent faults.
5. A larger non-trivial control set (refactors, renames, dependency bumps, test-only changes).
6. Human labelling of the 200 agent patches with a double-labelled audit sample.
7. Live Semgrep, OSV-Scanner, ZAP and nmap runs once installed, reported as separate evidence.

---

## VII. Threats to Validity

**Same model family and one blind author per set.** The blind faults were written by an AI agent of the same model family as the assistant that produced the tools. The agent did not see the tools, but shared training may mean similar ideas of what an authorization fault is. The result may therefore be more optimistic for the tools than a human-written set would be. We have one blind author per fault set (A1 to A4 faults; A5 and A6 apps and faults), and no human labels.

**Tiny apps and thin test suites.** Six apps of 8 to 17 test functions, three of them near one template (A1 to A4). The apps' own tests miss 15 of 40 independent faults on A1 to A4 and 24 of 60 over six apps. Part of what we call a detector gap is a thin suite. A suite with more tests would raise the tests' column in Table IV and change the overlaps. Intervals are per app and wide (lower bounds 0.49 to 0.68 for the blind runs in Table VI).

**DWS-2 was designed after seeing a miss.** A1 to A4 are development data for DWS-2. A5 and A6 are its only held-out data, with one repaired fault. We have no held-out evidence beyond that.

**Freeze weaknesses.** Freezes are SHA-256 hash files with no signed tag or commit timestamp, and some files are untracked in git. The A4 freeze (`A4_HOLD_OUT_FREEZE.json`, 2026-10-18 per `docs/critical_review.md`) predates the trace selector and never constrained it. Its hash list omits `configs/security_context.json`. A4 is therefore not an independent hold-out for the file-level selectors. "Evaluated once" is a process statement without a run log.

**In-sample authored faults.** The 50 authored faults share a taxonomy with the probe and the selectors. A1's oracle suite was extended after the faults were written (a protocol deviation relative to A2 and A4, where the same gap left the fault invalid). The operator distribution is skewed (19 of 50 faults are skip-guard-on-route, per `docs/critical_review.md`). We use this set only as in-sample evidence.

**Edit locality.** The saving of every executed-code selector depends on whether the fault is function-local or module-level. Fault-versus-control is confounded with that distinction.

**No real-world RTS baseline, no real apps, no human labels.** We did not run pytest-testmon or any deployed Python RTS tool, we did not use open-source apps, and no human labelled any fault or agent patch. DWS-2 is not shown to differ from existing line-level selection in cost, and that is the finding.

**Selection-level hit is not detection.** We did not rerun the selected tests per strategy. Cost counts functions or files, not wall-clock, and excludes tracing and map-building time.

**Probe and audit scope.** The probe runs in-process on seeded apps, flags behaviour change and cannot separate a regression from an intended permission change. It was run on A5 and A6 after the first draft with only credentials added; it catches 1 of 10 faults on A6, so it does not generalise to tenant and role hierarchies. The static audit's rules were tuned on the parent apps and authored mutants, with two false positives on A5 and A6 fixed before the freeze. The audit and the blind-fault author are of the same model family. Semgrep, OSV-Scanner, ZAP and nmap were not run; skipped must not be read as clean.

**Literature.** The prior-art check is a limited search. It did not search ASVS directly, API fuzzers (Schemathesis, EvoMaster, RestTestGen, Akto), cache-header or upload-filename probing, or pytest-testmon. Several entries are unconfirmed in venue, year or authors.

**Inconsistent status documents.** `docs/WHAT_IS_REAL.md` states 14 oracles for A1 at first writing and 16 since 2026-11-21. We use 16, from `dws_a1.md`.

**How this version answers the critical review.** The circularity concern (C1) is addressed by the independent set, with its same-family limit stated. The held-out concern (C2) is addressed by reporting A2 to A4 authored results as same-author replication and by marking DWS-2's development and held-out data. The novelty concern (C5) is addressed by dropping DWS and TRACE as contributions. Granularity (C3) and cost (C4) are addressed only in part: we report test functions and per-fault means, but not strict hit or wall-clock. Statistics (I3) and controls (I4) remain open.

---

## VIII. Conclusion

On 40 independently authored faults in four small FastAPI apps, the apps' own tests catch 25, an access-control matrix probe 25, and a static source audit 13. Together they catch 29, and 11 faults go undetected, mostly semantic. The probe's 50/50 on our own faults did not generalise. A denial-witness test selector saved test functions over line-level trace selection but missed 2 of 36 valid independent faults. The repaired variant is sound on these data and costs the same as line-level selection. A change-aware probe cut matrix cells by 55.4% to 78.8% and lost 2 of 50 authored faults. All of this is exploratory. The next steps, in order, are human-written faults and real regressions, a comparison with pytest-testmon on real open-source apps, and end-to-end reruns.

---

## IX. AI-Assistance Disclosure

An AI assistant (Claude) produced code, analysis scripts and draft text for this project, including the probe, the selectors, the static audit, the mutation scripts and this manuscript. A separate AI agent of the same model family wrote the blind faults and the apps A5 and A6. The human authors verify every claim against the data files listed in the claims checklist and are responsible for the work. [Authors to state who reviewed the oracles and the fault definitions.]

## X. Data Availability

Code, six apps, mutation scripts, selectors (`pipeline/dws_rts.py`, `pipeline/dws2_rts.py`, `pipeline/trace_rts.py`), the probe (`pipeline/authz_matrix.py`, `pipeline/authz_change_aware.py`), the static audit (`pipeline/static_authz_audit.py`), the report generator (`pipeline/vapt_report.py`), blind fault fixtures, validation CSVs and result tables (`data/runs/`) will be in the artifact repository [URL withheld for review; DOI placeholder]. The 200 agent patches are included with `unlabeled` sidecars. API keys and raw run logs are excluded. All commands operate on repository apps in-process or on loopback only. Freeze records: `data/runs/dws_freeze.sha256`, `dws2_freeze.sha256`, `static_audit_freeze.sha256`, `selector_freeze_a2a3.sha256`, `A4_HOLD_OUT_FREEZE.json`.

---

## References

References were re-checked on 2026-11-22 (`docs/verification_references.md`). Entries marked "checked from a search record only" were not opened; entries not shown here (HyRTS and similar tools, Huang 2009, Martin and Xie 2006, Burp extension tools) were not re-checked and are not relied on for any claim.

[1] M. Felderer and E. Fourneret, "A systematic classification of security regression testing approaches," *Int. J. Softw. Tools Technol. Transfer*, 2015. *(Checked from a search record only; page not opened.)*
[2] M.-A. Laverdiere and E. Merlo, "Detection of protection-impacting changes during software evolution," in *Proc. SANER*, 2018, doi:10.1109/SANER.2018.8330230.
[3] Y. Liu, J. Zhang, P. Nie, M. Gligoric, and O. Legunsen, "More precise regression test selection via reasoning about semantics-modifying changes (FineRTS)," in *Proc. ISSTA*, 2023, pp. 664-676, doi:10.1145/3597926.3598086.
[4] G. Zhang, L. Liu, Z. Chen, and J. Wang, "Hybrid regression test selection by integrating file and method dependences," in *Proc. ASE*, 2024, pp. 1557-1569, doi:10.1145/3691620.3695525.
[5] R. Greca, B. Miranda, and A. Bertolino, "State of practical applicability of regression testing research: A live systematic literature review," *ACM Comput. Surv.*, vol. 55, no. 13s, 2023, doi:10.1145/3579851.
[6] J. Guo and H. Cai, "EvoTaint: Incremental static taint analysis of evolving Android apps," *ACM Trans. Softw. Eng. Methodol.*, vol. 35, no. 4, 2026, doi:10.1145/3743132.
[7] T. Szabó, "Incrementalizing production CodeQL analyses," in *Proc. ESEC/FSE (Industry)*, 2023, doi:10.1145/3611643.3613860.
[8] M. Vero, N. Mundler, V. Chibotaru, V. Raychev, M. Baader, N. Jovanovic, J. He, and M. Vechev, "BaxBench: Can LLMs generate correct and secure backends?" arXiv:2502.11844, 2025.
[9] S. Zhao, D. Wang, K. Zhang, J. Luo, Z. Li, and L. Li, "Is vibe coding safe? Benchmarking vulnerability of agent-generated code in real-world tasks (SusVibes)," arXiv:2512.03262; accepted at ICML 2026 per the arXiv page.
[10] J. Hwang, T. Xie, D. El Kateb, T. Mouelhi, and Y. Le Traon, "Selection of regression system tests for security policy evolution," in *Proc. ASE*, 2012, pp. 266-269, doi:10.1145/2351676.2351719. *(Checked from a search record only.)*
[11] Huang et al., "Selective regression test for access control system employing RBAC," ISA 2009. *(Not re-checked.)*
[12a] M. Gligoric, L. Eloussi, and D. Marinov, "Practical regression test selection with dynamic file dependencies (Ekstazi)," in *Proc. ISSTA*, 2015, pp. 211-222.
[12b] O. Legunsen, F. Hariri, A. Shi, Y. Lu, L. Zhang, and D. Marinov, "An extensive study of static regression test selection in modern software evolution," in *Proc. FSE*, 2016, pp. 583-594.
[13] HyRTS, TestSage and RTS++. *(Not re-checked.)*
[14] C. Xiang, L. Zhong, E. Mugnier, N. Nguyen, Y. Zhou, and T. Xu, "Testing access-control configuration changes for web applications," arXiv:2505.12770, 2025 (preprint; no venue shown).
[15] AuthMatrix, Autorize and Auth Analyzer (Burp extensions). *(Not re-checked.)*
[16] D. Corradini, M. Pasqua, and M. Ceccato, "Automated black-box testing of mass assignment vulnerabilities in RESTful APIs," in *Proc. ICSE*, 2023, arXiv:2301.01261.
[17] A. Mazidi, D. Corradini, and M. Ghafari, "Mining REST APIs for potential mass assignment vulnerabilities," in *Proc. EASE*, 2024, arXiv:2405.01111.
[18] apidor; peerigon access-control-testing; Trickest; Palo Alto Unit 42 BOLABuster; Escape. *(Not re-checked.)*
[19] V. Atlidakis, P. Godefroid, and M. Polishchuk, "Checking security properties of cloud service REST APIs," in *Proc. ICST*, 2020, pp. 387-397, doi:10.1109/ICST46399.2020.00046.
[20] G. Noseevich and A. Petukhov, "Detecting insufficient access control in web applications (AcCoRuTe)," 1st SysSec Workshop, 2011, pp. 11-18. *(Checked from a search record only.)*
[21] C. J. A. Pereira and E. L. G. Alves, "AutoMutSec: Mutation testing for authorization policies in Spring Security," in *Proc. SAST (XI Simposio Brasileiro de Testes de Software Sistematico e Automatizado)*, 2026, pp. 89-98.
[22] Martin and Xie, "Automated mutation testing of access control policies," NCSU TR-2006-12. *(Not re-checked.)*
[23] D. Xu, R. Shrestha, and N. Shen, "Automated strong mutation testing of XACML policies," in *Proc. SACMAT*, 2020, doi:10.1145/3381991.3395599. *(Checked from a search record only.)*
[24] SecMutBench team, "SecMutBench," Hugging Face dataset v2.8.0, MIT license; paper under review (submitted to AIware 2026). Authors withheld.
[25] OWASP API Security Top 10 2023; OWASP Web Security Testing Guide; OWASP ASVS 4.0.3 (requirement numbers in this paper were checked on 2026-11-22; ASVS 5.0.0 renumbers all requirements).

[26] pytest-testmon, MIT license, v2.3.1, https://github.com/tarpas/pytest-testmon (tool documentation at https://testmon.org; no paper found). We did not run it.

---

## Claims Checklist (every numeric claim and its source file)

| Claim | Source |
|---|---|
| Test files A1 7, A2 3, A3 4, A4 3 | `data/runs/heldout_a1.md` to `heldout_a4.md` |
| Test functions A1 16, A2 8, A3 17, A4 11; A5 and A6 16 each | `data/runs/dws_a1.md` to `dws_a4.md`; `blind_dws2_a5a6.md` (B1 mean) |
| 50 authored faults (13, 10, 14, 13), 47 valid (13, 9, 13, 12), 12 controls | `data/runs/authz_eval.md`; `heldout_a*.md` |
| 60 blind faults (10 per app), valid 5, 6, 8, 6, 4, 7 = 36; gaps 5, 4, 2, 4, 6, 3 = 24; no broken faults | `data/runs/blind_summary_a1a4.md`; `blind_summary.md` |
| 3 controls per app, 18 blind controls, 0 flagged by static audit | `data/runs/static_audit_results.md` |
| Tests 25/40, probe 25/40, static 13/40 on A1 to A4; per-app counts | `blind_summary_a1a4.md`; `authz_blind.md`; `static_audit_results.md` |
| Tests + probe 27/40; all three 29/40; per-app combination columns | `docs/Q2_PIVOT_PLAN.md` 11g (computed from those CSVs) |
| Among 15 test gaps: probe 2 (A2 1/4, A3 1/2, A1 0/5, A4 0/4); static 4 (A1 1/5, A2 2/4, A3 1/2, A4 0/4) | `authz_blind.md`; `static_audit_results.md` |
| Probe catches 23 of 25 test-caught; static catches 9 of 25 test-caught | `authz_blind.md` (5+6+6+6); `static_audit_results.md` (3+2+2+2) |
| 11 faults missed by all three, and their classes | derived from the miss lists in `authz_blind.md` and `static_audit_results.md` and the oracle-gap lists in `blind_summary_a1a4.md` |
| Wrong-role-constant faults missed by static audit on all 5 | `static_audit_results.md` missed list (a2-b02, a3-b02, a4-b02, a5-b01, a6-b01) |
| Static audit 19/60 over six apps, 0 v0 findings, 0 of 18 controls flagged; A5 3/10, A6 3/10 | `data/runs/static_audit_results.md` |
| Probe 50/50 authored, 0 of 12 controls | `data/runs/authz_eval.md` |
| DWS 34/36; DWS-2 36/36; TRACE-L-fn 36/36; B1 36/36; per-app hits, mean functions, Wilson intervals | `blind_summary_a1a4.md`; `blind_summary.md`; `blind_dws2_a1a4.md`; `blind_dws2_a5a6.md` |
| The 2 DWS misses: a3-b05 (check-on-wrong-object-id), a6-b02 (tenant_check_staff_exempt) | `blind_dws2_a1a4.md`; `blind_dws2_a5a6.md` |
| a3-b05: DWS 1 function, DWS-2 and TRACE-L-fn 6; five allow-path failing tests | `blind_dws2_a1a4.md`; `docs/DWS2_NOTE.md` |
| DWS-2 equals TRACE-L-fn function counts on every valid fault; A5 control mean 3.3 vs 3.0 | `blind_dws2_a1a4.md`; `blind_dws2_a5a6.md`; `docs/DWS2_NOTE.md` |
| DWS-2 designed after the A3 miss; frozen before A5 and A6 opened | `docs/DWS2_NOTE.md` protocol statement |
| Authored: DWS, TRACE-L-fn, B1 47/47; means 4.23/7.38, 1.33/2.44, 1.77/3.92, 1.50/2.50; control means for DWS 12.00, 6.00, 12.00, 8.33 | `data/runs/dws_summary.md`; `docs/DWS_ALGORITHM.md` |
| File-level hits (B2, B3, CAD-A, CAD-B/C/D, B5, TRACE-L) and mean files | `data/runs/heldout_a1.md` to `heldout_a4.md` |
| A4 CAD miss list and attribution hypothesis | `heldout_a4.md`; `docs/Q2_PIVOT_PLAN.md` 11d |
| Change-aware cells, savings, 2 of 50 lost, trace build 5.2 to 8.1 s, A1 113.0 s to 71.6 s | `data/runs/authz_change_aware.md` |
| 200 agent patches; 89 ran (84 and 5); 111 failed (95 from second provider); 1 patch newly failed 2 oracles | `data/runs/agent_oracle_results.csv`; `docs/Q2_PIVOT_PLAN.md` section 11 |
| kappa = 1.00 on 6 items, two AI stand-ins | `docs/critical_review.md` (verified against `labeling/agreement.md`) |
| Skip-guard 19 of 50; A4 freeze date and omitted file | `docs/critical_review.md` (computed from `mutant_validation*.csv`) |
| Static audit: ten rule names, 3-hop closure, frozen hash, run once | `docs/STATIC_AUDIT.md`; `data/runs/static_audit_results.md` |
| Probe techniques 1 to 12 and standards mapping (Table III); scanners skipped | `docs/VAPT_TECHNIQUES.md`; `docs/novelty_prior_art.md` |
| Sample report: 2 builds, 5 findings, all High | `docs/sample_vapt_report_a1.md` |
| JcgEks, AutoMutSec ten operators, SecMutBench 339 samples, 30 CWE types, 1,869 mutants | `docs/novelty_prior_art.md`; `docs/literature-matrix.md` (via earlier drafts) |
