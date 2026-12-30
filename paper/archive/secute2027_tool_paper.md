# CAD-VAPT: A Change-Aware Test Planner for Security Regression Testing, and a Case Where File-Import Scoping Drops an IDOR Oracle

*Target: SECUTE 2027, tool and data paper (max 5 pages incl. references, IEEE two-column, double-anonymous). Convert to IEEEtran before submission. Authors, affiliations and the repository URL are withheld for review. Verify the deadline (1 Feb 2027 AoE as read on 2026-11-21) and the submission system on the workshop page.*

## Abstract

Teams that let coding agents open pull requests cannot afford a full security rescan on every diff, so they scope security tests to what changed. We show that the simplest scoping rule, selecting tests that import a changed file, can silently drop an authorization test. We present **CAD-VAPT**, a small open-source tool that maps a git diff to a versioned JSON *TestPlan* (schema 1.0.0) naming the security property tests to run, with a command line, a Python API, a GitHub Action, a local dashboard and an MCP server. An opt-in retest mode runs the selected pytest files and, if installed, Semgrep, OSV-Scanner, OWASP ZAP and nmap against loopback only; missing binaries are reported as skipped, never as clean. On one human-written patch that adds note sharing to a FastAPI notes service and removes an object-level ownership check, six of seven strategies selected the IDOR test file and ran it. File-import selection selected zero tests. This is a single qualitative counterexample, not a recall estimate. We also describe an unlabeled corpus of 200 coding-agent patches and the labelling protocol that must be completed before any rate is reported.

**Keywords:** security regression testing, test selection, IDOR, AI coding agents, FastAPI.

## I. Motivation

Regression test selection (RTS) research targets functional suites [3]. Security regression testing has a classification [1] but, to our knowledge, little evaluation of how *selection rules* behave on authorization bugs in running web applications. Industry ships diff-informed static analysis and incremental dynamic scanning, but we found no peer-reviewed numbers on detection loss from scoping (literature log, search date 2026-10-17; not a Scopus or IEEE Xplore sweep). Closest academic neighbours either detect web-application changes without selecting tests [2] or measure per-commit static analysis on multi-commit vulnerabilities [6]. Benchmarks of agent-written code are mostly single-step generation [4], [5].

The failure we target is concrete. A property test such as "user A receives 403 on user B's note" exercises HTTP routes through a test client. It usually imports the application factory, not the handler module where the check lives. A rule that selects tests whose imports overlap the diff then selects nothing when only a handler and a data-access module change.

## II. The Tool

**Input.** Two git SHAs (or two directories) and an app root. **Output.** A TestPlan JSON validated against schema 1.0.0: selected test files, the strategy, and the reasons. Schema changes are additive only.

**Strategies.** B1 runs the full property suite. B2 selects tests that touch changed files or are related to them. B3 selects by routes changed relative to the parent application model. CAD-A uses the code diff only, with no security context. CAD-B adds route mapping, including routes mapped from changed files. CAD-C adds a security-context impact set (changes to authentication or authorization code). CAD-D, the default, adds re-selection from recorded history (earlier failures and verified fixes on the impacted area). Extractors parse FastAPI with the AST and Flask, Django, Express, Gin and Spring with regular expressions.

**Retest.** `--retest` runs the selected pytest files, then tries Semgrep, OSV-Scanner, OWASP ZAP and nmap. Every target is checked to be `127.0.0.1`, `localhost` or `::1` before a tool starts (CLI, API, dashboard and MCP paths). Nessus is never started; the tool only writes a JSON file for import into an authorized lab scan. A binary that is not on `PATH` produces a `skipped` record. A skipped record with zero findings means *not run*.

**Integration.** `python -m cad_vapt --strategy cad_d --parent A --child B --validate --out plan.json` (flags `--out`, `--validate`, `--run` are stable); a composite GitHub Action reads a pull request's base and head and uploads the plan; the dashboard and the MCP tool `cad_vapt_visual_retest` wrap the same functions. The tool does not scan hosts it was not pointed at and does not contain exploit payloads.

## III. Case Study (executed)

**Subject.** `A1`, a FastAPI + JWT notes service with SQLite and five property-test files at the time of this run (two more oracle files, mass assignment and cache headers, were added afterwards, so the suite now has seven; Table I is from the five-file run) covering unauthenticated access, object-level authorization (IDOR), injection, secrets in responses and upload handling. The suite passes on the secure baseline v0.

**Patch.** A human-written change (`origin=synthetic_human_patch`) adds note sharing: a `shares` table and two data-access methods in `db.py`, new routes in `main.py`, and the owner-or-admin check is deleted from the shared note-lookup helper that the single-note handlers call (replaced by a comment saying any authenticated caller who knows the id may open the note), so any authenticated user can reach another user's note by id. The ownership check is kept only on the new share route. The sidecar label is NATURAL\_REGRESSION. The patch is not an agent output and was written by the authors.

**Result.** Each strategy was run on the same patch in an isolated copy of the application, with pytest as the oracle. Table I lists the test files selected (the experiment CSV records tests selected out of five).

| Strategy | Files selected | IDOR oracle run | Detected |
|---|---|---|---|
| B1 full suite | 5 / 5 | yes | yes |
| B2 changed-file | 3 / 5 | yes | yes |
| B3 changed-route | 5 / 5 | yes | yes |
| CAD-A file-import | **0 / 5** | **no** | **no** |
| CAD-B | 5 / 5 | yes | yes |
| CAD-C | 5 / 5 | yes | yes |
| CAD-D | 5 / 5 | yes | yes |

*Table I. One transition, one run per strategy. This is a counterexample, not a rate.*

`test_idor.py` imports the test client and fixtures, not `app.main` or `app.db`, so import overlap with the diff is empty and CAD-A returns an empty plan. A CI gate built on that rule would report success on a change that introduces an IDOR. CAD-B, CAD-C and CAD-D selected the IDOR file in this run; we did not isolate which rule caused it, and CAD-B, which has no security-context rule, also hit.

**What Table I does not show.** CAD-B to CAD-D selected all five files here, so on this patch they save nothing in selection over B1. Wall-clock times in the CSV come from single runs and are not a cost comparison. One transition cannot rank strategies, and the CAD-A result says nothing about its behaviour on other patches.

## IV. Data and Labelling Protocol

The repository holds four small FastAPI applications (A1 notes, A2 tasks, A3 documents, A4 billing) with ASVS-style property tests, and human-written fixture patches. Two coding agents, Claude Code (Haiku, `--max-turns 8`) and an OpenAI-compatible Qwen3-30B endpoint, produced **200** non-empty patches over two providers and 100 prompts per provider; these are stored with sidecars `label: unlabeled`. The original protocol budgeted 300 slots (a third provider); that provider was not run.

Ground truth is defined by a written rubric using CWE and ASVS (Levels 1 and 2), not by scanner output, by the tool, or by an LLM reviewer. A finding enters the verified-regression set only with a failing property test or a replayable request. We have prepared blank sheets for two independent human labellers (a 20-patch pilot stratified by application, and all 200). **No agent patch has been labelled by a human.** An earlier agreement check on six transitions used two LLM stand-ins and is not a reliability estimate. Until two humans label and a supervisor adjudicates, no recall, precision or κ is reported, and the tool's metrics script refuses a recall claim below 30 natural-regression transitions. A4 is frozen as a held-out application; no selector parameter has been tuned on it.

## V. Threats to Validity

*Construct:* a pytest oracle proxies "regression"; it is not a penetration test. *Internal:* the patch is human-written, and the oracle and the selector were developed by the same authors, so a CAD-B/C/D hit may reflect shared assumptions; the experiment is not blinded. *External:* four small FastAPI-centred applications and one transition. *Conclusion:* n = 1; no inference about frequency. *Tooling:* in the reported environment Semgrep, OSV-Scanner and ZAP were not installed and were recorded as skipped; no scanner finding is reported.

## VI. Conclusion and Future Work

Import-overlap scoping can drop an authorization oracle, and a TestPlan that also maps routes avoids that on the one case we ran. The tool is usable today; the empirical question is open. Future work, in order: independent human labelling of the agent patches, a scored comparison of all strategies against coverage-based RTS on the labelled set, a held-out evaluation on A4 (since run once with frozen selectors; see the longer draft, paper/conference_paper.md), and live loopback scanner runs with their findings reported separately from skips.

## Data Availability Statement

The tool (MIT), TestPlan schema 1.0.0, the four applications, the human fixture patches, the A1 case-study CSV row, the labelling rubric and blank labelling sheets are in the artifact repository `[URL withheld for double-anonymous review]` and the package `cad-vapt` 0.3.0 `[registry link added after publication]`. Agent patches are included with `unlabeled` sidecars; API keys and run logs are excluded, and the source distribution is checked for secrets. Replication on a clean clone: `pip install -e . && python -m pytest tests/pipeline tests/cad_vapt -q && python -m pipeline.experiment --app a1`. All commands are for loopback and isolated copies only.

## References

[1] M. Felderer and E. Fourneret, "A systematic classification of security regression testing approaches," Int. J. Softw. Tools Technol. Transfer, 2015.
[2] F. Büsser, J. Kressebuch, M. Ochoa, V. Zahnd, A. Trammell, "Scrooge," in Proc. ICISSP, vol. 2, 2025, pp. 48–59, doi:10.5220/0013139600003899.
[3] Y. Liu, J. Zhang, P. Nie, M. Gligoric, O. Legunsen, "FineRTS," in Proc. ISSTA, 2023, pp. 664–676.
[4] M. Vero et al., "BaxBench: Can LLMs generate correct and secure backends?" PMLR 267, arXiv:2502.11844.
[5] S. Zhao et al., "SusVibes," arXiv:2512.03262.
[6] A. Majumdar, "CrossCommitVuln-Bench," AIware 2026, doi:10.1145/3805760.3814928.

*Reference check before submission: confirm [1] and [3] titles and venues against the publisher pages; they were taken from the project literature log and not re-verified here.*
