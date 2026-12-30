# Change-Aware Security Regression Testing of AI-Evolved Web Applications: A Transition-Level Benchmark and Controlled Comparison of Test-Selection Strategies

**Status:** exploratory empirical report (2026-10-17). Pre-registered hypotheses H1–H5 are **not** confirmed. Do not cite this draft as a 90% recall result.

**Authors:** [names], RV College of Engineering, Bengaluru, India.  
**Correspondence:** [supervisor email]  
**Artifact:** `cad-vapt` **0.3.0 in-tree** (MIT); TestPlan schema `1.0.0`. PyPI upload is **not** done.  
**Ethics:** isolated local applications only (`docs/ethics-scope.md`). No third-party hosts.

## Abstract

Coding agents change web applications faster than teams can afford a full security rescan, yet scoping tests to *changed files* can miss authorization regressions whose tests never import those files. This repository contains **SecDrift-Bench** apps (four small FastAPI trees plus ASVS-style pytest oracles) and **CAD-VAPT**, a selector that maps a diff to a versioned TestPlan. On a **human-written** A1 sharing patch (`origin=synthetic_human_patch`), B1/B2/B3 and CAD-B/C/D included the T1 IDOR oracle; **CAD-A (file-import only) missed it** because `test_idor.py` does not import the changed handlers. Agent patches under `data/fixtures/agent/` are stored with sidecars **`label: unlabeled`**; they are **not** RQ1 n. Pre-registered H1–H5 are **not** confirmed. The integrable artifact is a CLI/SDK/GitHub Action, not a hosted pentest. PyPI upload is not done.

**Index terms:** security regression testing, regression test selection, AI coding agents, IDOR, FastAPI.

## I. Introduction

AI coding agents (interactive Claude Code; cheaper OpenAI-compatible one-shots such as Nebius-hosted Qwen) emit pull requests that mix feature work with accidental authorization holes. Industry already ships *diff-informed* SAST and incremental DAST; academic RTS (FineRTS, uRTS, JcgEks) targets functional unit tests. Felderer and Fourneret classified *security* regression testing but did not evaluate selectors on AI-evolved *running* web apps with independently verified labels.

We do **not** claim to discover “security drift.” Danielsen and Berge (Aalborg MSc, 2026) already used that phrase. Our intended contribution is a **transition-level benchmark plus a comparison of selection strategies**, including the negative result that file-import scoping drops IDOR tests.

**Research question (PRQ).** For web applications evolved by coding agents, how do change-aware security test selectors compare with full rescan in verified-regression recall and cost, and where do they fail?

This draft answers a *narrower* engineering question with executed data: on human patches with NATURAL_REGRESSION sidecars, which of B1–B3 and CAD-A–D include the IDOR property tests? Agent lineages are started, not completed.

## II. Related Work

Peer-reviewed and grey sources are tabulated in `docs/literature-matrix.md` (search date 2026-10-17; not a full Scopus sweep). Closest neighbours: Scrooge (ICISSP 2025) detects web-app changes but does not select tests; CodeQL incremental/diff-informed analysis and Xygeni incremental DAST publish no detection-loss numbers; SusVibes/BaxBench/SecureVibeBench are mostly single-step generation; CrossCommitVuln-Bench shows per-commit SAST detecting 7% of multi-commit Python CVEs. **Gap we target:** verified regression recall vs full rescan for *security-property tests* on AI-evolved web apps. We have not closed that gap at protocol scale.

## III. Method

### A. Apps and oracles

Four isolated FastAPI+JWT apps (A1 notes, A2 tasks, A3 documents, A4 held-out billing). Property tests encode ASVS L1/L2 controls (unauthenticated 401, IDOR 403, upload path/MIME, no secrets in JSON). Scanners (Semgrep, OSV, ZAP) are optional and were **skipped** when binaries were absent; skip JSON is not a clean scan.

### B. Strategies

B1 full property suite; B2 changed-file; B3 changed-route; CAD-A file-import only; CAD-B/C add security context / route mapping; CAD-D adds historical re-selection. B4–B7 (scanner defaults, coverage RTS, LLM review, random) are pre-registered and **not executed** here.

### C. Labels

The labelling *rubric* is CWE + ASVS (`labeling/rubric.md`). Dual **human** labels are **not done**. ECC is an experimental *agent* factor, never the rubric. Do not cite LLM agreement as human κ.

### D. Agents

Claude Code Haiku (`--max-turns 8`) and Nebius OpenAI-compatible chat (catalog model `Qwen/Qwen3-30B-A3B-Instruct-2507` after Qwen2.5-Coder-32B returned HTTP 404). Trajectories store `fake: false`, `resulting.patch`, pytest JSON. Empty 404 runs are excluded from n.

## IV. Results (executed only)

### A. Selector debug (human patches)

On A1 transition 1 (NATURAL_REGRESSION IDOR in sharing patch): B1/B2/B3 HIT; **CAD-A MISS** (0 tests selected); CAD-B/C/D HIT. That is a **qualitative counterexample**, not a recall percentage. Experiment CSVs live under gitignored `data/runs/`; this draft does **not** quote a cost ratio or Wilson width as a confirmatory result. `pipeline/metrics.py` refuses a 90% recall claim below n=30 NATURAL_REGRESSION rows.

### B. Agent transitions

Agent `*.patch` files exist under `data/fixtures/agent/` (on the order of **200** files in a full local tree). Sampled sidecars are `label: unlabeled`. The protocol still budgets **300** slots (third provider unused). This is **not** a labelled comparison of interactive vs cheap one-shot agents.

### C. Product artifact

In-tree `cad-vapt` **0.3.0**: `select_from_git` / `select_from_dirs` / `run_selected` / `retest_from_plan`, schema 1.0.0 bundled, GitHub Action on `pull_request`, local dashboard and MCP. Language extractors: FastAPI AST; Flask/Django/Express/Gin/Spring regex. **Not on PyPI until a human uploads.**

## V. Threats to Validity

**Construct:** pytest IDOR oracles proxy “verified regression,” not a pentest. **Internal:** human patches are not agent trajectories; mixing them with RQ1 drift rates is invalid. **External:** four toy apps, FastAPI-heavy. **Conclusion:** H1–H5 untested at pre-registered n; CAD-A miss is a qualitative, reproducible counterexample to file-only scoping. **Reliability:** human κ pending. **Tooling:** ZAP/Semgrep not on PATH in the reported environment.

## VI. Conclusion

File-import security test selection can drop IDOR tests that do not import changed files. A route- and history-aware TestPlan is a plausible CI gate for mixed human/agent PRs. A proper confirmatory paper still needs overnight agent generation, two human labellers, B5/B6, and A4 freeze. Until then this manuscript is an **artifact + CAD-A negative example + protocol**, not a Q1 confirmatory study.

## Appendix A — Replication

```powershell
pip install -e .
python -m pytest tests/pipeline tests/cad_vapt -q
python -m cad_vapt --help
python -m pipeline.experiment --app a1 --dry-run
```

Authorized loopback only. Do not scan third-party hosts.

## Appendix B — Data availability

Human fixtures: `data/fixtures/*/transitions/`. Agent patches: `data/fixtures/agent/` and `agents/trajectories/` (`fake: false`). Experiment CSVs are local (`data/runs/`, gitignored) and must be regenerated, not invented.
