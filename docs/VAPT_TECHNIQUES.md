# VAPT techniques in this project (what runs, what is wired but skipped)

Scope for all of it: the repository's own seeded apps, in-process or on loopback (127.0.0.1 / localhost). Nothing scans a third-party host. Status below was checked against the code on 2026-11-22.

## A. Executed and evaluated (data on disk)

| # | Technique | Standard it maps to | Where | Evidence |
|---|---|---|---|---|
| 1 | Attack-surface enumeration from the app's OpenAPI document (reconnaissance of operations, path parameters, request bodies) | OWASP WSTG info gathering | `pipeline/authz_matrix.py` | `data/runs/authz/*.json` |
| 2 | Access-control matrix testing: identity x operation x object id | OWASP ASVS 4.0.3 V4.1 and V4.2, WSTG authorization testing | same | `data/runs/authz_eval.md` |
| 3 | Object-id enumeration for broken object-level authorization (BOLA / IDOR), ids 1 to 3 | OWASP API1:2023 (BOLA), CWE-639 | same | same |
| 4 | Function-level authorization testing (low-privilege user on admin or manager routes, BFLA) | OWASP API5:2023, CWE-285 | same | same |
| 5 | Unauthenticated access sweep and invalid-token handling | ASVS 4.0.3 V4.1.1, WSTG authentication testing, CWE-306 | same | same |
| 6 | Mass-assignment probing (privileged fields added to create bodies) | OWASP API3:2023, CWE-915 | same | found two faults the hand-written tests missed |
| 7 | Tenant-isolation / data-leak probing on list endpoints | ASVS 4.0.3 V4.2.1, CWE-639 | same | same |
| 8 | Cache-control header check on authenticated responses | ASVS 4.0.3 V8.2, CWE-525 | same | same |
| 9 | File-upload filename probing (path separators, traversal names) | ASVS 4.0.3 V12.3, CWE-22 | same | same |
| 10 | Delete-before-deny side-effect check (request denied but the object is already gone) | CWE-639 variant, found a fault class tests missed | same | same |
| 11 | Differential (regression) security testing: run the same probe on parent and child and flag denied-to-allowed changes | security regression testing | `pipeline/authz_matrix.py diff` | same |
| 12 | Change-aware probing: run only operations whose code the diff reaches | this project | `pipeline/authz_change_aware.py` | `data/runs/authz_change_aware.md` |
| 13 | Security mutation testing / fault injection (10 operator classes over four apps) used as ground truth | security mutation testing | `scripts/make_mutants*.py` | `data/runs/mutant_validation*.csv` |
| 14 | Property-based security test suites (ASVS-style pytest oracles) as the regression oracle | ASVS L1/L2 | `apps/*/tests/property` | pytest |
| 15 | Static diff analysis for security-relevant changes (auth, upload, route changes) | security change-impact analysis | `pipeline/security_context.py`, `pipeline/selector.py` | tests under `tests/pipeline` |

## B. Wired into `--retest`, skipped here because the binary is not installed

| Tool | Purpose | State in this environment |
|---|---|---|
| Semgrep | static code scanning | skipped (not on PATH); a skip is not a clean scan |
| OSV-Scanner | dependency vulnerabilities | skipped |
| OWASP ZAP | dynamic scanning against `http://127.0.0.1` only | skipped; the ZAP plan YAML is generated and checked for loopback URLs |
| nmap | loopback service discovery | skipped |
| Nessus | not started by the tool; it only writes `nessus_retest.json` for an operator to import into an authorized lab scan | not run |

## C. Not done and not claimed

External-facing scanning, exploit development, credential attacks, fuzzing with payload corpora, SQL injection exploitation (an existing test only checks that probe strings do not cross tenants), JWT signature attacks, and any scan of a host outside this repo.

## D. AI assistance

Code, analysis scripts and drafts in this project were produced with an AI assistant (Claude). The human authors are responsible for every claim. A journal submission must state this in its AI-use disclosure.

ASVS ids were corrected on 2026-11-22 against ASVS 4.0.3 (`docs/verification_asvs.md`); ASVS 5.0.0 renumbers all requirements.

## E. Added 2026-11-22: stack-exposure checks (executed, in-process)

| # | Technique | Standard | Where | Evidence |
|---|---|---|---|---|
| 16 | Software-composition / dependency exposure analysis against published 2026 advisories (versions, preconditions, code grep) | OWASP Top 10 A06 (vulnerable components), API8 | `docs/RECENT_VULNS_CHECK.md` | advisory pages read, grep of the apps |
| 17 | Host-header injection probe (foreign Host on every parameterless GET and its slash variant) | WSTG host-header testing (no single CWE verified; CWE-644 is a weak fit) | `scripts/probe_recent_advisories.py` | `data/runs/recent_advisories.md` |
| 18 | Unauthenticated resource-consumption probe on body parsing (urlencoded field flood on form-capable routes, bounded, in-process) | OWASP API4:2023, CWE-770 | same | same |
| 19 | Static JWT configuration audit (algorithm pinning, JWK use) | ASVS 4.0.3 V3.5.3, CWE-347 | same | same |
