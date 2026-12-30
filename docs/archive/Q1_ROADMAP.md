# Roadmap: from the current authz draft to a Q2 (stretch Q1) journal submission

Written 2026-11-28. Builds on `docs/Q2_PIVOT_PLAN.md`, `docs/PUBLISH_PLAN.md` and
`docs/critical_review.md`; it does not replace their honesty rules.

## 0. Ground rules

* **Timeline reality.** Journal review takes months. By the EL deadline the
  achievable claim is *"submission-ready manuscript, preprint posted, submitted
  to journal X"*, not "accepted in a Q2 journal".
* **Quartiles.** Check every journal on scimagojr.com (subject category and
  year) on the day you submit. Aggregators disagree.
* **Numbers.** Every number in the paper comes from a script in this repo and
  is regenerated, never typed by hand (`python -m authz.analyze` →
  `data/authz/results.md`).
* **Scope.** All testing runs on our own apps or on deliberately vulnerable
  training APIs, locally, in a sandbox. No scanning of third-party deployments.

## 1. Why a reviewer would reject the current draft

| # | Problem | Evidence |
|---|---|---|
| R1 | Results and Conclusion are empty; abstract has `[P]%` placeholders | `paper/cadvapt-authz.md` |
| R2 | Subjects are 4 small apps written by us | §IV-B of the draft |
| R3 | Ground truth shares canary seeding with the scanner, so 100% recall is partly built in | §VI of the draft |
| R4 | The headline idea (effect confirmation) shows no gain: identical numbers with and without it | `data/authz/results.md` |
| R5 | AI-agent study has 0 truly vulnerable patches; it cannot support "catches agent regressions" | same |
| R6 | Abstract says 40 mutants incl. 9 benign controls; table shows 31 | abstract vs results |
| R7 | Covers only API1 (BOLA) and API5 (BFLA) of the OWASP API Top 10 | rules R1–R5 |

Each work package below closes one or more of these.

## 2. The paper we are aiming for

**Thesis.** *Effect-confirmed, differential testing finds the API weaknesses that
are invisible from outside: logic-level authorization and data-exposure flaws
that return normal-looking 2xx responses, and it attributes each one to the code
change that introduced it.*

The novelty stays one coherent technique (canaries + effect confirmation +
version diff), extended to more OWASP API classes, and evaluated against
independent ground truth and strong baselines.

## 3. Work packages

### WP1. Fix the draft (closes R1, R4, R6): 2–3 days
* Copy the generated tables into §V; write the Conclusion.
* Make the ablation real: include the benign `SOFT_DENY` controls and add
  controls where a 2xx carries no access (empty bodies, echoed own data,
  ignored writes). Report with/without confirmation on those controls; this is
  where confirmation must show its value. If it does not, say so and drop C1 as
  a headline claim.
* Reconcile mutant counts across abstract, tables and data.
* Move the AI-agent corpus to a "false-alarm rate on correct changes" result
  (2 vs 32 property-test failures), not a detection claim.

### WP2. Independent ground truth (closes R2, R3): 1–2 weeks
* **Deliberately vulnerable training APIs** whose authors document the intended
  flaws: VAmPI (Flask, has a vulnerable/secure toggle) and crAPI (needs Docker).
  Ground truth = the project's own documented flaw list, not our oracle.
  The secure/vulnerable toggle gives a natural before/after pair for the diff.
* **Blind faults.** Extend `data/fixtures/blind/` (already 48 entries by an
  external author) to all subjects, with a second author and Cohen's κ on labels.
* **Second framework.** Port at least one subject to a non-FastAPI stack
  (Flask via VAmPI counts) so the tool is not FastAPI-only.
* Report true positives by truth source (documented, blind-authored, mutant).

### WP3. Cover more of the "invisible" API classes (closes R7): 1–2 weeks
All new checks reuse the canary + effect-confirmation design, so they extend
the contribution instead of bolting on a scanner.

| OWASP API 2023 | New check (confirmed by observed effect) | Status today |
|---|---|---|
| API1 BOLA | existing R1/R4 | done |
| API5 BFLA | existing R3 | done |
| API3 BOPLA: excessive data exposure | seed canaries with marked *private* fields; flag responses to other identities that contain them | static/property only |
| API3 BOPLA: mass assignment | send privileged fields in writes; confirm via owner read-back that owner/role changed | static + `pipeline/authz_matrix.py`; port into `authz/` |
| API9 inventory (shadow/zombie routes) | compare runtime route table and version-to-version spec diff; probe routes absent from the spec with the same matrix | `added_ops` only |
| API2 authentication | token-validation conformance: the API must reject missing, malformed and expired credentials on every secured operation | anonymous-access rules only |
| API8 misconfiguration | existing `cad_vapt/webchecks.py` (headers, CORS, cookies) | done, outside paper |
| API4, API6, API7, API10 | declared out of scope, with a reason, in the threats section | none |

Scope statement for the paper: *logic-level classes API1, API2 (partial), API3,
API5, API9*. That is an honest, defensible "invisible API" coverage claim.

### WP4. Baselines a reviewer respects: 1 week
* EvoMaster with its access-policy oracles (Sahin, Zhang, Arcuri, arXiv
  2604.00702); it is open source and the closest automated competitor.
* Existing token-swap (Autorize-style) baselines.
* OWASP ZAP API scan as the "outside-in scanner" comparator (this is the
  PRAWL-style class of tool).
* Hand-written property tests (already there).

### WP5. Statistics and validity: 3–4 days
* Pre-register RQs and analysis before running WP2/WP3 (date the file).
* Wilson or bootstrap CIs, clustered by subject.
* Cost: requests, seconds, versus each baseline.
* Threats: canary scope, scope-file dependency, framework coverage.

### WP6. Related work and artifact: 2–3 days
* Add BolaZ (arXiv 2507.02309; a repository lists it in ACM TOSEM: verify),
  BOLARAY (CCS'24), the Petri-net BOLA paper (Int. J. Inf. Security 2025),
  EvoMaster access policies, AuthProbe, ACtests (arXiv 2505.12770), and shadow/
  zombie API practice (APIClarity, Wallarm docs) as non-academic context.
* Documented search protocol (databases, strings, dates).
* Artifact: tagged release + Zenodo DOI, one-command reproduction.
* AI-use disclosure as journals require.

## 4. Venues (verify quartile and scope before submitting)

| Venue | Why it fits | Expected class (verify) |
|---|---|---|
| International Journal of Information Security (Springer) | published the Petri-net BOLA paper we compare with | Q2 per aggregators |
| Journal of Information Security and Applications (Elsevier) | applied security testing | Q2 per aggregators |
| Computers & Security (Elsevier) | security testing + empirical evaluation | Q1 per aggregators |
| ACM TOSEM / Empirical Software Engineering | stretch; needs WP2–WP5 done well | Q1 |

Fast early milestone: a workshop or tool-track version while the journal
version is in review.

## 5. Schedule to the EL deadline (assumed 15 Dec 2026, confirm)

| Dates | Work |
|---|---|
| 28 Nov – 1 Dec | WP1 complete; pre-registration file for WP2/WP3 |
| 2 – 7 Dec | WP2 (VAmPI first; crAPI if Docker works) + WP3 data-exposure and mass-assignment checks |
| 8 – 11 Dec | WP3 inventory + auth conformance; WP4 baselines; rerun full study |
| 12 – 14 Dec | WP5 statistics, WP6 related work, artifact DOI, preprint |
| 15 Dec | Submit; show teacher: manuscript, preprint link, submission receipt, artifact |

## 6. What to tell the teacher

Allowed: "We built and evaluated an effect-confirmed differential API
authorization tester, covering OWASP API1/2/3/5/9, evaluated on independent
ground truth against EvoMaster, token-swap and ZAP baselines; the manuscript is
submitted to <journal> (Q2 in SCImago <category>, <year>)."

Not allowed until true: "accepted", "Q1 results", "finds all API attacks".
