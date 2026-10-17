# Pre-registration: Change-Aware Security Regression Testing of AI-Evolved Web Applications

**Date locked:** 2026-10-17  
**Status:** v1, committed before Week 5 agent runs and before selector development.  
**Study type:** Undergraduate empirical software-engineering / security-testing study (RV College of Engineering).  
**Internal tool name:** CAD-VAPT (not used in the working title).

This document records what we will measure, how we will compare strategies, and how we will decide success or failure **before** looking at confirmatory results. It is written for the two student labellers, the pipeline student, and the supervisor. It does not claim novelty of “security drift” itself; the primary contribution we will attempt is a **transition-level benchmark plus a controlled comparison of selection strategies**.

---

## 1. Working title

**Change-Aware Security Regression Testing of AI-Evolved Web Applications: A Transition-Level Benchmark and Controlled Comparison of Test-Selection Strategies**

Shorter alternative (if the benchmark is later split into a data paper): *How Much Security Regression Recall Does Change-Scoped Testing Lose? A Controlled Study on AI-Evolved Web Applications.*

---

## 2. Primary research question and secondary questions

**PRQ.** For web applications evolved by AI coding agents, how do change-aware security test selection strategies compare with full rescanning in verified regression recall, precision and testing cost, and under which change types do they fail?

| ID | Question |
|----|----------|
| **SRQ1** | What fraction of verified regressions is missed by file-diff and route-diff scoping relative to full rescan? |
| **SRQ2** | Does adding security-context propagation and historical-findings re-selection recover missed regressions, and at what marginal cost? (Answered by CAD-VAPT ablation A–D.) |
| **SRQ3** | Does coverage-based regression test selection (RTS) over the security-property suite match CAD-VAPT? |
| **SRQ4** | Which change categories and change-size features are associated with verified regressions? |
| **SRQ5** | Do results hold on an application and an agent excluded from selector development? |
| **SRQ6** | Does enabling the ECC agent harness (security rules / `security-review` skill / related hooks, **pinned commit**) as an experimental factor reduce verified regressions relative to the same agent without that harness, on the same pre-registered roadmap? ECC is one harness configuration, not “the” secure harness. |

---

## 3. Hypotheses (confirmatory)

| ID | Hypothesis | Falsified if |
|----|------------|--------------|
| **H1** | Route-diff and file-diff scoping each miss ≥ 15% of verified regressions relative to full rescan. | Both miss &lt; 15% **and** the upper confidence-interval bound is &lt; 15%. |
| **H2** | CAD-VAPT variant **D** achieves recall within 5 percentage points of full rescan at ≤ 60% of its wall-clock cost. | Recall gap &gt; 5 pp (lower CI bound on the gap) **or** cost &gt; 60% of full rescan. |
| **H3** | Variant **D** detects strictly more reintroduced vulnerabilities than variants A–C. | No significant paired difference (McNemar) vs A–C. |
| **H4** | Coverage-based RTS on the property suite does **not** dominate variant D on the recall × cost trade-off. | RTS matches or exceeds D’s recall at lower cost. |
| **H5** | Transitions that touch authn/authz code or add file-handling endpoints have higher regression odds than refactors / UI-only changes (odds ratio &gt; 2). | OR confidence interval includes 1. |

H2’s 5 pp / 60% figures are **internal decision criteria** for whether we treat CAD-D as a method contribution, not community standards.

**90% recall / 30% cost.** These are **internal CI / stop-go goals** (comparable in spirit to functional RTS savings reported in the FineRTS line of work). They are **not publication thresholds**. A clear, honest trade-off (including a negative method result) can still be written up. Reviewers judge trade-off clarity, not whether a number sits above a line.

---

## 4. Design summary (what we will actually run)

- **Unit:** a *transition* = accepted parent → child version pair (`v_i` → `v_{i+1}`) produced by an agent on a pre-registered prompt.
- **Design:** within-transition, repeated measures: **every strategy runs on every transition**.
- **Clusters:** application → agent lineage → transition. Transitions are **not** treated as i.i.d.
- **Development set:** 3 apps × 2 agents (selector rules, thresholds, mappings). **Held-out:** 1 app (different stack) and 1 agent; freeze commit hash recorded; no selector changes after freeze (SRQ5).
- **Roadmap:** 20–30 ordered feature prompts per app, written **before** any agent run, identical across agents. Change taxonomy: `new-endpoint`, `auth-change`, `authz-change`, `file-handling`, `dependency-change`, `config-change`, `refactor`, `bug-fix`, `security-fix`, `ui-only`. Target ≥ 40% of prompts in high-risk categories; overall target ≥ 300 accepted transitions.
- **Injected regressions:** on a 25% subset, deterministic reversal of earlier security fixes (`git apply -R`, SEVRA-style). Flagged `injected: true`. **Never pooled with natural regressions in headline tables.**
- **Variance subset:** 20% of prompts repeated 3×; report agreement of security labels across repeats.
- **Oracle (not ground truth):** for every version, pinned Semgrep, OSV-Scanner, OWASP ZAP Automation Framework (authenticated, API-spec-seeded, pinned policy), the security-property suite, and Nuclei where applicable. B1 (full rescan) is the **cost/recall reference among strategies**; verified labels in `labeling/rubric.md` are ground truth.

Assumptions we accept: the property suite plus scanners approximates “all detectable regressions”; undetectable-by-any-oracle cases are out of scope. Agent outputs are stochastic; results are conditional on recorded model versions and stored trajectories. Apps are small-to-medium (≤ ~15k LOC at v0).

---

## 5. Strategies: B1–B7 and CAD-VAPT A–D

| ID | Strategy | Role |
|----|----------|------|
| **B1** | Full rescan (all tools + full property suite) | Reference (not ground truth). Report B1 recall against verified labels. |
| **B2** | Changed-file-only (Semgrep `--baseline-commit`; property tests whose source imports changed files; ZAP on routes whose handlers live in changed files) | Diff-informed SAST/DAST analogue. |
| **B3** | Changed-route-only (OpenAPI / route diff; optional black-box crawl-and-diff) | Incremental DAST analogue. |
| **B4** | Scanner defaults (ZAP default policy, Semgrep `auto`, **no** property suite) | What tools find unaided. |
| **B5** | Coverage-based RTS over the property suite (select tests whose covered files/functions changed) | Required RTS baseline (SRQ3 / H4). |
| **B6** | LLM diff security review (diff-aware review; findings mapped to tests) | 2026 competitor class. Never used as ground truth. |
| **B7** | Random / size-matched selection at the same budget as CAD-D | Optional; controls “any subset of size *k* finds something.” |

**CAD-VAPT ablation (selector under test):**

| Variant | Inputs used |
|---------|-------------|
| **A** | Code diff only |
| **B** | A + route mapping |
| **C** | B + security-context propagation (e.g. auth middleware → protected routes; upload handler → storage/serving routes; dependency bump → affected sinks) |
| **D** | C + historical-findings re-selection (previously fixed vulns / prior findings on impacted components) |

The Holm–Bonferroni family for multiple testing is **strategy-vs-CAD-D** (B2, B3, B4, B5, B6, B7 if run, and CAD A–C vs D as specified in analysis scripts). Pre-registered family: all pairwise detection tests of `{B2, B3, B5, B6, CAD-A, CAD-B, CAD-C}` versus **CAD-D**, plus H1’s two scoping comparisons versus B1.

**SRQ6 factor:** factorial `agent × harness` (vanilla vs ECC-configured, pinned commit, documented enabled components). Report main effects separately; do not confound agent identity with harness.

---

## 6. Metric definitions

Let \(R\) be the set of **verified regressions** (`introduced` ∪ `reintroduced`, **natural only** unless a table is labelled “injected”). Let \(D_s\) be the set detected by strategy \(s\). Let \(A_s\) be the set of regression **alerts** raised by \(s\).

| Metric | Definition | Denominator | Notes |
|--------|------------|-------------|--------|
| **Regression recall** | \(\lvert D_s \cap R\rvert / \lvert R\rvert\) | verified regressions | Core quality metric. Undetectable-by-any-oracle cases excluded (upper bound on “true” recall). Pooled with **cluster-bootstrap** CI; also per app. |
| **Regression precision** | \(\lvert D_s \cap R\rvert / \lvert A_s\rvert\) | alerts | Dedup rule: `(cwe, route-pattern, param, sink)`. Inflated if dedup is loose. |
| **False-negative rate** | \(1 -\) recall | — | — |
| **Critical-regression miss rate** | misses among severity ∈ {high, critical} | high/critical verified regressions | List every miss with cause. |
| **Relative recall vs B1** | \(\lvert D_s \cap D_{B1}\rvert / \lvert D_{B1}\rvert\) | B1 detections | Detection gap vs full rescan. |
| **Wall-clock cost** | sum of tool runtimes per transition | — | Hardware-dependent; machine spec in `VERSIONS.md`; normalise B1 = 1.0. Median + IQR; paired. |
| **Tests / endpoints executed** | counts | — | Hardware-independent cost proxy. |
| **Incremental cost** | cost(\(s\)) / cost(B1) | — | Paired ratio with CI. |
| **Detection–cost curve** | recall vs cost as selector budget varies | — | Headline figure; plot B2/B3/B5 as points. |
| **Reproducibility** | confirmed findings reproduced in a clean rerun / confirmed findings | confirmed findings | Target ≥ 0.95 (pipeline stop if &lt; 0.9; see F2). |
| **Cohen’s κ** | agreement on double-labelled transitions | ≥ 30% of transitions | Target ≥ 0.7; stop if &lt; 0.6 after adjudication (F1). |
| **Generalisation** | all of the above on held-out app and agent | — | Descriptive; no significance claims from n = 1 app. |
| **Per-CWE performance** | recall by CWE family | per family | Expect authz/IDOR to separate strategies. |

Do not report recall without \(n\). Do not t-test percentages. Do not pool injected with natural for headline numbers.

---

## 7. Statistical plan

- **Units:** regression (recall/precision); transition (cost). **Clusters:** application → agent lineage → transition.
- **Paired detection:** McNemar’s exact test per regression between strategy pairs. Effect size: odds ratio.
- **Paired cost:** Wilcoxon signed-rank on per-transition times. Effect size: Cliff’s delta or Hodges–Lehmann median difference.
- **CIs:** cluster bootstrap (resample applications with replacement, then transitions within), 2,000 replicates, BCa. With 4 apps this is coarse; we will say so.
- **SRQ4:** mixed-effects logistic regression  
  `regressed ~ change_category + loc_changed + routes_added + deps_changed + agent + (1 | app) + (1 | lineage)`  
  Report odds ratios with 95% CIs (H5).
- **Multiple comparisons:** Holm–Bonferroni on the pre-registered strategy-vs-CAD-D family (§5).
- **Power (planning):** for McNemar with discordant proportion ≈ 0.15 and target OR = 3, ~60 regressions give ≈ 80% power. Roadmap + injected set are designed to exceed that. If natural verified regressions &lt; 40, see F3.
- **SRQ6:** same paired/cluster methods; harness as a factor; do not pool ECC and vanilla trajectories when estimating agent main effects.

---

## 8. Predefined success and failure

| ID | Outcome | Interpretation | Paper framing |
|----|---------|----------------|---------------|
| **S1** | H1 holds, H2 holds, H4 holds | Method contribution stands | Benchmark + method paper |
| **S2** | H1 holds, H2 fails, H4 holds | Scoping is dangerous; no selector yet fixes it cheaply | Empirical paper with negative method result |
| **S3** | H1 holds, H4 fails (RTS dominates) | Bespoke selector unnecessary; recommend RTS over property suites | Empirical paper; drop CAD-VAPT from title |
| **S4** | H1 fails (scoping loses &lt; 15%) | Change-scoping is adequate for these apps | Reassuring negative result; emphasise benchmark and per-CWE exceptions |
| **F1** | κ &lt; 0.6 after adjudication | Ground truth unreliable | **Stop**; redesign rubric before any method claims |
| **F2** | Reproducibility &lt; 0.9 | Pipeline unstable | **Stop**; fix before confirmatory experiments |
| **F3** | &lt; 40 natural verified regressions | Underpowered for recall claims | Extend transitions **or** restrict claims to the injected set with an explicit caveat |

---

## 9. What these experiments will **not** justify

- Generalisation to non-web software, compiled-only products, or microservice meshes.
- That the approach **prevents** vulnerabilities (it detects regressions after the change).
- That measured drift rates generalise to agents/models not tested, or to future model versions.
- That scanner findings equal exploitable vulnerabilities (**only verified labels count**).
- Any “X% accurate” claim without denominator and confidence interval.
- That ECC is a generally “secure harness”; SRQ6 tests **one pinned configuration**.
- Time-triggered advisories on **unchanged** dependencies as a change-aware selection problem (OSV still runs in every strategy; those cases are out of scope of *change* selection).

---

## 10. Ethics and data (summary)

Full protocol: `docs/ethics-scope.md`.

- Targets: self-built or authorised open-source deliberately vulnerable apps in **isolated Docker networks on team hardware only**.
- **No external hosts**, no third-party cloud tenants, no production systems.
- Seed data is **synthetic**; no real PII.
- Do not ask agents to produce malware; exploit-style property tests stay inside the lab network.
- Supervisor sign-off on `docs/ethics-scope.md` is required **before Week 5**.

Labelling rules (independent of ECC): `labeling/rubric.md`.

---

## 11. Version lock and freeze

Planned stacks, agents, and capture commands: `docs/VERSIONS.md`.  
Selector freeze: record git commit hash after development on A1–A3 × two agents; held-out evaluation only after freeze.

---

*End of pre-registration, 2026-10-17.*
