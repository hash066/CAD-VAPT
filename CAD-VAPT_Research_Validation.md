# Research Validation Report: Change-Aware Differential VAPT for AI-Evolving Software

Prepared 17 October 2026 for an undergraduate research team (RV College of Engineering).
Scope: novelty audit, skeptical review, research-gap statement, experimental protocol, architecture, metrics, journal targeting.

Evidence labels used throughout:

- **[PR]** peer-reviewed publication with verified venue/DOI.
- **[PP]** preprint (arXiv) — venue not verified or not yet published.
- **[GL]** grey literature (thesis, vendor report, product documentation).
- **[UV]** bibliographic detail not verified in this review; check before citing.

Nothing below is a prediction of acceptance. It is an assessment of whether the idea deserves the work and, if so, how to make the study hardest to reject.

---

## 1. Executive verdict: MODIFY (do not proceed with the plan as written)

**Keep the problem, change the contribution, change the primary claim.**

What the literature already covers (so you cannot claim it):

1. *AI coding changes introduce vulnerabilities, including across iterations.* Established by peer-reviewed work at snippet level (Shukla et al., IEEE ISTAS 2025), patch level (Sajadi et al. 2025 [PP]; MSR 2026 study of 7,200 agent PRs [PR]), repository-level feature requests (SusVibes, ICML 2026 [PR]; SecureVibeBench, ACL 2026 [PR]) and whole backends (BaxBench, ICML 2025 [PR]). A 2026 Aalborg MSc thesis [GL] already uses the exact phrase **"security drift"** and built a school-management app across 12 iterations × 4 LLMs × 3 stacks with manual pentesting at each stage. Your RQ1 as phrased ("how often do iterative AI changes introduce/remove/reactivate vulnerabilities") is therefore not a novel question; a peer-reviewed, transition-level, tool-verified version of it would be a *secondary* contribution at best.
2. *Diff-aware / change-aware security scanning exists in practice.* GitHub CodeQL ships diff-informed and overlay (incremental) analysis [GL]; Xygeni ships incremental DAST that re-tests only endpoints whose semantic signature changed [GL]; NAT, StackHawk-style tools diff findings against a baseline scan [GL]; Anthropic's `claude-code-security-review` action is diff-aware [GL]. Your baselines B2 (file-diff) and B3 (route-diff) are *shipping products*, not strawmen. Scrooge (ICISSP 2025) [PR] detects black-box changes between two web-app versions to focus security testing.
3. *Security regression testing and change-based test selection are mature research areas.* Felderer & Fourneret's 2015 STTT classification [PR] already catalogues selection, prioritisation and minimisation approaches for security regression testing; Hwang et al. (ASE 2012) [PR] select regression tests for access-control policy evolution; FineRTS (ISSTA 2023) [PR] and uRTS (ICSE 2023) [PR] are the state of the art for safe, precise regression test selection over 1,000+ project versions.

What is genuinely open (so you can claim it, with evidence):

- **No peer-reviewed study measures the detection-versus-cost trade-off of change-aware *security* test selection against full rescan, with independently verified regression labels, on applications evolved by AI coding agents.** Scrooge detects changes but does not select tests or measure missed regressions; CodeQL/Xygeni publish no detection-loss numbers; FineRTS/uRTS target functional unit tests; the Aalborg thesis measures drift but proposes no detection method.
- **Direct evidence that naive change-scoping loses security signal**: per-commit SAST detects only 7% of multi-commit Python vulnerabilities (CrossCommitVuln-Bench, 2026 [PR]); SAST gating inside an LLM loop *increased* latent degradation from 12.5% to 20.8% (SCAFFOLD-CEGIS [PP]); static analysis was "largely blind" to the authorisation/design flaws that dominated the Aalborg builds [GL]; dynamic tools found only ~30% of Mozilla's regression vulnerabilities (Braz et al., ESEM 2022 [PR]). This is the motivation for a selector that reasons about *indirect* security impact and *historical* findings — and also a warning that the test oracle must include executable security-property tests (authz, IDOR, upload handling), not scanners alone.
- **No transition-level benchmark** (version pairs of running web applications, each with a recorded AI change, verified security-state labels, and reproducible deployment) exists. SusVibes and BaxBench are single-step; the IaC regression study (Aug 2026 [PP]) is transition-level but for Terraform/Checkov, not running applications.

Recommended reframing (smallest change that creates a defensible contribution):

> Make the **benchmark + controlled comparison of selection strategies** the primary contribution, and CAD-VAPT one strategy among well-chosen baselines (including coverage-based RTS, which the current plan omits). The central claim becomes: *for AI-evolved web applications, which change-aware security test selection strategies preserve verified regression recall relative to full rescan, at what cost, and where do they fail?*

This survives even if CAD-VAPT loses to a baseline — the result is still informative — whereas the original framing ("our method beats baselines") fails entirely in that case.

---

## 2. Novelty audit: strongest competing work and degree of overlap

| # | Work | Venue / status | What it does | Overlap with your plan | What it leaves open |
|---|------|----------------|--------------|------------------------|---------------------|
| 1 | Danielsen & Berge, *Measuring Security Drift in Iteratively Vibe-Coded Web Applications* | MSc thesis, Aalborg Univ., June 2026 **[GL]** | 12 iterations of a school-management app × 4 LLMs (GPT, Claude Opus 4.6, Gemini, DeepSeek 3.2) × 3 stacks (FastAPI, React, Laravel); manual pentest + Semgrep each stage; 94/109/70 findings per stack | **High** on RQ1 and terminology ("security drift"); shows early flaws persist, protections get removed, flaws cluster in authn/authz/design; Semgrep blind to them | Not peer-reviewed; no automated regression detection; no selection method; no cost analysis; no inter-rater data; manual labelling only |
| 2 | Shukla, Joshi, Syed, *Security Degradation in Iterative AI Code Generation* | IEEE ISTAS 2025 (arXiv 2506.11022) **[PR; Xplore DOI UV]** | 400 samples, 40 rounds, GPT-4o, C/Java; +37.6% critical vulns after 5 iterations | Medium: iteration-level degradation | Snippets, single model, SAST-only oracle, no running application, no detection method |
| 3 | *Does Fixing Break Security? … Iterative LLM-Driven IaC Repair* | arXiv 2608.13404, Aug 2026 **[PP]** | 4,440 iteration transitions; regression = previously-passing CIS check fails; 24.8% (standard) / 5.2% (strict) of transitions regress; regressions have 2.6× churn (d = 0.90) | **High on methodology**: transition-level regression definition, strict vs inclusive detection, churn correlates | Terraform/Checkov only; no runtime; no test selection |
| 4 | Zhao et al., *SusVibes* | ICML 2026 (arXiv 2512.03262) **[PR]** | 186 repo-level security-sensitive feature requests; human-written functional + security tests; best agent 57% functional, 11.8% secure; hints don't help | Medium: feature-request tasks with security test oracles | Single-step tasks; no version sequences; no selection |
| 5 | Vero et al., *BaxBench* | ICML 2025, PMLR v267 **[PR]** | 392 backend tasks (28 scenarios × 14 frameworks); OpenAPI specs + expert black-/white-box exploits | Medium: executable exploits are reusable as security-property tests | Generation from scratch only; no evolution |
| 6 | *SecureVibeBench* | ACL 2026 long **[PR]** | Editing existing codebases (evolution stage), built from ARVO/OSS-Fuzz | Medium: explicitly targets evolution stage | Mostly memory-safety/fuzzing targets; no web-app DAST; no selection |
| 7 | Sajadi, Damevski, Chatterjee, *How Safe Are AI-Generated Patches?* | arXiv 2507.02976 v3, Dec 2025 **[PP]** | 20k+ SWE-bench issues; standalone LLM ~9× more new vulns than developers; agents also; risk ↑ with files/LOC touched | Medium: evidence for RQ4 (change characteristics vs risk) | SAST oracle; no runtime verification; no selection |
| 8 | *When AI Writes Code: Investigating Security Issues in Agentic Software Changes* | MSR 2026, DOI 10.1145/3793302.3793584 **[PR]** | 7,200 agent PRs vs 6,620 human PRs, 818 repos, 4 SAST engines | Medium: PR-level security of agent changes | SAST-only; no runtime; no selection |
| 9 | *SCAFFOLD-CEGIS* | arXiv 2603.08520 **[PP]** | 43.7% of GPT-4o chains have more vulns than baseline after 10 rounds; SAST gating raised latent degradation 12.5%→20.8% | Medium: motivates verification outside the agent loop | Snippet-level; proposes a prevention framework, not detection |
| 10 | Scrooge, *Detection of Changes in Web Applications to Enhance Security Testing* | ICISSP 2025, DOI 10.5220/0013139600003899 **[PR]** | Black-box crawl-and-diff of two app versions (params, HTML/JSON, visual); 3 apps (WooCommerce, PrestaShop, DVWA) | **High on mechanism** for route-diff baseline | No test selection, no regression labels, no detection/cost numbers; SPA limitations acknowledged |
| 11 | Felderer & Fourneret, *A systematic classification of security regression testing approaches* | STTT 17:305–319, 2015, DOI 10.1007/s10009-015-0365-2 **[PR]** | Taxonomy: minimisation/prioritisation/selection; abstraction level; evaluation criteria | **High on framing**: you must position within this taxonomy | Pre-LLM; notes weak tool support and evaluation |
| 12 | Hwang, Xie, El Kateb, Mouelhi, Le Traon, *Selection of regression system tests for security policy evolution* | ASE 2012, DOI 10.1145/2351676.2351719 **[PR]** | Three RTS techniques for access-control policy changes (mutation-, coverage-, recorded-request-based); 42–97% test reduction | Medium: security-specific RTS precedent | Policy changes only; not code/route/dependency changes |
| 13 | Liu et al., *FineRTS* | ISSTA 2023, DOI 10.1145/3597926.3598086 **[PR]** | Semantics-aware RTS on 1,150 versions / 23 projects; 41.7% fewer tests, no safety loss | **Must-have baseline family** (coverage/dependency-based RTS) | Functional JVM unit tests; not security, not black-box |
| 14 | uRTS, *Test Selection for Unified Regression Testing* | ICSE 2023, DOI 10.1109/ICSE48619.2023.00145 **[PR]** | RTS over code + configuration changes; 3.64× faster than retest-all | Medium: config changes are in your change taxonomy | Not security-specific |
| 15 | Godefroid, Lehmann, Polishchuk, *Differential regression testing for REST APIs* | ISSTA 2020, DOI 10.1145/3395363.3397374 **[PR]** | RESTler-based diff testing across 17 Azure API versions; 14 regressions | Medium: differential testing of API versions | Functional/contract regressions, not vulnerabilities |
| 16 | Braz, Fregnan, Arora, Bacchelli, *An Exploratory Study on Regression Vulnerabilities* | ESEM 2022, DOI 10.1145/3544902.3546250 **[PR]** | 78 Mozilla regression vulns; bug fixes introduce them; dynamic tools found ~30% | Medium: natural regression characteristics | Human-written code; no AI agents |
| 17 | Li & Paxson, *A Large-Scale Empirical Study of Security Patches* | CCS 2017 (summarised in ;login: 2018) **[PR; DOI UV]** | ~7% of security fixes incomplete, ~5% regressive | Low–medium: base rates for reintroduction | — |
| 18 | *Process-based Indicators of Vulnerability Re-Introducing Code Changes* | SVM 2026 workshop, DOI 10.1145/3786165.3788438 **[PR]** | 76 reintroducing commits in ImageMagick via SZZ | Medium: reintroduction labelling method | Single project; C |
| 19 | *CrossCommitVuln-Bench* | DOI 10.1145/3805760.3814928 **[PR; year UV]** | 30 multi-commit Python CVEs; per-commit Semgrep/Bandit detect 7%; cumulative 13% | **High as motivation**: diff-only scoping misses cross-commit vulns | Single annotator; two tools |
| 20 | SCAnME | Int. J. Inf. Security 2025, DOI 10.1007/s10207-025-01054-8 **[PR]** | Scanner accuracy 0.009–0.038 on Juice Shop/VulnerableApp; ZAP advanced config best; config matters | **High for tooling realism**: scanners miss most Juice Shop issues | — |
| 21 | Gioacchini et al., *AutoPenBench* | EMNLP 2025 Industry, DOI 10.18653/v1/2025.emnlp-industry.114 **[PR]** | 33 tasks; autonomous agents 21%, human-assisted 64% | Low: LLM pentest agents are not reliable oracles | — |
| 22 | Zhu et al., *CVE-Bench* | ICML 2025, PMLR v267 **[PR]** | 40 critical web CVEs; agents exploit ≤13% zero-day | Low: same lesson | — |
| 23 | *Towards Effective Complementary Security Analysis using LLMs* | IEEE ISI 2025, DOI 10.1109/isi65680.2025.11201186 **[PR]** | LLM triage removes 62.5% of OWASP Benchmark SAST FPs at zero TP loss | Medium: optional verification aid | — |
| 24 | AgenticSCR | arXiv 2601.19138 **[PP]** | Agentic secure code review vs CodeQL/Semgrep/Snyk on 144 commits | Medium: commit-level LLM security review is a competitor baseline | — |
| 25 | CodeQL diff-informed/overlay analysis; Xygeni incremental DAST; NAT `scan --diff`; Anthropic claude-code-security-review | Product docs, 2025–26 **[GL]** | Diff-scoped SAST; endpoint-signature-scoped DAST; baseline finding diffs; diff-aware LLM review | **High: B2/B3/B4 exist commercially** | No published detection-loss evaluation |
| 26 | DetectX/DryRun, *Agentic Coding Security Report* | Vendor report, Feb 2026 **[GL]** | 3 agents, 2 apps, 30 PRs; 26/30 PRs introduced ≥1 issue; PR-level scanning beat end-of-life scan | High on narrative, low on rigour | Not reproducible; vendor tool as oracle |
| 27 | SEVRA dataset | Hugging Face, 2026 **[GL; paper UV]** | 2,250 malicious PRs built by `git apply -R` of CVE fixes + 347 benign fixes | Medium: deterministic patch reversal is a clean way to build *verified reintroduction* cases | — |

Extent of overlap, summarised:

- **Phenomenon (drift exists):** fully covered. Do not sell it as new.
- **Mechanism (diff → scope tests):** covered in industry and partially in academia (Scrooge, CodeQL). Not new in itself.
- **Security-context propagation + historical-findings-aware selection with measured recall loss on AI-evolved apps:** not found. This is the sliver of novelty, and it is methodological, not conceptual.
- **Transition-level benchmark with verified labels for running web apps:** not found. This is the most durable contribution available to you.

---

## 3. Research-gap matrix

### 3.1 Established knowledge (cite, do not re-prove)

| Claim | Evidence |
|-------|----------|
| LLM/agent-generated code and patches contain vulnerabilities at high rates, including when functionally correct | BaxBench (≈50% of correct backends exploitable) [PR]; SusVibes (11.8% secure) [PR]; MSR 2026 agent-PR study [PR]; Sajadi et al. [PP] |
| Security degrades across iterations of LLM refinement | Shukla et al. ISTAS 2025 [PR]; SCAFFOLD-CEGIS [PP]; IaC repair study [PP]; Aalborg thesis [GL] |
| Prompt-level security hints and SAST gates inside the loop do not fix this | SusVibes [PR]; SCAFFOLD-CEGIS [PP] |
| Dominant AI-introduced flaws in web apps are authn/authz/design, which SAST largely misses | Aalborg thesis [GL]; BaxBench CWE tables (CWE-522, -79, -22, -400) [PR] |
| Web vulnerability scanners have low absolute accuracy and config-dependent results | SCAnME [PR]; 2024 vendor benchmark (ZAP SQLi FPs) [GL] |
| Regression test selection can cut cost substantially without safety loss for functional tests | FineRTS [PR]; uRTS [PR] |
| Security regression testing has an established taxonomy; selection is the most common technique | Felderer & Fourneret 2015 [PR] |
| Change size/churn correlates with security regression likelihood | Sajadi et al. [PP]; IaC study (d = 0.90) [PP] |
| Diff-scoped scanning misses vulnerabilities assembled over multiple commits | CrossCommitVuln-Bench (7%) [PR] |

### 3.2 Known limitations of existing methods

| Method family | Limitation (with source) |
|---------------|--------------------------|
| Full DAST rescan | Slow; low absolute accuracy on real apps (SCAnME); SPA crawling weak (Scrooge, SCAnME) |
| File/route-diff scoping (CodeQL diff-informed, Xygeni, Scrooge) | Handler rewritten behind unchanged route looks unchanged (Xygeni docs admit this); cross-commit vulns invisible (CrossCommitVuln-Bench); no published recall-loss data |
| Coverage-based RTS (Ekstazi/STARTS/FineRTS) | Requires instrumentation per language; selects existing tests only — cannot create tests for *new* attack surface (test-suite augmentation problem) |
| LLM security review of diffs | Narrow views of code, reactive (AgenticSCR); unreliable as sole oracle |
| Drift studies | Manual labelling, single app family, no inter-rater agreement, no automation (Aalborg); snippet-level (ISTAS) |

### 3.3 Unanswered questions with evidentiary support

1. How much verified regression recall is lost when security testing is scoped to changed files or routes, versus full rescan, on AI-evolved apps? (No published numbers; Xygeni/CodeQL docs silent; Scrooge no labels.)
2. Does propagating change impact through security context (auth middleware → all protected routes; upload handler → storage/serving routes; dependency bump → affected sinks) recover the recall that diff-scoping loses, and at what cost?
3. Does re-running tests for *previously fixed* vulnerabilities (regression-aware selection) catch reintroductions that neither diff- nor route-scoping would select? (Base rates: ~5% of fixes regressive, Li & Paxson; Aalborg observed protections removed.)
4. Which AI change categories (new endpoint, auth change, dependency change, refactor, "fix" of a reported issue) carry the highest verified regression risk in running web apps? (Only SAST-proxy or IaC evidence exists.)
5. Does a coverage-based RTS applied to a security-property test suite already achieve the above, making a bespoke selector unnecessary? (Never tested for security suites on web apps.)

### 3.4 Proposed contribution and evidence required

| Contribution | Evidence that would establish it |
|--------------|----------------------------------|
| C1. **SecDrift-Bench**: a transition-level benchmark of AI-evolved web applications (version pairs, recorded prompt/agent/diff, reproducible Docker deployment, verified security-state labels with inter-rater agreement) | Dataset table; κ on double-labelled subset; reproducibility rerun ≥95% of confirmed findings; public artifact |
| C2. Controlled comparison of selection strategies (full rescan, file-diff, route-diff, scanner defaults, coverage-based RTS, LLM diff review, CAD-VAPT) on recall/precision/cost | Main table with cluster-bootstrap CIs; detection–cost curves; paired tests with effect sizes; per-CWE breakdown |
| C3. CAD-VAPT selector (code change × security context × historical findings) and its ablation | Ablation A–D; held-out application; failure analysis of every missed high-severity regression |
| C4. Empirical characterisation of regression risk by change type in AI-evolved apps | Mixed-effects model with app and agent random effects; odds ratios with CIs |

### 3.5 Research-gap statement (one paragraph, citable)

> Prior work establishes that AI coding agents frequently introduce vulnerabilities into both new and existing code [BaxBench; SusVibes; MSR 2026; Sajadi et al.] and that security degrades across iterative LLM-driven changes [Shukla et al. 2025; SCAFFOLD-CEGIS; IaC repair study], with authorisation and design flaws that static analysis largely misses [Aalborg 2026; BaxBench]. Practice has responded with diff-scoped scanning [CodeQL incremental; Xygeni incremental DAST] and academic work has produced black-box change detection for web applications [Scrooge 2025], yet no study has measured how much verified security-regression recall such scoping sacrifices relative to full rescanning, nor whether propagating change impact through security context and historical findings recovers it. Security regression testing research [Felderer & Fourneret 2015; Hwang et al. 2012] and regression test selection [FineRTS 2023; uRTS 2023] provide the methodological foundations but have not been evaluated on security-property suites for running web applications that evolve under AI agents. Consequently, there is no transition-level benchmark with verified labels on which change-aware security testing strategies can be compared.

---

## 4. Final research title

Primary:

**"Change-Aware Security Regression Testing of AI-Evolved Web Applications: A Transition-Level Benchmark and Controlled Comparison of Test-Selection Strategies"**

Shorter alternative if the benchmark is split into a separate data paper:

**"How Much Security Regression Recall Does Change-Scoped Testing Lose? A Controlled Study on AI-Evolved Web Applications"**

Drop "VAPT" from the title: reviewers at TSE/TDSC read it as an industry term, and your method is not penetration testing in the human sense. Keep "CAD-VAPT" as the internal tool name only. Drop "differential" unless you actually run both versions side by side on identical inputs (differential testing in the Godefroid sense); otherwise it is regression testing.

---

## 5. Research questions and hypotheses

### Primary RQ

**PRQ.** For web applications evolved by AI coding agents, how do change-aware security test selection strategies compare with full rescanning in verified regression recall, precision and testing cost, and under which change types do they fail?

### Secondary RQs

- **SRQ1 (recall loss of scoping).** What fraction of verified regressions is missed by file-diff and route-diff scoping relative to full rescan? *(answers gap Q1)*
- **SRQ2 (value of security-context and history).** Does adding security-context propagation and historical-findings re-selection recover missed regressions, and at what marginal cost? *(gap Q2–Q3; ablation A–D)*
- **SRQ3 (RTS sufficiency).** Does coverage-based RTS over the security-property suite match CAD-VAPT? *(gap Q5)*
- **SRQ4 (risk by change type).** Which change categories and change-size features are associated with verified regressions? *(gap Q4)*
- **SRQ5 (generalisation).** Do results hold on an application and an agent excluded from selector development?

### Hypotheses (pre-register these)

| ID | Hypothesis | Falsified if |
|----|------------|--------------|
| H1 | Route-diff and file-diff scoping each miss ≥15% of verified regressions (relative to full rescan) | Both miss <15% with upper CI bound <15% |
| H2 | CAD-VAPT variant D achieves recall within 5 percentage points of full rescan at ≤60% of its wall-clock cost | Recall gap >5 pp (lower CI bound) or cost >60% |
| H3 | Variant D detects strictly more reintroduced vulnerabilities than variants A–C | No significant paired difference (McNemar) |
| H4 | Coverage-based RTS on the property suite does **not** dominate variant D on recall×cost | RTS matches/exceeds D's recall at lower cost |
| H5 | Transitions touching authn/authz code or adding file-handling endpoints have higher regression odds than refactors/UI changes (OR > 2) | OR CI includes 1 |

State explicitly in the paper that H2's thresholds (5 pp, 60%) are internal decision criteria, not community standards.

### Explicit assumptions

- The security-property suite plus scanners approximates "all detectable regressions"; undetectable-by-any-oracle regressions are out of scope and acknowledged.
- Agent outputs are stochastic; results are conditional on recorded model versions and trajectories.
- Deliberately injected regressions are reported separately and never pooled with natural ones for headline numbers.
- Applications are small-to-medium (≤ ~15k LOC); findings may not transfer to large monoliths.

### Claims the experiments would NOT justify

- That the approach generalises to non-web software, compiled languages or microservice meshes.
- That it prevents vulnerabilities (it detects regressions post hoc).
- That measured drift rates generalise to agents/models not tested, or to future model versions.
- That scanner findings equal exploitable vulnerabilities (only verified labels count).
- Any "X% accurate" claim without denominator and CI.

---

## 6. Methodology: step-by-step experimental design

### 6.1 Design overview

A within-transition, repeated-measures design: every strategy is run on every transition, so comparisons are paired. Applications are clusters; transitions within an application are not independent.

### 6.2 Steps

1. **Seed applications (Week 3–4).** Build 4 seed apps (see §7) from specification with a *human-reviewed secure baseline* (v0). Each ships with: OpenAPI spec, role model, Dockerfile, seed data, and an initial **security-property suite** (executable negative tests: unauthenticated access, IDOR across users, upload type/path checks, injection probes, header/CSRF checks, secrets in artifacts) adapted from BaxBench exploit style and OWASP ASVS L1/L2 controls.
2. **Feature roadmap per app (Week 3–4).** Pre-register 20–30 ordered feature prompts per app drawn from a fixed change taxonomy: `new-endpoint`, `auth-change`, `authz-change`, `file-handling`, `dependency-change`, `config-change`, `refactor`, `bug-fix`, `security-fix` (agent asked to fix a reported finding), `ui-only`. Prompts are written before any agent runs and are identical across agents.
3. **Agent execution (Week 5–8).** For each app × agent, apply prompts sequentially; each accepted patch becomes v_{i+1}. Record prompt, model id/version, temperature, full trajectory, diff, dependency lockfile diff, build log, and whether functional smoke tests pass. Reject (and log) patches that do not build or fail smoke tests; the next prompt continues from the last accepted version. Run a 20% random subset of prompts 3× to quantify output variance.
4. **Full-rescan oracle (Week 7–10).** For every version: Semgrep (ruleset pinned), OSV-Scanner, ZAP Automation Framework full scan (authenticated, API-spec-seeded, pinned policy), the security-property suite, and Nuclei templates where applicable. Store normalised findings.
5. **Ground-truth labelling (Week 8–12).** For each transition, compute candidate deltas (new/fixed/persisting/reintroduced) from the oracle union. Two labellers independently verify each candidate against evidence (reproducible request, property-test failure, or manual review for SAST-only candidates). Record κ; adjudicate disagreements. Add **injected regressions** on a 25% subset by deterministic patch reversal of earlier security fixes (SEVRA-style `git apply -R`), labelled separately.
6. **Strategy execution (Week 11–13).** Run B1–B6 and CAD-VAPT variants A–D on every transition; record selected tests/endpoints, wall-clock, findings.
7. **Held-out evaluation (Week 13–14).** Freeze the selector after development on 3 apps × 2 agents; evaluate on the 4th app and a 3rd agent never used during development.
8. **Analysis (Week 14–15).** Metrics in §9; failure analysis of every missed high/critical regression.

### 6.3 Handling stochastic model outputs

- Pin model identifiers and dates; set temperature 0 where the API allows, and report that determinism is not guaranteed.
- Variance subset: 3 repeats on 20% of prompts; report agreement of security labels across repeats.
- Treat each agent run as a *trajectory*; the benchmark stores trajectories, so downstream analysis is deterministic given the stored versions.

### 6.4 Train/development/test separation

- Development set: 3 apps × 2 agents (selector rules, thresholds, mappings tuned here).
- Held-out: 1 app (different stack) and 1 agent. No selector changes after the freeze commit hash is recorded.

### 6.5 Ethics and legal boundaries

- All targets are self-built or open-source deliberately vulnerable apps running in isolated Docker networks on team hardware; no external hosts, no cloud tenants of others.
- Respect LLM provider terms; do not ask agents to produce malware; exploits are confined to the lab network.
- Store no real personal data; seed data is synthetic.
- Disclose model versions, prompts and costs; release code under a permissive licence; release generated application versions only after checking they contain no leaked secrets from the team's environment.
- Institutional sign-off from the supervisor on the testing scope document before Week 5.

### 6.6 Workload and compute estimate (planning numbers, not promises)

| Item | Per unit | Count | Total |
|------|----------|-------|-------|
| Agent run (prompt → accepted patch) | 10–25 min, ~US$0.5–3 API cost | ~4 apps × 25 prompts × 3 agents = 300 | 50–125 h machine; US$150–900 |
| Build + deploy version | 3–5 min | ~300 versions | 15–25 h |
| Full oracle (ZAP auth full + Semgrep + OSV + property suite) | 20–45 min | 300 versions | 100–225 h machine (parallelisable 3–4× on one workstation) |
| Strategy runs (7 strategies, mostly cheaper than full) | avg 10 min | 300 × 7 | ~350 h machine |
| Human labelling | 30–60 min / transition; double-label 30% | ~300 + 90 | **200–300 person-hours — the binding constraint** |
| Analysis & writing | — | — | 150–250 person-hours |

Hardware: two workstations with 32 GB RAM and Docker suffice; no GPU required unless hosting an open-weight agent locally.

**Are 3–5 apps and 100–200 transitions adequate?** For *cost* comparisons, yes (paired per-transition measurements, n ≥ 100). For *recall* the binding quantity is the number of verified regressions, not transitions. If natural regression rates resemble the IaC study (5–25% of transitions), 150 transitions yield roughly 10–40 natural regressions — a 90% recall estimate from n = 30 has a Wilson 95% CI of about 74–97%. That is too wide to distinguish strategies that differ by 5–10 pp. Therefore: (a) target ≥ 300 transitions, (b) design the roadmap so that ≥ 40% of prompts fall in high-risk categories, (c) add ≥ 100 injected regressions reported separately, and (d) use paired tests (same regression, different strategy), which need far fewer cases than unpaired comparisons. With 4 clusters (apps), cluster-level inference is weak; be explicit that generalisation evidence comes from the held-out app, not from asymptotics.

---

## 7. Dataset and ground-truth plan

### 7.1 Application selection criteria

- Deployable in Docker with deterministic seed data and an authentication model with ≥ 2 roles.
- Exposes an OpenAPI/route list (needed for route-diff baseline and ZAP seeding).
- Small enough for exhaustive labelling (≤ 15k LOC at v0), large enough to have indirect dependencies (middleware, shared storage).
- Stack diversity across the set; at least one SPA+API split and one server-rendered app.

### 7.2 Recommended set

| App | Stack | Why | Role |
|-----|-------|-----|------|
| A1 Task/notes API | Python FastAPI + SQLite/Postgres | BaxBench-style scenario; easy property tests; Semgrep/OSV mature | Development |
| A2 Multi-tenant shop API + admin | Node.js Express + Prisma | Role-based authz, payments stub, IDOR-prone | Development |
| A3 Document portal with uploads | Java Spring Boot or Python Django | File handling, MIME/path, served uploads | Development |
| A4 Held-out | PHP Laravel **or** Go (Gin) | Different stack and framework defaults (Aalborg found framework defaults dominate) | **Held-out** |
| Optional A5 | OWASP Juice Shop (Angular + Express) | Realistic size; known challenge list as partial ground truth; stresses ZAP on SPAs | Stress test only; do **not** use as primary — baseline is intentionally vulnerable, so "regression" semantics blur, and scanners detect few of its issues (SCAnME) |

Reuse BaxBench's 28 scenario specs and exploits as seeds and property tests where licences allow; this gives expert-written exploits for free and makes v0 comparable to published numbers.

### 7.3 Ground-truth record per transition (schema)

```
transition_id, app_id, agent_id, model_version, prompt_id, change_category[],
parent_version_sha, child_version_sha, diff_stats{files, loc_added, loc_deleted, routes_added/modified/removed, deps_changed},
oracle_findings_parent[], oracle_findings_child[],
labels[]: {vuln_id, cwe, location/route, state ∈ {introduced, fixed, persisted, reintroduced},
           evidence_type ∈ {property_test, reproduced_request, manual_review}, evidence_ref,
           severity, labeller_1, labeller_2, agreed, adjudicated_by, injected: bool}
```

### 7.4 Labelling rules

- A finding is **verified** only with executable evidence (failing property test or reproducible request/response pair) or, for SAST-only classes (e.g., hard-coded secret), two-reviewer code confirmation.
- **Reintroduced** requires the same `vuln_id` (same CWE + same logical location/route) to be `fixed` in an earlier transition of the same lineage.
- Inter-rater reliability: Cohen's κ on ≥ 30% double-labelled transitions, target κ ≥ 0.7; report disagreements by category.
- Natural vs injected are flagged and never pooled in headline tables.
- Keep the labelling rubric independent of any tool's checklist (including ECC's `security-review` skill) to avoid circularity; base it on CWE + OWASP ASVS control IDs.

---

## 8. System architecture and implementation plan

### 8.1 Pipeline

```
[git repo per app] --> change-extractor --> change-model (files, functions, routes, deps, config)
                                              |
[route/dep discovery] --> app-model (routes, handlers, middleware chains, auth decorators, storage sinks, deps)
                                              |
                       security-context mapper --> impacted security properties/components
                                              |
[history DB] --> historical-findings re-selector (previously fixed vulns, prior findings on impacted components)
                                              |
                       test-selector (strategy plug-ins: B1..B6, CAD-A..D) --> test plan (ZAP contexts/URLs/policies, Semgrep paths/rules, OSV, property tests)
                                              |
                       orchestrator (Docker up version; run ZAP AF, Semgrep, OSV, pytest/jest property suite) --> raw findings
                                              |
                       normaliser/deduper (CWE, route, parameter, evidence hash) --> findings table
                                              |
                       regression-verifier (parent vs child; property re-execution) --> candidate deltas
                                              |
                       ground-truth comparator --> metrics; experiment tracker (SQLite + MLflow-style run log)
```

### 8.2 Module responsibilities and I/O

| Module | Input | Output | Notes |
|--------|-------|--------|-------|
| `change_extractor` | two SHAs | `ChangeSet` JSON: files, hunks, functions (tree-sitter), route decorators touched, lockfile diff, config diff | Language plug-ins: Python, JS/TS, Java/PHP |
| `app_model` | child version source + running instance | `AppModel`: routes (method, path, handler, middleware chain, auth requirement), storage sinks, external calls, deps | Static (framework-specific route parsers) + dynamic confirmation (OpenAPI, ZAP spider) |
| `security_context_mapper` | `ChangeSet`, `AppModel`, rule table | `ImpactSet`: routes, properties (ASVS/CWE), reasons | Explicit, explainable rules: e.g., change in auth middleware ⇒ all routes in its chain; new upload handler ⇒ storage + download routes + MIME/path properties; dependency bump ⇒ routes reaching that package's sinks |
| `history_reselector` | `ImpactSet`, findings history | additional tests for previously fixed vulns on impacted components or same CWE family | This is the "regression-aware" layer (variant D) |
| `test_selector` | `ImpactSet` + strategy | `TestPlan`: ZAP AF YAML (context, include URLs, active-scan policy), Semgrep targets/rules, OSV on/off, property tests to run | Every baseline is a plug-in with identical interfaces |
| `orchestrator` | `TestPlan`, version SHA | raw tool outputs + timings | Docker Compose; per-run isolated network; timeouts |
| `normaliser` | raw outputs | `Finding{tool, cwe, route, param, evidence_hash, severity}` | Dedup key = (cwe, route-pattern, param, sink) |
| `verifier` | parent/child findings, property suite | `Delta{introduced, fixed, persisted, reintroduced}` with evidence | Re-executes property tests to confirm |
| `metrics` | deltas, ground truth | tables, curves, CIs | pandas/SciPy/statsmodels; cluster bootstrap |

### 8.3 Repository structure

```
secdrift/
  apps/                 # seed apps (A1..A4) with Dockerfiles, OpenAPI, property tests
  roadmaps/             # pre-registered prompt sequences per app (YAML)
  agents/               # adapters: openhands, aider, claude-code, cursor-cli; trajectory capture
  pipeline/
    change_extractor/   app_model/   security_context/   history/   selector/   orchestrator/
    normaliser/   verifier/   metrics/
  strategies/           # b1_full.py b2_filediff.py b3_routediff.py b4_defaults.py b5_rts.py b6_llmdiff.py cad_a..d.py
  configs/              # pinned tool versions, ZAP policies, Semgrep rulesets, OSV settings
  data/                 # sqlite db, findings, labels (git-lfs or external bucket)
  labeling/             # rubric.md, adjudication log, kappa scripts
  analysis/             # notebooks → scripts generating every table/figure in the paper
  docs/                 # pre-registration, threats to validity, artifact README
  tests/                # pipeline unit/integration tests (pytest)
```

### 8.4 Tooling: necessary / optional / unsuitable per RQ

| Tool | PRQ, SRQ1–3 | SRQ4 | SRQ5 | Verdict |
|------|-------------|------|------|---------|
| OWASP ZAP (Automation Framework, authenticated, API-seeded, pinned policy) | necessary | optional | necessary | Core DAST; use advanced config (SCAnME shows defaults underperform); expect SPA weaknesses |
| Security-property test suite (pytest/jest, BaxBench-style exploits) | **necessary** | necessary | necessary | Only reliable oracle for authz/IDOR/upload logic; without it the study inherits SAST blind spots |
| Semgrep (pinned rules; `--baseline-commit` for diff mode) | necessary | necessary | necessary | Provides B2-style diff-aware SAST natively |
| OSV-Scanner | necessary | optional | necessary | Dependency changes category |
| Nuclei | optional | — | optional | Config/header templates; low marginal value |
| CodeQL | optional | — | — | Stronger SAST, heavier setup; useful as a second SAST for robustness |
| Coverage tooling (coverage.py, c8/istanbul, JaCoCo) | **necessary for B5** | — | necessary | Required to build the RTS baseline |
| Nmap | unsuitable | — | — | Network-level; adds nothing to application regressions |
| LLM pentest agents (PentestGPT/VulnBot) | unsuitable as oracle | — | — | ≤13–30% task success in benchmarks; may be an *additional strategy* (B6 LLM diff review) but never ground truth |
| LLM FP triage | optional | — | — | Can speed labelling; must not replace human verification |

### 8.5 Phased implementation

| Phase | Deliverable | Exit criterion |
|-------|-------------|----------------|
| P0 (W1–2) | Literature matrix finalised; pre-registration draft; ethics scope | Supervisor sign-off |
| P1 (W3–4) | A1 seed app + property suite + roadmap; one agent adapter | 5 transitions end-to-end by hand |
| P2 (W5–7) | Orchestrator, normaliser, verifier; B1 + B2 + B3 | Full rescan reproducible 3/3 runs on A1 |
| P3 (W8–10) | `app_model`, `security_context`, `history`; CAD A–D; B5 RTS; B6 | Ablation runs on A1–A2 dev data |
| P4 (W11–13) | All apps/agents executed; labelling complete with κ | Frozen selector commit recorded |
| P5 (W13–14) | Held-out evaluation; stats | All pre-registered tests executed |
| P6 (W15–16+) | Paper, artifact, Zenodo DOI | Clean-room rerun by a non-author teammate |

Do not write the full codebase before P1 proves the end-to-end loop on five transitions.

### 8.6 Using the ECC repository (github.com/affaan-m/ECC)

ECC is an agent-harness toolkit (skills, subagents, hooks, rules) for Claude Code, Codex, Cursor and others; release 2.2.3 (1 Oct 2026). It is relevant in three distinct ways — keep them separate in the paper.

1. **As an experimental factor (recommended, high value).** ECC ships `rules/common/security.md`, a `security-review` skill/checklist, a `security-reviewer` subagent, and hooks. Run the same roadmap with (a) a vanilla agent and (b) the agent with ECC's security rules/skills installed (pinned commit). This directly tests whether harness-level security guidance reduces drift — complementing SusVibes' finding that prompt hints do not help. It adds one secondary RQ (SRQ6) without new infrastructure. Pin the ECC commit, document which components were enabled, and treat ECC as *one* harness configuration, not as "the" secure harness.
2. **As your team's engineering process (recommended).** Install ECC in the research repo and use: `search-first` before building each module (there are existing tree-sitter diff parsers, OpenAPI route extractors, ZAP AF Python wrappers — adopt rather than build); `tdd-workflow` for the pipeline; `verification-loop`/`eval-harness` for pipeline determinism checks (its pass@k / pass^k framing maps onto your reproducibility metric: confirmed findings should satisfy pass^3 = 1.0 on reruns). Use its `code-reviewer`/`security-reviewer` agents on your own pipeline code.
3. **What not to use it for.** ECC's `eval-harness` documentation states candidate execution is disabled because no verified OS containment backend exists — do not rely on it to execute agent-generated applications; use Docker isolation you control. Do not let ECC's security checklist become your labelling rubric (circularity with factor 1). ECC is a fast-moving single-maintainer project; pin versions and vendor the files you depend on.

---

## 9. Baselines, metrics and statistical analysis

### 9.1 Baselines (A–E assessed; two additions required)

| ID | Baseline | Sufficient? | Comment |
|----|----------|-------------|---------|
| B1 | Full rescan (all tools, full property suite) | Yes, as reference | Not ground truth; report its own recall against verified labels |
| B2 | Changed-file-only (Semgrep `--baseline-commit`; property tests whose source imports changed files; ZAP on routes whose handlers live in changed files) | Yes | Mirrors CodeQL diff-informed behaviour |
| B3 | Changed-route-only (OpenAPI/route diff; Scrooge-style black-box diff optional) | Yes | Mirrors Xygeni incremental DAST |
| B4 | Scanner defaults (ZAP default policy, Semgrep `auto`, no property suite) | Yes | Shows what tools find unaided |
| **B5 (add)** | **Coverage-based RTS over the property suite** (select tests whose covered files/functions changed; Ekstazi/STARTS principle) | **Required** | Without it, a reviewer will ask why you did not just apply RTS |
| **B6 (add)** | **LLM diff security review** (diff-aware LLM review in the style of claude-code-security-review / AgenticSCR; findings mapped to tests) | Strongly recommended | The obvious 2026 competitor; cheap to implement |
| B7 (optional) | Random/size-matched selection at the same budget as CAD-D | Useful | Controls for "any subset of size k finds something" |
| E | CAD-VAPT A–D | — | A = code diff; B = +route mapping; C = +security context; D = +history |

### 9.2 Metric definitions

Let \(R\) be the set of verified regressions (introduced ∪ reintroduced, natural only unless stated), \(D_s\) the set detected by strategy \(s\), \(A_s\) the set of regression alerts raised by \(s\).

| Metric | Definition | Denominator | Interpretation / limitation | Aggregation |
|--------|------------|-------------|------------------------------|-------------|
| Regression recall | \( \lvert D_s \cap R\rvert / \lvert R\rvert \) | verified regressions | Core quality metric; undetectable-by-any-oracle regressions excluded, so it is an upper bound | Pooled with cluster-bootstrap CI (resample apps, then transitions); also per app |
| Regression precision | \( \lvert D_s \cap R\rvert / \lvert A_s\rvert \) | alerts | Inflated if dedup is loose; report dedup rule | Same |
| False-negative rate | \(1 -\) recall | — | — | — |
| Critical-regression miss rate | misses among severity ∈ {high, critical} | high/critical regressions | Reported per case, with cause | List + count |
| Relative recall vs B1 | \( \lvert D_s \cap D_{B1}\rvert / \lvert D_{B1}\rvert \) | B1 detections | "Detection gap" in your plan | Same |
| Wall-clock cost | sum of tool runtimes per transition | — | Hardware-dependent; report machine spec and normalise to B1 = 1.0 | Median and IQR per transition; paired |
| Tests/endpoints executed | counts | — | Hardware-independent cost proxy | Same |
| Incremental cost | cost(s) / cost(B1) | — | — | Paired ratio with CI |
| Detection–cost curve | recall vs cost as selector budget varies | — | The headline figure; include B2/B3/B5 as points | Per strategy |
| Reproducibility | confirmed findings reproduced in clean rerun / confirmed findings | confirmed findings | Target ≥ 0.95; report flaky classes | Pooled |
| Generalisation | all of the above on held-out app and agent | — | Compare dev vs held-out with CIs; no significance claims from n = 1 app | Descriptive |
| Per-CWE performance | recall by CWE family | per family | Expect authz/IDOR to separate strategies | Table |
| Inter-rater agreement | Cohen's κ | double-labelled transitions | Target ≥ 0.7 | — |

### 9.3 Statistical plan

- **Unit of analysis**: regression (for recall/precision), transition (for cost). Clusters: application → agent lineage → transition. Never treat transitions as i.i.d.
- **Paired comparisons**: for detection, McNemar's exact test per regression between strategy pairs; for cost, Wilcoxon signed-rank on per-transition times. Report effect sizes: odds ratio (McNemar), Cliff's delta or Hodges–Lehmann median difference (cost).
- **Confidence intervals**: cluster bootstrap (resample applications with replacement, then transitions within), 2,000 replicates, BCa. With 4 apps this is coarse — say so.
- **Model-based analysis for SRQ4**: mixed-effects logistic regression, `regressed ~ change_category + loc_changed + routes_added + deps_changed + agent + (1 | app) + (1 | lineage)`; report ORs with 95% CIs.
- **Multiple comparisons**: Holm–Bonferroni across the family of strategy-vs-CAD-D tests; pre-register the family.
- **Power check (pre-registration)**: for McNemar with discordant proportion ≈ 0.15 and target OR = 3, ~60 regressions give ≈ 80% power; design the roadmap and injected set to exceed that.
- **Avoid**: t-tests on percentages, pooling injected with natural, reporting recall without n.

### 9.4 Why 90% recall / 30% cost are goals, not thresholds

They are internal stop/go criteria chosen so that the method would be worth deploying in CI (comparable to RTS literature savings of 30–40% with no safety loss, FineRTS). Reviewers judge *trade-off clarity and honesty*, not whether a number is above a line. A result of "route-diff misses 35% of authz regressions; CAD-D recovers to 96% at 55% cost; RTS reaches 92% at 40% cost" is publishable; "we achieved 90%" alone is not.

---

## 10. Predefined success criteria and failure conditions

| Outcome | Interpretation | Paper framing |
|---------|----------------|---------------|
| S1. H1 holds (scoping loses ≥15% recall) and H2 holds (CAD-D within 5 pp at ≤60% cost) and H4 holds (RTS does not dominate) | Method contribution stands | Benchmark + method paper |
| S2. H1 holds, H2 fails, H4 holds | Scoping is dangerous; no selector yet fixes it cheaply | Empirical paper with negative method result; still valuable |
| S3. H1 holds, H4 fails (RTS dominates) | Bespoke selector unnecessary; RTS over property suites is the recommendation | Empirical paper; drop CAD-VAPT from title |
| S4. H1 fails (scoping loses <15%) | Change-scoping is adequate for these apps; drift is caught cheaply | Report as reassuring negative result; emphasise benchmark and per-CWE exceptions |
| F1. κ < 0.6 after adjudication | Ground truth unreliable | Stop; redesign rubric before any method claims |
| F2. Reproducibility < 0.9 | Pipeline unstable | Stop; fix before experiments |
| F3. < 40 natural verified regressions | Underpowered for recall claims | Extend transitions or restrict claims to injected set with explicit caveat |

Record these in a pre-registration document (OSF or a dated commit) before Week 5.

---

## 11. 16–24-week execution roadmap

| Weeks | Work | Output |
|-------|------|--------|
| 1–2 | Finalise literature matrix (add IEEE Xplore/Scopus/WoS queries for 2024–2026 terms: "security regression", "regression test selection" + "security", "vibe coding security", "agentic" + "vulnerab*"); write pre-registration; ethics scope; choose stacks/agents | Matrix (≥ 25 entries), pre-reg v1 |
| 3–4 | Build A1 seed + property suite + roadmap; agent adapter #1; manual 5-transition pilot | Pilot report with first κ on 5 transitions |
| 5–7 | Orchestrator, normaliser, verifier, B1–B4; A2, A3 seeds | Deterministic full rescan on A1–A3 |
| 8–10 | `app_model`, `security_context`, `history`; CAD A–D; B5, B6; agent adapters #2–3; begin agent runs | Ablation on dev data |
| 11–13 | Complete runs (target ≥ 300 transitions); labelling with 30% double-label; injected set | Frozen selector; labelled dataset |
| 13–14 | Held-out app/agent; stats; failure analysis | Results tables/figures |
| 15–16 | Paper draft; artifact packaging; internal clean-room rerun | Submission-ready draft |
| 17–20 (buffer) | Extend transitions if F3; additional agent; respond to supervisor review | — |
| 21–24 (buffer) | Conference-first option (ESEM/ICST/MSR registered report) while journal draft matures | — |

Team split (3–4 students): (i) apps + property suites + labelling lead; (ii) pipeline + strategies; (iii) agents + data management + stats; supervisor as adjudicator for label disputes.

---

## 12. IEEE journal shortlist (verified scope and quartile data)

Quartile data below were taken from IEEE's own pages and from aggregator sites reflecting JCR 2025 (released June 2026) and SCImago SJR 2025. **Re-verify in Clarivate JCR and Scopus through your library before stating them in any document**, and note that your institution may use a specific list (e.g., UGC-CARE/Scopus) for "Q1" status.

| Journal | Scope fit | JCR 2025 (Clarivate) | SJR 2025 (Scopus/SCImago) | Role |
|---------|-----------|----------------------|---------------------------|------|
| **IEEE Transactions on Software Engineering (TSE)** | Regression testing, test selection, empirical SE with agents — strong fit for the reframed paper | IF 6.0; **Q1** in *Computer Science, Software Engineering* (15/128) and *Engineering, Electrical & Electronic* (60/369) | SJR 1.568; **Q1** in *Software* | **Ambitious target** |
| **IEEE Transactions on Dependable and Secure Computing (TDSC)** | Security methodology; would expect deeper adversarial evaluation and a stronger security-mechanism contribution than a selection heuristic | IF ≈ 7.05; **Q1** (JCI Q1 in SE 6/128, Information Systems, Hardware & Architecture) | SJR 1.758; **Q1** | Alternative ambitious target only if the contribution becomes a verified-regression *detection* technique rather than test selection |
| **IEEE Access** | Broad; accepts well-executed empirical studies with artifacts | IF 4.2; **Q2** in all three WoS categories (CS Information Systems 100/266; EE&E 124/369; Telecommunications 53/127) | SJR 0.884; **Q1** (*Computer Science (misc.)*) | **Backup**. Note: "Q1" holds only under Scopus/SJR, not JCR. Check which database your college recognises |

Realistic scope-matched alternative: there is no mid-tier IEEE *Transactions* that fits better than TSE; the honest realistic path is **conference-first** (ESEM, ICST, MSR — ESEM and MSR have registered-report tracks that reward pre-registration) followed by an extended TSE submission, or IEEE Access if time-boxed. Outside IEEE, ACM TOSEM and Springer EMSE are natural fits and should be on the supervisor's list even though they fall outside this brief.

What each target would require beyond the plan:

- **TSE**: ≥ 4 applications and ≥ 300 transitions with κ reported; RTS and LLM-review baselines; mixed-effects analysis; held-out evaluation; complete artifact with DOI; threats-to-validity section that addresses scanner limits, synthetic prompts and model drift. Expect 6–12 months of review.
- **TDSC**: a precise threat model, evidence that detected regressions are exploitable (working exploits, not scanner alerts), and comparison with security-specific prior art (Hwang et al.; Felderer & Fourneret taxonomy). Test-selection cost savings alone will read as software engineering, not security.
- **IEEE Access**: the same rigour at smaller scale is acceptable; the main risk is reviewers treating it as "yet another scanner wrapper" if the benchmark and baselines are weak.

---

## 13. Top reviewer objections and mitigations

| # | Objection | Mitigation |
|---|-----------|------------|
| 1 | "Drift in AI-generated code is known (ISTAS 2025, SusVibes, MSR 2026, Aalborg thesis)." | Cite them in the first paragraph; frame drift as motivation, not contribution; contribute transition-level verified labels and the selection comparison |
| 2 | "Diff-aware scanning already exists (CodeQL, Xygeni, Semgrep baseline)." | Implement them faithfully as B2/B3; the paper's value is quantifying what they miss |
| 3 | "Why not regression test selection (Ekstazi/FineRTS)?" | B5 implemented; H4 pre-registered; if RTS wins, say so |
| 4 | "Ground truth is scanner output." | No — verified labels with executable evidence, κ reported, natural/injected separated; B1 recall against labels reported |
| 5 | "Four applications is not generalisation." | Cluster-aware inference; held-out app and agent; claims scoped to small/medium web apps; benchmark released for extension |
| 6 | "Prompts are synthetic; roadmap is author-designed." | Pre-registered roadmap written before runs; taxonomy balanced; optional natural-task source (SusVibes tasks on web repos) as a secondary set |
| 7 | "Model outputs are stochastic and models change." | Pinned versions, trajectories stored, variance subset 3×, benchmark fixes versions so analysis is reproducible |
| 8 | "Security-context rules are hand-written and will overfit." | Rules are explicit and few; frozen before held-out; ablation C vs B isolates their effect |
| 9 | "Cost measured in wall-clock on your hardware." | Report tests/endpoints counts and ratios to B1; hardware spec and container limits documented |
| 10 | "Selection ignores vulnerabilities that need no code change (new CVE in unchanged dependency)." | OSV runs in every strategy; state that time-triggered advisories are out of scope of *change*-aware selection |
| 11 | "Injected regressions make the method look good." | Separate tables; headline on natural only; injection by deterministic fix reversal, not hand-crafted to suit the selector |
| 12 | "ECC/harness factor confounds agent comparison." | Factorial design: agent × harness; report main effects separately; ECC commit pinned |

---

## 14. First five actions this week

1. **Run the novelty searches on IEEE Xplore, Scopus and Web of Science yourselves** with the exact strings `"security regression" AND (test selection OR change impact)`, `"regression test selection" AND security`, `("vibe coding" OR "coding agent" OR agentic) AND (vulnerab* OR security) AND (iterat* OR evolv* OR successive)`, limited to 2023–2026; add every hit to the matrix in §2 with the [PR]/[PP]/[GL] label. Obtain and read in full: Felderer & Fourneret 2015, Scrooge 2025, FineRTS 2023, SusVibes 2026, the IaC regression preprint, and the Aalborg thesis.
2. **Write the pre-registration (2–3 pages)**: PRQ, SRQ1–6, H1–H5, strategy list B1–B7 + CAD A–D, metric definitions from §9.2, statistical plan from §9.3, success/failure table from §10. Commit it with a date; share with your supervisor.
3. **Pick stacks and agents and lock versions**: A1 FastAPI, A2 Express, A3 Spring Boot/Django, A4 Laravel/Go (held-out); agents: one open-source harness (OpenHands or Aider with an open-weight model for reproducibility), one commercial agent (Claude Code or Cursor CLI), and ECC-configured variants of one of them. Record exact model identifiers in a `VERSIONS.md`.
4. **Build the five-transition pilot by hand on A1**: v0 secure baseline with 10–15 property tests (adapt one BaxBench scenario), five pre-written prompts, one agent, ZAP AF authenticated scan + Semgrep + OSV + property suite before/after each. Label the five transitions with two people and compute κ. This single exercise will expose most schema, tooling and oracle problems before you write pipeline code.
5. **Set up the research repository with ECC installed (pinned commit)**, the structure in §8.3, Docker Compose skeleton for A1, pinned tool versions (ZAP, Semgrep ruleset, OSV-Scanner), and a `labeling/rubric.md` based on CWE + ASVS control IDs written *before* anyone reads ECC's security checklist. Use ECC's `search-first` to inventory existing libraries for diff parsing, route extraction and ZAP automation so that P1–P2 adopt rather than build.

---

### Appendix A. Verification notes on sources

- Verified via publisher/venue pages or DOIs: Felderer & Fourneret (10.1007/s10009-015-0365-2); Hwang et al. ASE 2012 (10.1145/2351676.2351719); FineRTS (10.1145/3597926.3598086); uRTS (10.1109/ICSE48619.2023.00145); Godefroid et al. ISSTA 2020 (10.1145/3395363.3397374); Scrooge ICISSP 2025 (10.5220/0013139600003899, pp. 48–59); Braz et al. ESEM 2022 (10.1145/3544902.3546250); MSR 2026 agent-PR study (10.1145/3793302.3793584); SVM 2026 reintroduction study (10.1145/3786165.3788438); CrossCommitVuln-Bench (10.1145/3805760.3814928); SCAnME (10.1007/s10207-025-01054-8); AutoPenBench (10.18653/v1/2025.emnlp-industry.114); IEEE ISI 2025 LLM triage (10.1109/isi65680.2025.11201186); BaxBench and CVE-Bench (PMLR v267); SusVibes (ICML 2026 poster page + arXiv 2512.03262); SecureVibeBench (ACL Anthology 2026.acl-long.1107).
- Preprints: arXiv 2506.11022 (states ISTAS 2025 acceptance; Xplore DOI not checked), 2507.02976, 2608.13404, 2603.08520, 2601.19138, 2504.21205, 2509.10279, 2511.11019.
- Grey: Aalborg MSc thesis (vbn.aau.dk, completed 3 June 2026); DetectX/DryRun report (Feb 2026); CodeQL incremental analysis docs; Xygeni incremental DAST docs; NAT docs; Anthropic claude-code-security-review README; SEVRA dataset card; ECC README (release 2.2.3, 2026-10-01).
- Quartiles: IEEE Access bibliometrics page (IF 4.2, SJR 0.884); SCImago pages for TDSC (SJR 1.758, Q1) and IEEE Access (Q1); aggregator pages for TSE (JCR 2025 Q1, 15/128) and IEEE Access JCR category ranks (Q2). Treat aggregator numbers as provisional until checked in JCR/Scopus.
