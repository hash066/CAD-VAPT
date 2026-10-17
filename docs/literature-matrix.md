# CAD-VAPT / SecDrift-Bench — expanded literature matrix

Prepared **2026-10-17** as a public-web expansion of `CAD-VAPT_Research_Validation.md` (same date).  
**Coverage claim:** this is *not* a full IEEE Xplore / Scopus / Web of Science index search. Queries used public web search plus publisher landing pages, arXiv, ACM DL public abstracts, SciTePress, PMLR, ACL Anthology, GitHub, and open PDFs. Paywalled full texts were not obtained unless an OA PDF was linked.

Evidence labels: **[PR]** peer-reviewed venue/DOI verified on a public publisher or proceedings page; **[PP]** preprint; **[GL]** grey literature; **[UV]** bibliographic detail not verified here.

---

## 1. Search log

| ID | Query (and variants) | Date | Source | Notable hits (already in report marked ★) |
|----|----------------------|------|--------|-------------------------------------------|
| Q1 | `"security regression" AND (test selection OR change impact)` 2023–2026 | 2026-10-17 | WebSearch; ACM DL / IEEE public pages | Hwang et al. ASE 2012 ★ (pre-window); **no 2023–2026 paper** found that jointly does *security* regression *and* RTS on web apps. Closest later work: Laverdière protection-impacting changes (2018/2021); IaC ESEM 2026 ★ (now [PR]); MST-wi TSE 2023 (security *testing*, not selection). |
| Q2 | `"regression test selection" AND security` 2023–2026 | 2026-10-17 | WebSearch; ACM DL | FineRTS ★; uRTS ★; **JcgEks** ASE 2024 / FSE 2024 poster; Mori et al. SQJ 2025; Balink et al. ICSTW 2024; BinaryRTS ICST 2023. Security keyword mostly matches policy-RTS 2012, not new security-property RTS. |
| Q3 | `("vibe coding" OR "coding agent" OR agentic) AND (vulnerab* OR security) AND (iterat* OR evolv*)` 2025–2026 | 2026-10-17 | arXiv, ACL Anthology, ICML/PMLR, MSR | SusVibes ★; SecureVibeBench ★; Shukla ISTAS ★; SCAFFOLD-CEGIS ★; Sajadi ★; MSR 2026 agent PRs ★; Aalborg thesis ★; **Schreiber & Tippe ICICS 2025**; **SecureIterate** dataset [GL]; AgenticSCR ★ (now ASE 2026 industry). |
| Q4 | `incremental DAST` OR `diff-informed CodeQL` OR `change-aware security testing` academic paper | 2026-10-17 | arXiv, ACM DL, GitHub docs | **Szabó FSE 2023** incremental CodeQL; GitHub Changelog 2025 incremental CodeQL ★/[GL]; **EvoTaint** TOSEM; Scrooge ★; Xygeni / Invicti incremental DAST [GL]. **No academic incremental-DAST evaluation with recall-loss numbers found.** |
| Q5 | Felderer & Fourneret 2015 follow-on (“security regression testing”) after 2015 | 2026-10-17 | Google Scholar-style web hits; DOI landing pages | Direct citing line: **Laverdière et al.** SANER 2018, IST 2021; Greca et al. CSUR 2023 (regression testing SLR, not security-specific); IaC ESEM 2026 cites Felderer. **No 2023–2026 successor taxonomy of security RTS found.** |
| Q6 | `Scrooge web application change detection security 2025` | 2026-10-17 | SciTePress, DOI 10.5220/0013139600003899, GitHub `secuteer/scrooge` | Scrooge ICISSP 2025 ★ confirmed; authors Büsser, Kressebuch, Ochoa, Zahnd, Trammell; 3 apps; no test-selection metrics. |
| Q7 | Citation chase: SusVibes, BaxBench, FineRTS, Scrooge, Aalborg, SCAFFOLD-CEGIS, CrossCommitVuln-Bench | 2026-10-17 | arXiv HTML, PMLR, ACM PDFs, AAU VBN, AIware page | Confirmed ★ entries; bibliographic corrections in §3. Related-but-new: Schreiber ICICS; EvoTaint; incremental CodeQL; JcgEks; MST-wi; PHUZZ. |
| Q8 | Extra variants: `change-aware DAST`, `incremental taint evolving`, `protection-impacting changes` | 2026-10-17 | ACM DL, IEEE public pages | EvoTaint; Invicti incremental scan docs [GL]; SBSeg 2025 scanner coverage (Portuguese workshop). |

**Negative result (important):** public search did **not** surface a 2023–2026 peer-reviewed paper that (a) selects security tests from web-app changes, (b) reports verified regression recall vs full rescan, and (c) uses AI-evolved running applications. That combination remains the report’s claimed gap.

---

## 2. Additional papers *not* already in the validation-report matrix

Each entry is new relative to §2 of `CAD-VAPT_Research_Validation.md` (the 27-row table). ★ items from that table are not repeated here except as overlap notes.

### A1. EvoTaint: Incremental Static Taint Analysis of Evolving Android Apps — **[PR]**

| Field | Detail |
|-------|--------|
| Title | EvoTaint: Incremental Static Taint Analysis of Evolving Android Apps |
| Authors | Jiawei Guo, Haipeng Cai |
| Year | 2026 (TOSEM 35(4), art. 99; ACM page also lists 2026-03-12 / Apr 2026) |
| Venue | *ACM Transactions on Software Engineering and Methodology* |
| DOI / link | [10.1145/3743132](https://doi.org/10.1145/3743132) |
| Problem / method | Incremental static taint analysis: reuse prior-version results; analyse only changed/impacted methods and affected source–sink paths. |
| Dataset scale | 100 Android apps, 2–5 versions each (1–4 evolved versions per app). |
| Metrics | Analysis time vs full re-analysis; agreement of taint-flow paths (accuracy of incremental vs conventional). |
| Findings | **51.8–68.9%** average time reduction with **no loss** of taint-flow accuracy vs analysing each version from scratch. Speed-up correlates with fraction of changed methods and affected sources/sinks. |
| Limitations | Android static taint, not web DAST or executable security-property tests; not AI-evolved apps; not a test *selector*. |
| Overlap with CAD-VAPT | **High on the idea** of change-impact-scoped *security* analysis with measured cost vs full rerun. |
| Remaining gap | Different artefact class (Android APK taint vs running web apps); no historical-findings re-selection; no AI-agent evolution; no verified *regression* labels in the Felderer sense. |

### A2. Incrementalizing Production CodeQL Analyses — **[PR]**

| Field | Detail |
|-------|--------|
| Title | Incrementalizing Production CodeQL Analyses |
| Authors | Tamás Szabó |
| Year | 2023 |
| Venue | ESEC/FSE 2023, Industry Track |
| DOI / link | [10.1145/3611643.3613860](https://doi.org/10.1145/3611643.3613860); extended arXiv [2308.09660](https://arxiv.org/abs/2308.09660) |
| Problem / method | Prototype incremental QL solver (iQL) so CodeQL PR analyses update from prior databases instead of full rebuild; studies reuse potential on real GitHub codebases (Ruby focus in the prototype). |
| Dataset scale | Production CodeQL analyses; reuse measured on real-world Ruby projects (exact repo count: see paper; not re-extracted here). |
| Metrics | Update time vs change size; incremental vs from-scratch analysis time. |
| Findings | Update times can be **proportional to change size**; incrementality is feasible but production CodeQL features (interprocedurality, IDs) hinder naive incrementalization. |
| Limitations | Industry prototype; not a published *detection-loss* study of diff-informed alerting; language/scope limited vs shipping CodeQL overlay/diff-informed product (2025 [GL]). |
| Overlap | Academic counterpart of CodeQL incremental/diff-informed baseline (report B2). |
| Remaining gap | No verified security-regression recall vs full CodeQL; not web DAST; not AI-evolved apps. |

### A3. Hybrid Regression Test Selection by Integrating File and Method Dependences (JcgEks) — **[PR]**

| Field | Detail |
|-------|--------|
| Title | Hybrid Regression Test Selection by Integrating File and Method Dependences |
| Authors | Guofeng Zhang, Luyao Liu, Zhenbang Chen, Ji Wang |
| Year | 2024 |
| Venue | ASE 2024 (research papers), pp. 1557–1569 |
| DOI / link | [10.1145/3691620.3695525](https://doi.org/10.1145/3691620.3695525); OA PDF [zbchen.github.io](https://zbchen.github.io/files/ase2024.pdf) |
| Problem / method | JcgEks: Ekstazi + static method call graphs; hybrid file/method RTS; safer handling of external-library callbacks than pure static method-level RTS. |
| Dataset scale | **1,000** CI revisions, **20** open-source projects; compared to Ekstazi, FineEkstazi, HyRTS, STARTS. |
| Metrics | Selected test-class count; end-to-end time; missed tests (Checker safety tool). |
| Findings | vs Ekstazi: **~29–30.9%** less end-to-end time and **30.9%** fewer test classes, **no safety loss**. vs FineEkstazi: similar cost/selection, but FineEkstazi **missed** tests per Checker. |
| Limitations | Functional JVM unit tests; not security suites; not web/DAST. FSE 2024 companion poster (same group, DOI [10.1145/3663529.3663872](https://doi.org/10.1145/3663529.3663872)) is an earlier short version — not counted separately below. |
| Overlap | Strengthens **B5** (coverage/hybrid RTS) as a must-have baseline; FineRTS family continues to move. |
| Remaining gap | Never applied to security-property tests of running web apps or AI-evolved lineages. |

### A4. Code change and smell techniques for regression test selection — **[PR]**

| Field | Detail |
|-------|--------|
| Title | Code change and smell techniques for regression test selection |
| Authors | Allan Mori, Ana C. R. Paiva, Simone R. S. Souza |
| Year | 2025 |
| Venue | *Software Quality Journal* 33(1):11 |
| DOI / link | [10.1007/s11219-025-09708-5](https://doi.org/10.1007/s11219-025-09708-5) |
| Problem / method | Eight RTS techniques combining class changes and code smells; RTST tool; baselines Change-Based and Class Firewall. |
| Dataset scale | Defects4J projects (exact project count: journal page; not fully extracted from OA HTML). |
| Metrics | Test-suite size reduction; class coverage; fault-detection effectiveness. |
| Findings | Change∩Smell maximises reduction but lowers coverage; Change+Smell Firewall has **lowest reduction / highest fault detection**. |
| Limitations | Functional Defects4J bugs, not vulnerabilities; smells ≠ security context. |
| Overlap | Shows extra signals (quality/smell) can change RTS effectiveness — analogous to CAD-VAPT’s extra *security-context* signal, but different signal. |
| Remaining gap | No security oracles; no AI evolution. |

### A5. Selecting “good” regression tests based on a classification of side-effects — **[PR]**

| Field | Detail |
|-------|--------|
| Title | Selecting “good” regression tests based on a classification of side-effects |
| Authors | Robert Balink, Marc-Florian Wendland, Yuriy Yevstihnyeyev |
| Year | 2024 |
| Venue | ICST Workshops 2024 (NEXTA); IEEE Xplore document 10675987 |
| DOI / link | [10.1109/ICSTW60967.2024.00061](https://doi.org/10.1109/icstw60967.2024.00061) |
| Problem / method | Classify modification side-effects; score tests’ side-effect detection potential; prototype in **Vaadin** CI/CD. |
| Dataset scale | Industrial Vaadin system (workshop paper; quantitative tables behind Xplore login — **[UV]** exact %). |
| Metrics | Effectiveness of selected subset vs full suite (workshop evaluation). |
| Findings | Public abstract: two selection approaches implemented and evaluated in industry CI. Exact recall/reduction numbers not verified without full text. |
| Limitations | Functional/side-effect RTS; not security; workshop; industrial single system. |
| Overlap | Industrial change-based selection — related to B5, not security. |
| Remaining gap | No security-regression recall. |

### A6. Metamorphic Testing for Web System Security (MST-wi) — **[PR]**

| Field | Detail |
|-------|--------|
| Title | Metamorphic Testing for Web System Security |
| Authors | Nazanin Bayati Chaleshtari, Fabrizio Pastore, Arda Goknil, Lionel C. Briand |
| Year | 2023 |
| Venue | *IEEE Transactions on Software Engineering* |
| DOI / link | [10.1109/TSE.2023.3256322](https://doi.org/10.1109/tse.2023.3256322); arXiv [2208.09505](https://arxiv.org/abs/2208.09505) |
| Problem / method | Executable **metamorphic relations** as security oracles for web systems; DSL + 76 system-agnostic MRs; crawler-collected inputs. |
| Dataset scale | Jenkins and Joomla; 76 MRs covering claimed 39% of OWASP activities not automated by SOTA and 102 CWE types (45% of design-principle CWEs per authors). |
| Metrics | Vulnerability detection rate; specificity (FP rate of generated inputs); scalability (overnight automation). |
| Findings | Detected **85%** of targeted vulnerabilities on the two systems; **99.81%** of generated inputs did not yield FPs; one **new** Jenkins vulnerability. |
| Limitations | Not change-aware; not AI-evolved; two mature systems; MR catalog is general, not tied to a diff. |
| Overlap | Strong support for CAD-VAPT’s **security-property suite** (executable oracles beyond scanners), including authz-style properties. |
| Remaining gap | No selection across versions; no cost-vs-recall of scoping. |

### A7. Security Testing of RESTful APIs With Test Case Mutation — **[PR]**

| Field | Detail |
|-------|--------|
| Title | Security Testing of RESTful APIs With Test Case Mutation |
| Authors | Sébastien Salva, Jarod Sue |
| Year | 2024 |
| Venue | ENASE 2024, pp. 582–589 |
| DOI / link | [10.5220/0012698600003687](https://doi.org/10.5220/0012698600003687); arXiv [2403.03701](https://arxiv.org/abs/2403.03701); HAL [hal-04623765](https://uca.hal.science/hal-04623765v1/document) |
| Problem / method | 17 security-oriented mutation operators on REST test cases; isolated service testing. |
| Dataset scale | Four web-service compositions. |
| Metrics | Effectiveness and performance of mutation-generated tests (paper tables). |
| Findings | Automated generation of security-oriented REST tests from a seed suite. |
| Limitations | Mutation of existing tests, not change-impact selection; not AI agents; compositions not iterative evolution. |
| Overlap | Source of extra API security tests for the property suite. |
| Remaining gap | No regression-selection experiment. |

### A8. What All the PHUZZ Is About — **[PR]**

| Field | Detail |
|-------|--------|
| Title | What All the PHUZZ Is About: A Coverage-guided Fuzzer for Finding Vulnerabilities in PHP Web Applications |
| Authors | Sebastian Neef, Lorenz Kleissner, Jean-Pierre Seifert |
| Year | 2024 |
| Venue | ACM AsiaCCS 2024, pp. 1523–1538 |
| DOI / link | [10.1145/3634737.3661137](https://doi.org/10.1145/3634737.3661137); arXiv [2406.06261](https://arxiv.org/abs/2406.06261) |
| Problem / method | Greybox coverage-guided fuzzer (PHUZZ) for PHP web apps; SQLi, RCE, deserialization, path traversal, XXE, XSS, open redirect. |
| Dataset scale | Artificial + real apps; **>1,000** API endpoints of **115** popular WordPress plugins. |
| Metrics | Vulnerability detection vs Burp, ZAP, Wapiti, WFuzz and other fuzzers; new CVEs. |
| Findings | Up to **99%** of ground-truth vulns in their GT set; **>20** issues and **2** new CVE-IDs on WordPress plugins; outperforms several black-box scanners on their GT. |
| Limitations | PHP discovery fuzzer, not regression selection; not AI-evolved. |
| Overlap | Optional richer dynamic oracle for PHP held-out app (report A4 Laravel). |
| Remaining gap | No change-aware selection; fuzzing cost vs DAST not the CAD-VAPT question. |

### A9. Fuzzing frameworks for server-side web applications: a survey — **[PR]**

| Field | Detail |
|-------|--------|
| Title | Fuzzing frameworks for server-side web applications: a survey |
| Authors | (survey; full author list on Springer page — confirm before citing) **[UV]** names not copied here to avoid error |
| Year | 2025 |
| Venue | *International Journal of Information Security* 24(2) |
| DOI / link | [10.1007/s10207-024-00979-w](https://doi.org/10.1007/s10207-024-00979-w) |
| Problem / method | SLR of web/API fuzzers (HTTP request generation, security feedback, input-space expansion). |
| Dataset scale | Papers from seven repositories over ~10 years. |
| Metrics | Qualitative synthesis; open challenges (instrumentation, microservices). |
| Findings | Web API fuzzing research is thinner than binary fuzzing; instrumentation and microservices remain hard. |
| Limitations | Survey, not an experiment. |
| Overlap | Background for dynamic oracles; cites EDEFuzz ICSE 2024 among others. |
| Remaining gap | No CAD-VAPT-style selection study. |

### A10. BinaryRTS: Cross-language Regression Test Selection for C++ Binaries in CI — **[PR]**

| Field | Detail |
|-------|--------|
| Title | BinaryRTS: Cross-language Regression Test Selection for C++ Binaries in CI |
| Authors | Daniel Elsner, Severin Kacianka, Stephan Lipp, Alexander Pretschner, Axel Habermann, Maria Graber, Silke Reimer |
| Year | 2023 |
| Venue | ICST 2023 Industry, pp. 327–338 |
| DOI / link | [10.1109/ICST57152.2023.00038](https://doi.org/10.1109/ICST57152.2023.00038) |
| Problem / method | Dynamic binary instrumentation RTS over C++ binaries **and** external files. |
| Dataset scale | Large-scale industrial CI (IVU). |
| Metrics | Fraction of tests excluded without missing real failures. |
| Findings | Exclude **up to 74%** of tests on average without missing real failures. |
| Limitations | C++/binary; functional CI failures; not security web apps. |
| Overlap | Another industrial RTS data point for B5-style claims. |
| Remaining gap | Wrong artefact class. |

### A11. Security Vulnerabilities in AI-Generated Code: A Large-Scale Analysis of Public GitHub Repositories — **[PR]**

| Field | Detail |
|-------|--------|
| Title | Security Vulnerabilities in AI-Generated Code: A Large-Scale Analysis of Public GitHub Repositories |
| Authors | Maximilian Schreiber, Pascal Tippe |
| Year | 2025 |
| Venue | ICICS 2025, LNCS; Proceedings Part III |
| DOI / link | [10.1007/978-981-95-3537-8_9](https://doi.org/10.1007/978-981-95-3537-8_9); arXiv [2510.26103](https://arxiv.org/abs/2510.26103) |
| Problem / method | Mine GitHub files **attributed** to ChatGPT/Copilot/CodeWhisperer/Tabnine; CodeQL CWE scan. |
| Dataset scale | **7,703** files (91.52% ChatGPT); **4,241** CWE instances, **77** types. |
| Metrics | File-level CWE presence by language and tool; LOC per CWE. |
| Findings | **87.9%** of files had no identifiable CWE-mapped vuln; Python **16.18–18.50%** vs JS **8.66–8.99%** vs TS **2.50–7.14%**. Copilot better CWE density on Python/TS; ChatGPT better on JS. **39%** of files were documentation. |
| Limitations | Attribution bias; SAST oracle; file-level not running apps; not iterative evolution. |
| Overlap | Extra evidence that AI-generated code *can* be vulnerable — already established; does **not** measure drift or selection. |
| Remaining gap | Phenomenon, not method. |

### A12. Detection of protection-impacting changes during software evolution — **[PR]** (Felderer follow-on; pre-2023)

| Field | Detail |
|-------|--------|
| Title | Detection of protection-impacting changes during software evolution |
| Authors | Marc-André Laverdière, Ettore Merlo |
| Year | 2018 |
| Venue | SANER 2018 |
| DOI / link | [10.1109/SANER.2018.8330230](https://doi.org/10.1109/saner.2018.8330230) |
| Problem / method | Statically identify **protection-impacting changes (PIC)** that alter RBAC privilege protection between releases. |
| Dataset scale | **210** WordPress release pairs. |
| Metrics | Share of releases with PIC; PIC LOC vs all changed LOC. |
| Findings | Only **41%** of pairs have PIC; among those, PIC median **47** LOC (**27.41%** of changed LOC); overall **10.89%** of changed LOC are PIC ⇒ ~**89%** of changed code needs no RBAC re-validation. |
| Limitations | PHP RBAC only; static models; not AI; not DAST. |
| Overlap | Closest academic **security-context change impact** work found after Felderer 2015. Directly analogous to CAD-VAPT’s auth-middleware → protected-routes rule. |
| Remaining gap | Impact *identification*, not test selection or measured missed-regression recall; not AI-evolved. |

### A13. RBAC protection-impacting changes identification: two PHP applications — **[PR]** (Felderer follow-on; 2021)

| Field | Detail |
|-------|--------|
| Title | RBAC protection-impacting changes identification: A case study of the security evolution of two PHP applications |
| Authors | Marc-André Laverdière, Karl Julien, Ettore Merlo |
| Year | 2021 |
| Venue | *Information and Software Technology* 139 |
| DOI / link | [10.1016/j.infsof.2021.106630](https://doi.org/10.1016/j.infsof.2021.106630) |
| Problem / method | Extends PIC/DPD analysis to WordPress + MediaWiki; evaluates PICs against CVE **fix** commits. |
| Dataset scale | WordPress/MediaWiki evolution; **31** WordPress fix commits for **21** RBAC-related vulns (**1,648** LOC). |
| Metrics | PIC contains root cause; PIC as % of changed LOC. |
| Findings | PICs contain DPD root causes **93.4%** of the time; median PIC share **21.93%** (WordPress), **6.64%** (MediaWiki), **12.96%** (CVE set). |
| Limitations | Two PHP CMSs; static RBAC; 2021 (outside 2023–2026 window but required by Q5). |
| Overlap | Empirical security-impact scoping with a “reduction of review effort” claim — **methodological cousin**, not a competitor experiment on AI web apps. |
| Remaining gap | No DAST/property-test selection; no AI agents; no detection-cost curves. |

### A14. State of Practical Applicability of Regression Testing Research — **[PR]**

| Field | Detail |
|-------|--------|
| Title | State of Practical Applicability of Regression Testing Research: A Live Systematic Literature Review |
| Authors | Renan Greca, Breno Miranda, Antonia Bertolino |
| Year | 2023 |
| Venue | *ACM Computing Surveys* 55(13s), art. 274 |
| DOI / link | [10.1145/3579851](https://doi.org/10.1145/3579851) |
| Problem / method | Live SLR of industrially relevant RTS/TCP/TSR. |
| Dataset scale | Broad RT literature (see paper for inclusion counts). |
| Metrics | Industrial relevance/applicability coding. |
| Findings | Most RT research still has weak industrial applicability; live repository of “applicable” papers. |
| Limitations | Not security-specific (cites Felderer among RT reviews). |
| Overlap | Positions CAD-VAPT as needing industry-style evaluation (CI cost, safety). |
| Remaining gap | Does not fill the security-selection gap. |

### A15. Invicti Platform incremental DAST — **[GL]**

| Field | Detail |
|-------|--------|
| Title | Incremental scan (product documentation) |
| Authors | Invicti |
| Year | Docs last updated 15 Apr 2026 (page stamp) |
| Venue | Vendor docs |
| DOI / link | [docs.invicti.com/ip/incremental-scan](https://docs.invicti.com/ip/incremental-scan) |
| Problem / method | Incremental DAST: scan only newly discovered/modified pages; ignore trivial dynamic diffs. |
| Dataset scale | Not a research dataset. |
| Metrics | None published (time/noise claims only). |
| Findings | Product feature exists; CLI `INVICTI_INCREMENTAL_SCAN` mentioned in 2026 release notes. |
| Limitations | No independent recall-loss study. |
| Overlap | Additional commercial **B3** instance besides Xygeni. |
| Remaining gap | Same as report: no published detection-loss numbers. |

### A16. SecureIterate Dataset (LLM Security Drift Study) — **[GL]**

| Field | Detail |
|-------|--------|
| Title | SecureIterate Dataset: Longitudinal Vulnerability Analysis of Iterative AI-Assisted Software Development |
| Authors | H. I. Dursunoglu, K. Sulkalar (Zenodo record) |
| Year | 2026 |
| Venue | Zenodo |
| DOI / link | [10.5281/zenodo.20452898](https://zenodo.org/records/20452898) |
| Problem / method | Dataset of iterative LLM-generated artefacts (auth, REST, upload, JWT, dashboards) with SAST/runtime/fuzz and drift measures. Languages: Python, JS/TS, C/C++. |
| Dataset scale | Multiple LLM families and refinement stages (exact n: read dataset card before citing). |
| Metrics | Vulnerability growth / drift (dataset purpose). |
| Findings | Advertised as supporting security-drift research; **accompanying paper title on the record** (“Security Weaknesses in LLM-Generated Source Code…”) was **not independently located as [PR] in this search** — treat paper as **[UV]** until found. |
| Limitations | Grey dataset; paper status unclear; mixed languages; not a selection method. |
| Overlap | Second longitudinal “drift” artefact family besides Aalborg [GL] and IaC [PR]. |
| Remaining gap | Not a transition-level *running web app* benchmark with verified labels + selection comparison. |

### A17. Sob a Lupa Corporativa Brasileira (scanner coverage) — **[PR]**

| Field | Detail |
|-------|--------|
| Title | Sob a Lupa Corporativa Brasileira: Avaliação da Cobertura de Scanners de Vulnerabilidades em Aplicações Atuais |
| Authors | (SBSeg Estendido 2025; Portuguese workshop — confirm author list from DOI page before citing) **[UV]** |
| Year | 2025 |
| Venue | SBSeg Estendido |
| DOI / link | [10.5753/sbseg_estendido.2025.12511](https://doi.org/10.5753/sbseg_estendido.2025.12511) |
| Problem / method | Manual-validated comparison of 10 scanners (8 free, 2 commercial) on Juice Shop + a custom SPA. |
| Dataset scale | Juice Shop + one purpose-built SPA; 10 tools. |
| Metrics | Relative recall; CVSS on confirmed findings. |
| Findings | Tenable WAS relative recall **0.58** on Juice Shop; Burp and Nuclei **0.15**; Qualys CE **0.29**; ZAP **0.06**; Wapiti **0.01**. Reinforces low DAST recall. |
| Limitations | Workshop; Portuguese; Juice Shop semantics (same caveat as SCAnME). |
| Overlap | Extra scanner-realism citation beside SCAnME. |
| Remaining gap | Not change-aware. |

---

**Count of additional papers above:** **17** distinct works (A1–A17). The FSE 2024 JcgEks *poster* is treated as a short version of A3, not a separate count.

---

## 3. Papers already in the validation report — bibliographic corrections

| Report # | Issue | Correction (public source) | Label |
|----------|--------|----------------------------|-------|
| 2 Shukla et al. ISTAS 2025 | Xplore DOI marked **[UV]** | IEEE Xplore document 11269659; **DOI [10.1109/ISTAS65609.2025.11269659](https://doi.org/10.1109/istas65609.2025.11269659)**. Authors: Shivani Shukla, Himanshu Joshi, Romilla Syed. Conference 10–12 Sep 2025, Santa Clara; added to Xplore 8 Dec 2025. | **[PR]** DOI now verified on Xplore public page |
| 3 IaC repair study | Listed as arXiv 2608.13404 **[PP]** only | **Also ESEM 2026** technical track: LIPIcs vol. 394, art. 50, **DOI [10.4230/LIPIcs.ESEM.2026.50](https://doi.org/10.4230/lipics.esem.2026.50)**. Authors: **Benjamin Agyekum, Fabio Santos**. Related arXiv still 2608.13404. | Upgrade to **[PR]** |
| 4 SusVibes | Task count 186 vs arXiv abstract 200 | ICML/arXiv HTML v4: **186** tasks, SWE-Agent+Claude 4 Sonnet **57%** functional / **11.8%** secure. Older arXiv abs text still says 200 / 61% / 10.5%. Authors: Songwen Zhao, Danqing Wang, Kexun Zhang, Jiaxuan Luo, Zhuo Li, Lei Li. arXiv **2512.03262**. | Cite **v4/ICML** numbers; note version drift |
| 5 BaxBench | Title omitted | Full title: **“BaxBench: Can LLMs Generate Correct and Secure Backends?”** Authors: Mark Vero, Niels Mündler, Victor Chibotaru, Veselin Raychev, Maximilian Baader, Nikola Jovanović, Jingxuan He, Martin Vechev. PMLR 267; arXiv **2502.11844**. Best model o1 **62%** correctness; ~**half** of correct backends exploitable. | OK; add full title/authors |
| 6 SecureVibeBench | Authors/title/size thin | ACL 2026 long **2026.acl-long.1107**. arXiv HTML **2509.22097**: Junkai Chen, Huihui Huang, et al. (SMU+). **105** C/C++ tasks, **41** OSS-Fuzz/ARVO projects; best agent **23.8%** correct-and-secure. ACL title uses “Benchmarking Secure Vibe Coding… Reconstructing Vulnerability-Introducing Scenarios”. | Align ACL vs arXiv titles |
| 7 Sajadi et al. | “~9×” vs PDF | arXiv **2507.02976v3**: Amirali Sajadi, Kostadin Damevski, Preetha Chatterjee. Standalone Llama 3.3: **135** new vulns vs **12** developer (**~11×** in PDF RQ1 summary, not 9×). | Fix multiplier; keep **[PP]** unless a 2026 venue appears |
| 8 MSR 2026 agent PRs | Authors omitted | Esteban Dectot–Le Monnier de Gouville, Mohammad Hamdaqa, Moataz Chouchen. MSR 2026 *Mining Challenge*. DOI **10.1145/3793302.3793584**. Nuance: agents **not uniformly worse** than humans; better on small bug-fixes. | Add authors + task-size nuance |
| 9 SCAFFOLD-CEGIS | Authors omitted | Yi Chen, Yun Bian, Haiquan Wang, Shihao Li, Zhe Cui. arXiv **2603.08520**. Full framework latent degradation **2.1%**, safety monotonicity **100%** in *their* setting. | Still **[PP]** unless a venue page is found (not verified here) |
| 10 Scrooge | Authors / last-name confusion | **Fabio Büsser, Jan Kressebuch, Martín Ochoa, Valentin Zahnd, Ariane Trammell** (SciTePress bibtex). ICISSP 2025 Vol. 2, pp. **48–59**. DOI **10.5220/0013139600003899**. Apps: WooCommerce, PrestaShop, DVWA. | Add authors; Trammell not “Keller” |
| 13 FineRTS | Authors omitted | Yu Liu, Jiyang Zhang, Pengyu Nie, Milos Gligoric, Owolabi Legunsen. ISSTA 2023, pp. 664–676. | Add authors |
| 14 uRTS | Authors omitted | Shuai Wang, Xinyu Lian, Darko Marinov, Tianyin Xu. ICSE 2023. | Add authors |
| 19 CrossCommitVuln-Bench | Year **[UV]**; 30 CVEs | **AIware 2026** (6–7 Jul 2026, Montreal), DOI **10.1145/3805760.3814928**. Author: **Arunabh Majumdar**. Conference abstract: **30** CVEs, CCDR **7%**, CDR **13%**. arXiv **2604.21917** abstract still says **15** CVEs / 13% / 27% — **do not mix versions**. Zenodo dataset DOI **10.5281/zenodo.20825882** (and another dataset DOI on GitHub README **10.5281/zenodo.19338596** — reconcile before citing). | Year **2026 [PR]**; flag 15 vs 30 split |
| 20 SCAnME | Authors omitted | Jakub Koman, Marek Janiszewski. *Int. J. Inf. Secur.* First online 27 May 2025. DOI **10.1007/s10207-025-01054-8**. | Add authors |
| 23 IEEE ISI 2025 LLM triage | Authors omitted | Jonas Wagner, Simon Müller, Christian Näther, Jan-Philipp Steghöfer, Andreas Both. DOI **10.1109/ISI65680.2025.11201186**; arXiv **2506.16899**. | Add authors |
| 24 AgenticSCR | Listed **[PP]** arXiv 2601.19138 | **ASE 2026 Industry Showcase** (conf.researchr.org). ACM DOI **10.1145/3832783.3834523**. Authors: Wachiraphan Charoenwet, Kla Tantithamthavorn, Patanamon Thongtanunam, Hong Yi Lin, Minwoo Jeong, Ming Wu. 17.5% L&T&R comments; 54% engineer-validated in shadow deploy. | Upgrade to **[PR]** (industry track) |
| 18 SVM 2026 reintroduction | Authors omitted | Samiha Shimmi, Nicholas M. Synovic, Mona Rahimi, George K. Thiruvathukal. SVM 2026. DOI **10.1145/3786165.3788438**; arXiv **2510.26676**. 76 ImageMagick reintroductions. | Add authors |
| 1 Aalborg thesis | Author order | Title page: **Sebastian Skurseth Berge & Magnus Ensted Danielsen**; AAU project page lists Danielsen; Berge. Submitted **2026-06-03**. PDF: [projekter.aau.dk](https://projekter.aau.dk/projekter/files/839391751/Masters_thesis_final.pdf). Extra numbers from public summary: **273** distinct findings across 12 apps; **96%** carried forward; open vulns **48→273** over iterations. | Confirm author order from PDF title page when citing |

Li & Paxson CCS 2017 DOI remains **[UV]** in this expansion (not re-fetched).

---

## 4. Novelty still holds / threatened (vs report §3.5)

Report gap (abridged): *no study measures verified security-regression recall vs full rescan for change-aware selection on AI-evolved running web apps; no transition-level labelled web-app benchmark; FineRTS/uRTS are functional; Scrooge detects changes without selection metrics; CodeQL/Xygeni publish no detection-loss.*

**Update after this search:**

1. **Core gap still holds.** Public 2023–2026 hits still contain **no** peer-reviewed experiment that (i) treats *security tests* (DAST + executable properties) as the suite, (ii) applies change-aware *selection*, (iii) reports **verified regression recall vs full rescan**, on (iv) **AI-evolved running web applications**. Do not claim Xplore/Scopus/WoS completeness.

2. **Modest threat — incremental *security analysis* with cost numbers now exists, but on the wrong artefact.** **EvoTaint [PR]** measures 51.8–68.9% time cut with no taint-path loss on evolving Android apps; **Szabó FSE 2023 [PR]** measures incremental CodeQL cost. Together they pre-empt a naïve “nobody incrementalizes security analysis” claim. They do **not** pre-empt the web/DAST/property-test + AI-evolution + missed-regression claim.

3. **Modest threat — security *change impact* for web RBAC is older than the report emphasised.** **Laverdière et al. 2018/2021 [PR]** already reduce RBAC re-validation to PIC subsets (~11–27% of changed LOC; 93.4% root-cause containment on CVE fixes). CAD-VAPT must **cite and differentiate**: PIC is static RBAC-impact identification on PHP CMS releases, not selector comparison on AI-evolved apps.

4. **Oracle side strengthened, not closed.** **MST-wi TSE 2023 [PR]** and **PHUZZ AsiaCCS 2024 [PR]** supply executable web security oracles (metamorphic relations; PHP greybox fuzzing). That supports the report’s insistence on property tests over scanners, and makes “we invented web security oracles” unsafe. Selection + labelled transitions remain open.

5. **Phenomenon and B6 competitor slightly stronger.** IaC study is now **ESEM 2026 [PR]** (transition-level regressions, still Terraform/Checkov). **AgenticSCR** is **ASE 2026 industry [PR]** (commit-level review, 17.5% fully correct comments). **Schreiber ICICS 2025** and **SecureIterate [GL]** add AI-code/drift evidence. **Aalborg [GL]** remains the closest *web* drift study and is still not a detection/selection paper. **JcgEks ASE 2024** makes omitting hybrid RTS (B5) even less defensible.

**Verdict:** keep the report’s **MODIFY** stance. Novelty is still the **benchmark + controlled selection comparison** (recall/cost on verified web-app regressions under AI evolution), not “security drift exists” and not “diff-aware scanning exists.” Closest new neighbours to name in related work: **EvoTaint, Laverdière PIC, Szabó/CodeQL incremental, MST-wi, JcgEks, AgenticSCR, ESEM 2026 IaC.**
