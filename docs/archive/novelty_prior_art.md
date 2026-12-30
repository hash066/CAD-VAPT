# Novelty / prior-art check

Scope: a quick literature check using web search snippets (a few pages fetched). Most entries were NOT opened in full, so details come from snippets. Authors, venue and year are marked "unconfirmed" where the search results did not show them. This is not an exhaustive survey. Run a proper search on Google Scholar, DBLP and ACM DL before submission.

## (A) Denial-Witness Stack Dependence (DWS)

| Work | Venue/year | URL | What it does | Overlap / difference |
|---|---|---|---|---|
| Hwang, Xie, El Kateb, Mouelhi, Le Traon, "Selection of Regression System Tests for Security Policy Evolution" | ASE 2012 (from the search snippet; other details unconfirmed) | https://orbilu.uni.lu/bitstream/10993/16020/1/test_selection_ase2012-short.pdf | Selects system tests after XACML-style access-control policy changes. It uses rule-test correlation, built from mutation analysis, plus the policy diff. | Closest precedent for "security-specific RTS". It works on policy-file diffs, not application code. It does not use runtime denial call stacks. DWS selects on code changes by recording the stacks at which 401/403 was raised, which this work does not do. |
| Huang et al., "Selective Regression Test for Access Control System Employing RBAC" | ISA 2009 (per snippet; authors' full names unconfirmed) | https://api.crossref.org/works/10.1007%2F978-3-642-02617-1_8 | Selective regression testing for RBAC systems. I saw only a bibliographic record. | Policy-level RTS. Same distinction as Hwang et al. |
| Gligoric et al., Ekstazi (class-level dynamic RTS), and Legunsen et al., STARTS (static) | Venues and years unconfirmed. The static-RTS study PDF is at illinois.edu. | https://mir.cs.illinois.edu/~marinov/publications/LegunsenETAL16StaticRTS.pdf | Class-level dependency tracking. Ekstazi is dynamic and STARTS is static. | Generic RTS. DWS's fallback to line-level trace selection is a standard dynamic-RTS idea, so claim nothing novel there. |
| FineRTS, with FineEkstazi and FineSTARTS | Venue and year unconfirmed. Listed on par.nsf.gov. | https://par.nsf.gov/biblio/10603280 | Finer-granularity (method-level) selection on top of Ekstazi and STARTS. | Prior art for finer-grained trace-based selection. |
| HyRTS, TestSage and RTS++ | Unconfirmed | https://par.nsf.gov/biblio/10366111-comparing-combining-analysis-based-learning-based-regression-test-selection | Other dynamic or call-graph selectors, mentioned in the search summary. | Generic. None selects on the call stack of a security denial. |
| Xiang et al., "Testing Access-Control Configuration Changes for Web Applications" (ACtests) | arXiv 2505.12770, May 2025. No peer-reviewed venue seen. | https://arxiv.org/html/2505.12770v1 | Forks the app. Runs requests under the old and new access-control configuration. Reports the requests whose allow/deny outcome flips. | Concept overlap for differential allow/deny; see (B). It does not do stack-based test selection. |

Searches for selection keyed on 401/403 denial call stacks found nothing. The search results said the idea "would likely be your own design".

**Verdict (A): CLAIM ONLY WITH NARROWER WORDING.**
Suggested wording: "To our knowledge, we are the first to select regression tests using the call stacks at which a web application raised an authorization denial (HTTP 401/403), falling back to line-level trace selection. Prior security-specific RTS (Hwang et al., ASE 2012) selects on access-control policy diffs, and generic RTS (Ekstazi, STARTS, FineRTS) selects on coverage dependencies."
Do not claim trace or line-level selection as new. Do not claim "first security RTS". Soften "to our knowledge" if the follow-up search is thin.

## (B) Differential access-control matrix probe

| Work | Venue/year | URL | What it does | Overlap / difference |
|---|---|---|---|---|
| AuthMatrix (Burp extension) | Unconfirmed. Listed on the BApp Store. | https://portswigger.net/bappstore/30d8ee9f40c041b0bfec67441aad158e ; https://github.com/anthrax3/authmatrix | Tester-defined users x roles x requests matrix. Cells are colored on violation. Saved configurations can be re-run. | Direct precedent for the identity x operation matrix idea, but it is manual, not OpenAPI-derived, and not differential across versions. |
| Autorize and Auth Analyzer (Burp) | Unconfirmed | https://github.com/PortSwigger/autorize ; https://github.com/PortSwigger/auth-analyzer/blob/main/README.md | Replay requests with a lower-privileged session and compare responses. | Cross-identity differential. Not cross-version. |
| Xiang et al., ACtests | arXiv 2505.12770, 2025 | https://arxiv.org/html/2505.12770v1 | Differential allow/deny before and after an access-control configuration change. Test inputs come from logs or synthesized subject x object x action combinations. | CLOSEST precedent for flagging allow/deny flips across versions. It targets configuration changes, not code diffs, and does not use OpenAPI or change-aware operation selection. Do not claim "differential before/after access-control testing" as new. |
| Corradini, Pasqua, Ceccato, "Automated Black-box Testing of Mass Assignment Vulnerabilities in RESTful APIs" | ICSE 2023 | https://arxiv.org/pdf/2301.01261 | OpenAPI-driven mass-assignment testing (clustering to find read-only fields, then exploit sequences). | Prior art for OpenAPI-based mass-assignment probes. Our probe is a regression-oriented variant. Do not claim mass-assignment detection as new. |
| LightMass, "Mining REST APIs for Potential Mass Assignment Vulnerabilities" | EASE 2024 (per snippet; authors unconfirmed) | https://arxiv.org/pdf/2405.01111 | Spec-only mining of mass-assignment candidates. | Same as above. |
| apidor | Tool, no venue | https://github.com/bm402/apidor | Generates IDOR payloads from a definition file. | Prior art for API-description-driven IDOR probing. |
| peerigon access-control-testing | Tool, no venue | https://www.github.com/peerigon/access-control-testing | BOLA detection from enhanced OpenAPI specs. | Prior art for OpenAPI-driven BOLA testing. |
| Trickest OpenAPI IDOR/BOLA scanner; Palo Alto Unit 42 BOLABuster; Escape | Industry tools | https://trickest.com/library/api-idor-and-bola-scanner-openapi ; https://unit42.paloaltonetworks.com/automated-bola-detection-and-ai/ ; https://docs.escape.tech/documentation/reference/vulnerabilities/bola_idor/ | OpenAPI-driven BOLA/IDOR scanning (the Escape check needs two configured users). | Prior art for OpenAPI-based object-id probing. |
| Godefroid et al., RESTler security checkers ("Checking Security Properties of Cloud Service REST APIs") | ICST 2020 (per snippet; authors beyond Godefroid unconfirmed) | https://patricegodefroid.github.io/public_psfiles/icst2020.pdf | Use-after-free, namespace, resource-hierarchy and leakage checkers. The user-namespace rule is a tenant-isolation check. | Prior art for a tenant-isolation check and for deleted-resource checks. Our delete-before-deny probe is a different property (a side effect happens before authorization is denied), but it is related. |
| Noseevich and Petukhov, AcCoRuTe (differential access analysis, state-aware) | Syssec 2011 workshop (per URL; unconfirmed) | https://www.syssec-project.eu/m/page-media/23/syssec2011-s1.2-noseevich.pdf | Differential analysis of what users can reach, per use-case state. | Old precedent for identity-differential testing. |
| Automatic detection of access control vulnerabilities via API specification processing | Unconfirmed | https://cyberleninka.ru/article/n/automatic-detection-of-access-control-vulnerabilities-via-api-specification-processing | Flags potential IDOR/BOLA endpoints from OpenAPI 3. | Prior art for spec-driven endpoint selection. |

No work was found for: a change-aware variant that runs only operations whose code the diff reaches; cache-header probes; or upload-filename probes as a regression suite. That means "not found in a limited search", not "does not exist".

**Verdict (B): CLAIM ONLY WITH NARROWER WORDING.**
Suggested wording: "We combine, in one regression harness, an OpenAPI-derived identity x operation x object-id matrix evaluated on parent and child commits (flagging denied-to-allowed flips) with a change-aware mode that runs only operations whose handler code is reached by the diff." Cite ACtests (config-change differential) and AuthMatrix, Autorize, Corradini et al. and RESTler as related work.
The following are ALREADY DONE, so do not claim them as novel: the identity x operation matrix; OpenAPI-driven BOLA/IDOR probing; OpenAPI-driven mass-assignment detection; tenant-leak checks, in the RESTler namespace-rule sense; and differential allow/deny comparison across a change, in the ACtests sense. The change-aware selection of operations, and the code-diff-driven (rather than configuration-driven) comparison, are the only parts that looked unoccupied.

## (C) Authorization-fault mutation benchmark for small FastAPI apps

| Work | Venue/year | URL | What it does | Overlap / difference |
|---|---|---|---|---|
| AutoMutSec, "Mutation Testing for Authorization Policies in Spring Security" | SAST (per URL; year unconfirmed) | https://sol.sbc.org.br/index.php/sast/article/view/45863 | Ten authorization-specific mutation operators for Spring Security annotations and configuration. | Closest precedent for authorization-specific mutation operators. Different framework (Java/Spring) and different form (policy and annotation mutations, not a benchmark of app-code mutants). |
| Martin and Xie, "Automated mutation testing of access control policies" | NCSU tech report TR-2006-12 (per URL) | https://techrep.csc.ncsu.edu/2006/TR-2006-12.pdf | Mutation operators for XACML policies. | Policy-level mutation. |
| Xu, Shrestha, Shen, "Automated strong mutation testing of XACML policies" | SACMAT 2020 (per snippet; author list as shown in snippet) | https://par.nsf.gov/biblio/10376452-automated-strong-mutation-testing-xacml-policies | Generates tests from XACML policy mutants. | Policy-level mutation. |
| SecMutBench | Hugging Face dataset, no paper confirmed | https://huggingface.co/datasets/Mars203020/secmutbench/blob/main/croissant.json | 339 Python samples across 30 CWE types with 1,869 pre-generated security mutants, built to evaluate LLM-written security tests. | Precedent for a Python security-mutant benchmark. It is CWE-general and not authorization or FastAPI specific. Check it before claiming "first Python security mutant benchmark". |
| Mutation Analysis for Security (arXiv 1309.6149; authors unconfirmed) | arXiv, 2013 | https://arxiv.org/pdf/1309.6149 | Frames security mutants, including removal of authentication and access-rights checks. | Conceptual precedent for the "delete the check" operators. |
| MuSe (Solidity) and the Solidity vulnerability-injection paper | arXiv 2504.15948 and arXiv 2603.23441 | https://arxiv.org/pdf/2504.15948 ; https://arxiv.org/pdf/2603.23441 | Pattern-based vulnerability injection, including authorization via tx.origin. | Same method idea in another domain (smart contracts). |
| Namur thesis on security-aware PIT operators (Java; 15 operators) | Thesis, unconfirmed | https://core.ac.uk/download/326316971.pdf (may be a different document; check) | Security mutation operators for PIT. | Java-specific. |

**Verdict (C): CLAIM ONLY WITH NARROWER WORDING.**
Suggested wording: "We contribute a benchmark of seven authorization-fault mutation operators (skip guard, delete ownership check, invert comparison, remove tenant filter, move check after side effect, relax authentication, mass assignment) instantiated on small FastAPI applications." Do not claim "first authorization mutation operators" (AutoMutSec, XACML work) or "first security mutant benchmark" (SecMutBench). The FastAPI/web-app code-level focus and the specific operator set are the defensible parts. Check whether any of the seven operators is already in AutoMutSec's ten before listing them as new.

## Standards the probes map to

| Standard | URL | Mapping |
|---|---|---|
| OWASP API Security Top 10 2023: API1 BOLA, API3 Broken Object Property Level Authorization (merges excessive data exposure and mass assignment), API5 BFLA | https://www.paloaltonetworks.com/blog/cloud-security/demystifying-api-security ; https://www.isaca.org/resources/news-and-trends/industry-news/2023/reviewing-the-2023-owasp-api-top-10 | Matrix probe maps to API1 and API5. Mass-assignment probe maps to API3. |
| OWASP WSTG, API Broken Object Level Authorization | https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/02-API_Broken_Object_Level_Authorization | Testing methodology. |
| OWASP ASVS | NOT confirmed in my searches. I did not search ASVS directly. | Look up the ASVS chapter and requirement numbers before citing them. |

## Search log

All searches used WebSearch, mode "standard".

1. `security regression test selection access control regression`
2. `regression test selection call stack execution trace Ekstazi STARTS FineRTS`
3. `BOLA IDOR REST API security testing tool access control OpenAPI`
4. `mass assignment vulnerability detection REST API automated testing`
5. `XACML access control policy mutation testing regression`
6. `security mutation operators vulnerability injection benchmark authorization`
7. `RESTler security checkers REST API fuzzing use-after-free namespace rule violation`
8. `AuthMatrix Burp extension authorization testing role matrix`
9. `differential testing access control web application authorization vulnerabilities between versions regression`
10. `OWASP API Security Top 10 2023 API1 BOLA API3 broken object property level authorization API5 BFLA`
11. `security-aware regression test selection dynamic analysis security-relevant tests code changes`
12. `test selection based on denied requests 401 403 stack traces authorization regression test selection web`

WebFetch was used once: https://arxiv.org/html/2505.12770v1 (the first 100,000 of 108,066 characters were read).

Not searched: OWASP ASVS directly, API-level fuzzers such as Schemathesis, EvoMaster, RestTestGen and Akto in detail, cache-header probing, upload-filename probing, and Python test-selection tools such as pytest-testmon. Search those before submission, especially pytest-testmon and similar trace-based selectors for Python.
