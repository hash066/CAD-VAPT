# Reference verification log for `paper/cadvapt-authz.md`

Checked on 2026-11-28 by reading public pages only (nothing downloaded).
Sources used: arXiv abstract and HTML pages, the Crossref REST API
(`api.crossref.org/works/<doi>` and `query.bibliographic`), a general web search
engine, OWASP and GitHub pages, and one institutional repository (Southern Cross
University research portal). ACM DL (HTTP 403), SpringerLink (login redirect),
DBLP (bot wall) and the Zaragoza repository (HTTP 403) refused automated access;
their metadata was taken from Crossref instead.

Status values: **CONFIRMED** (metadata read from a primary or registry source),
**CONFIRMED (grey)** (non-academic source, read directly), **PARTIAL** (some
fields not verifiable), **UNVERIFIED**.

| Ref | Item | Status | What was checked | Source(s) |
|---|---|---|---|---|
| [1] | OWASP API Security Top 10 – 2023 | CONFIRMED | List of ten risks and codes API1:2023–API10:2023. The old `owasp.org/API-Security/...` URL redirects (308) to `api-security.owasp.org`. | https://api-security.owasp.org/editions/2023/en/0x11-t10 |
| [2] | Atlidakis, Godefroid, Polishchuk, RESTler, ICSE 2019 | CONFIRMED | Authors, venue (ICSE 2019, 41st), pp. 748–758, DOI 10.1109/ICSE.2019.00083. | Crossref query |
| [3] | Arcuri, EvoMaster, ACM TOSEM 2019 | CONFIRMED | Vol. 28, no. 1, pp. 1–37, DOI 10.1145/3293455. | Crossref query |
| [4] | Sahin, Zhang, Arcuri, "Enhancing REST API fuzzing with access policy violation checks and injection attacks" | CONFIRMED | arXiv:2604.00702 v1 (1 Apr 2026), cs.SE/cs.CR. The arXiv page links DOI 10.1016/j.jss.2026.113060; Crossref: J. Systems and Software vol. 243, art. 113060, issue date Jan 2027 (record created Aug 2026). Same title and authors. The HTML text says it "is an extension of conference paper" [7 in its bibliography] = Arcuri, Sahin, Zhang, ISSRE 2025. Oracles named in the HTML: Not Recognized Authentication, Existence Leakage, Missed Authorization Checks, Anonymous Modifications, Ignore Anonymous, Leaked Stack Traces, Hidden Accessible, plus SQLi and XSS; access-control oracles mostly judge status codes. Its Table 1 lists 8 vulnerable-by-design APIs including VAmPI and crAPI. The JSS text itself was not read. | https://arxiv.org/abs/2604.00702 ; https://arxiv.org/html/2604.00702v1 ; https://api.crossref.org/works/10.1016/j.jss.2026.113060 |
| [5] | Barach, AuthProbe | CONFIRMED (corrected) | arXiv:2607.20574 v1 (22 Jul 2026), sole author Jay Barach. Title ends "in Recruitment **API**" (singular); the draft had "APIs". Evaluated on one synthetic recruitment API plus a hardened counterpart (draft said "two synthetic services"; reworded). Cross-identity checks target reads. | https://arxiv.org/abs/2607.20574 |
| [6] | Zuo, Zhao, Lin, AuthScope, CCS 2017 | CONFIRMED (corrected) | pp. 799–813, DOI 10.1145/3133956.3134089. AuthScope drives mobile apps and uses differential traffic analysis without server code; the draft had grouped it with white-box tools; moved. | Crossref; web search (author PDF listing) |
| [7] | Huang et al., BolaRay, CCS 2024 | CONFIRMED (note fixed) | Full author list: Yongheng Huang, Chenghang Shi, Jie Lu, Haofeng Li, Haining Meng, Lian Li. pp. 2934–2948, DOI 10.1145/3658644.3690227. The "first-author initial to verify" note is resolved: Y. Huang. | https://api.crossref.org/works/10.1145/3658644.3690227 |
| [8] | Monshizadeh, Naldurg, Venkatakrishnan, MACE, CCS 2014 | CONFIRMED | pp. 690–701, DOI 10.1145/2660267.2660337. | https://api.crossref.org/works/10.1145/2660267.2660337 |
| [9] | Santos Filho, Rodríguez, Feitosa, colored Petri nets BOLA, Int. J. Inf. Secur. 2025 | CONFIRMED (corrected) | First names: **Ailton** Santos Filho, Ricardo J. Rodríguez, Eduardo L. Feitosa (draft had "E. Santos Filho", wrong). Vol. 24, no. 2, art. 83, online 21 Feb 2025, DOI 10.1007/s10207-024-00970-5. Crossref abstract: OpenAPI → Petri nets, detects BOLA attacks from web-server logs (draft said "execution traces"; reworded). | https://api.crossref.org/works/10.1007/s10207-024-00970-5 |
| [10] | Barabanov et al. | CONFIRMED (expanded) | Authors A. Barabanov, D. Dergunov, D. Makrushin, A. Teplov; arXiv:2201.10833; journal ref on arXiv: Voprosy Kiberbezopasnosti 2022, no. 1(47), pp. 49–65, DOI 10.21681/2311-3456-2022-1-49-65 (journal DOI not resolved separately). | https://arxiv.org/abs/2201.10833 |
| [11] | Tawily, Autorize | CONFIRMED (grey) | Repository Quitten/Autorize; README credits Barak Tawily; replays requests with low-privileged or unauthenticated sessions and compares responses, with configurable enforcement detectors. | https://github.com/Quitten/Autorize |
| [12] | Vero et al., BaxBench, ICML 2025 | CONFIRMED | Eight authors (Vero, Mündler, Chibotaru, Raychev, Baader, Jovanović, He, Vechev), PMLR vol. 267, pp. 61344–61390. | https://proceedings.mlr.press/v267/vero25a.html |
| [13] | Atlidakis, Godefroid, Polishchuk, ICST 2020 | CONFIRMED | pp. 387–397, DOI 10.1109/ICST46399.2020.00046. | Crossref query |
| [14] | Arcuri, Sahin, Zhang, "Fuzzing for detecting access policy violations in REST APIs," ISSRE 2025 | CONFIRMED | 2025 IEEE 36th ISSRE, pp. 130–141, DOI 10.1109/ISSRE66568.2025.00025. Cited as the conference paper extended by [4]. | Crossref query; arXiv HTML bibliography of [4] |
| [15] | Wu et al., BolaZ | CONFIRMED (TOSEM) | arXiv:2507.02309 (v1 3 Jul 2025, v2 15 Jul 2025), no journal-ref on arXiv. The SCU research portal lists it as an ACM TOSEM journal article, first online 03/08/2026, DOI 10.1145/3833417; Crossref confirms: ACM TOSEM, journal-article, published online 2026-08-03, five authors (Anbin Wu, Zhiyong Feng, Ruitao Feng, Zhenchang Xing, Yang Liu), no volume/issue yet. Approach (arXiv abstract): static taint tracking classifies APIs as producers/consumers of resource IDs, locates injection points and authorization intervals; 10 GitHub projects, 35 new BOLA vulnerabilities. | https://arxiv.org/abs/2507.02309 ; https://researchportal.scu.edu.au/esploro/outputs/journalArticle/Rethinking-Broken-Object-Level-Authorization-Attacks/991013392546002368 ; https://api.crossref.org/works/10.1145/3833417 |
| [16] | Unit 42, BOLABuster | CONFIRMED (grey) | Blog post "Harnessing LLMs for Automating BOLA Detection", Ravid Mazon and Jay Chen, 12 Aug 2024. LLM-generated test cases from OpenAPI 3, at least two authenticated users, AI-assisted analysis with human verification. Industry grey literature, no peer review. | https://unit42.paloaltonetworks.com/automated-bola-detection-and-ai/ |
| [17] | Xiang et al., ACtests | CONFIRMED | arXiv:2505.12770 v1 (19 May 2025), six authors (Chengcheng Xiang, Li Zhong, Eric Mugnier, Nathaniel Nguyen, Yuanyuan Zhou, Tianyin Xu); abstract names the system "ACtests"; no venue listed. | https://arxiv.org/abs/2505.12770 |
| [18] | VAmPI | CONFIRMED (grey) | github.com/erev0s/VAmPI: Flask; "Vulnerable REST API with OWASP top 10 vulnerabilities for security testing"; global `vuln` switch (env `vulnerable` in Docker); documented flaws include BOLA, mass assignment, excessive data exposure, user/password enumeration, JWT weak key, rate limiting; MIT licence; no tagged release. | https://github.com/erev0s/VAmPI |
| [19] | crAPI | CONFIRMED (grey) | github.com/OWASP/crAPI: "completely ridiculous API", vulnerable by design, microservices, Docker Compose / Vagrant, Apache-2.0, no tagged release shown. | https://github.com/OWASP/crAPI |
| [20] | OWASP WSTG excessive data exposure | CONFIRMED (title note) | Test ID WSTG-APIT-03, mapped to API3:2023 BOPLA, in the *latest* (development) WSTG; stable release is v4.2. Current page title is "Excessive Data Exposure" (chapter 16.3). The older path `.../12-API_Testing/03-Testing_for_Excessive_Data_Exposure` (title "Testing for Excessive Data Exposure") now redirects to the site root, so the paper cites the current page. No page date shown. | https://wstg.owasp.org/latest/16-API_Testing/03-Excessive_Data_Exposure |

## Candidates surfaced by the searches but not yet screened

Titles and identifiers as they appeared in search-result listings. None was
opened; none is cited in the paper. To be screened in a systematic search.

* "BACFuzz: Exposing the Silence on Broken Access Control Vulnerabilities in Web Applications", arXiv:2507.15984.
* "Broken Object Level Authorization in the Wild: An Empirical Taxonomy from 100+ Bug Bounty Disclosures", arXiv:2605.25865.
* "Cross-Evidence Authorization State Learning for Runtime Detection of Broken Object-Level Authorization in Black-Box Web Applications", arXiv:2611.00738.
* "ABSENTIA: Detecting Broken Access Control Vulnerabilities in Web Applications", arXiv:2610.00977.
* "OpenAPI Specification Extended Security Scheme: A method to reduce the prevalence of Broken Object Level Authorization", arXiv:2212.06606.
* "A Non-Intrusive Traffic Analysis Framework for Authorization Risk Detection and Coordinated Response in Web Applications", arXiv:2607.16754.
* "A Survey of Prevent and Detect Access Control Vulnerabilities", arXiv:2304.10600.
* "WuppieFuzz: Coverage-Guided, Stateful REST API Fuzzing", ICISSP 2026 (Crossref, DOI 10.5220/0014327000004061).

## Search strings used

"Rethinking Broken Object Level Authorization Attacks Under Zero Trust Principle" TOSEM;
"Detecting Broken Object-Level Authorization Vulnerabilities in Database-Backed Applications" CCS 2024;
"Colored Petri Nets" "Broken Object-Level Authorization" OpenAPI International Journal of Information Security 2025;
"Fuzzing for Detecting Access Policy Violations in REST APIs" ISSRE 2025;
OWASP WSTG "Testing for Excessive Data Exposure";
AuthScope / MACE / BaxBench titles with venue and pages;
Crossref bibliographic queries for RESTler, EvoMaster, RESTler security checks, the ISSRE paper.
