# Verification of ASVS, API Top 10 2023 and CWE citations

Checked 2026-11-22 against primary sources. "ASVS 4.0.3" text was read from the OWASP/ASVS repository at tag v4.0.3 (raw.githubusercontent.com/OWASP/ASVS/v4.0.3/4.0/en/...). Requirement texts are paraphrased.

## Which ASVS version to cite

ASVS 5.0.0 (released 30 May 2025; secondary source https://softwaremill.com/whats-new-in-asvs-5-0/) completely renumbers requirements. The v5.0.0 tag file list (https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en) shows the new chapters: V1 Encoding and Sanitization, V2 Validation and Business Logic, V3 Web Frontend, V4 API and Web Service, V5 File Handling, V6 Authentication, V7 Session Management, V8 Authorization, V9 Self-contained Tokens, V10 OAuth/OIDC, V11 Cryptography, V12 Secure Communication, V13 Configuration, V14 Data Protection, V15 Secure Coding, V16 Logging, V17 WebRTC. Every `Vx.y.z` id in the project is a 4.0.3 id and has a different meaning in 5.0 (for example 4.0.3 V4 is Access Control but 5.0 V4 is API/Web Service). Recommendation: cite as `ASVS v4.0.3 V4.2.1` (always with the version), and optionally add the 5.0 equivalent. 5.0 ids read directly (verified, v5.0.0 raw files): 8.2.1 function-level access, 8.2.2 data-specific access (IDOR/BOLA), 8.2.3 field-level access (BOPLA), 8.3.1 trusted service layer, 8.4.1 tenant isolation, 5.3.2 path traversal, 5.2.1 file size/DoS, 14.3.2 anti-caching headers, 9.1.1/9.1.2 token signature and algorithm allow-list. The 5.0 equivalent of 4.0.3 V5.1.2 (mass assignment) and of the unauthenticated-access requirement was NOT read: UNVERIFIED (use the official 4.0.3-to-5.0.0 mapping document in the repo).

## Table

Source column: A = https://raw.githubusercontent.com/OWASP/ASVS/v4.0.3/4.0/en/0x12-V4-Access-Control.md ; B = .../0x11-V2-Authentication.md ; C = .../0x12-V3-Session-management.md ; D = .../0x13-V5-Validation-Sanitization-Encoding.md ; E = .../0x16-V8-Data-Protection.md ; F = .../0x20-V12-Files-Resources.md (all under the v4.0.3 tag path above).

| claimed id | where used | project meaning | verdict | correct id / actual text | source |
|---|---|---|---|---|---|
| ASVS V4.1 / V4.2 | VAPT_TECHNIQUES #2, paper_v3 Table III, vapt_report matrix row | access-control matrix testing | CORRECT (coarse) | V4.1 general access-control design, V4.2 operation-level access control | A |
| V4.2.1 | make_mutants*.py (all CWE-639 mutants), vapt_report bola/leak, TECHNIQUES #7 | IDOR / tenant leak | CORRECT | sensitive data and APIs protected against IDOR on create/read/update/delete | A |
| V4.1.2 | make_mutants*.py bfla-*, vapt_report bfla | function-level authz (BFLA) | WRONG | V4.1.2 = users cannot manipulate user/data attributes or policy info used for access control. BFLA fits V4.1.3 (users get only functions/resources they are authorized for, no privilege escalation) | A |
| V4.1.1 | vapt_report authn ("V2.1 / V4.1.1") | authentication enforced | CORRECT but loose | V4.1.1 = access control enforced on a trusted service layer. Acceptable for "server-side enforcement", not specifically "missing authentication" | A |
| V4.1.3 | vapt_report effect (denied request still changed state) | check-after-effect | WRONG (weak fit) | V4.1.3 = least privilege (only authorized functions/data/URLs). No 4.0.3 item addresses side effects before denial; cite V4.2.1 (IDOR on update/delete) or drop ASVS here | A |
| V4.1.5 | vapt_report failopen | access check fails open | CORRECT | access controls fail securely, including on exception | A |
| V2.1 | TECHNIQUES #5, paper_v3 row 5, vapt_report ("ASVS V2.1, CWE-306") | unauthenticated sweep / invalid token | WRONG | V2.1 = Password Security (password policy). Use V4.1.1 or V4.1.3; V2 has no "unauthenticated access" requirement | B |
| V2.1.1 | make_mutants*.py unauth-fallthrough (relax-authentication) | missing authentication | WRONG | V2.1.1 = user-set passwords at least 12 characters. Use V4.1.1 / V4.1.3 | B |
| V5.1.2 | make_mutants*.py mass-assign-owner | mass assignment | CORRECT | frameworks protect against mass parameter assignment | D |
| V5.1.3 | vapt_report mass-assign | mass assignment | WRONG | V5.1.3 = positive (allow-list) input validation. Use V5.1.2 | D |
| V8.2 / V8.2.1 | TECHNIQUES #8, vapt_report cache, make_mutants public-cache-me | anti-caching headers | CORRECT | V8.2 Client-side Data Protection; V8.2.1 anti-caching headers so sensitive data is not cached by browsers | E |
| V12.3 / V12.3.1 | TECHNIQUES #9, vapt_report upload-name, make_mutants*.py upload-traversal | filename path traversal | CORRECT | V12.3 File Execution; V12.3.1 user-supplied filenames not used directly by filesystem APIs, path traversal guarded | F |
| V3 | TECHNIQUES #19 (static JWT audit) | JWT algorithm pinning / JWK | CORRECT (coarse) | precise item V3.5.3: stateless tokens (JWT) need signatures and countermeasures against tampering, null cipher, key substitution (V3.5 Token-based Session Management) | C |
| ASVS L1/L2 | TECHNIQUES #14 | verification levels | CORRECT | levels L1-L3 exist (seen in V3/V5/V8 text) | C |
| API1:2023 Broken Object Level Authorization | TECHNIQUES, vapt_report, STATIC_AUDIT (API1) | BOLA | CORRECT | same | https://api-security.owasp.org/editions/2023/en/0x11-t10 |
| API2:2023 Broken Authentication | vapt_report authn/failopen, STATIC_AUDIT | auth | CORRECT title | same. Mapping of failopen and dead-check to API2 is arguable (UNVERIFIED, not checked against the API2 page body) | same |
| API3:2023 Broken Object Property Level Authorization | TECHNIQUES #6, vapt_report | mass assignment | CORRECT | same | same |
| API4:2023 | TECHNIQUES #18 | resource consumption | CORRECT | API4:2023 Unrestricted Resource Consumption | same |
| API5:2023 Broken Function Level Authorization | TECHNIQUES #4, vapt_report | BFLA | CORRECT | same | same |
| API8:2023 Security Misconfiguration | vapt_report cache, upload-name; STATIC_AUDIT public-cache | cache header, upload filename | title CORRECT; mapping UNVERIFIED | upload-name path traversal is not clearly a misconfiguration; API page body not read | same |
| CWE-639 | many | user-controlled key | CORRECT | Authorization Bypass Through User-Controlled Key | https://cwe.mitre.org/data/definitions/639.html |
| CWE-285 | many | improper authorization | CORRECT | Improper Authorization | https://cwe.mitre.org/data/definitions/285.html |
| CWE-306 | many | missing auth | CORRECT | Missing Authentication for Critical Functionality | https://cwe.mitre.org/data/definitions/306.html |
| CWE-915 | many | mass assignment | CORRECT | Improperly Controlled Modification of Dynamically-Determined Object Attributes | https://cwe.mitre.org/data/definitions/915.html |
| CWE-525 | TECHNIQUES #8, mutants | browser cache | CORRECT | Use of Web Browser Cache Containing Sensitive Information | https://cwe.mitre.org/data/definitions/525.html |
| CWE-524 | vapt_report cache, STATIC_AUDIT public-cache | cache | CORRECT title, inconsistent | Use of Cache Containing Sensitive Information (generic; project also uses CWE-525 for same check) | https://cwe.mitre.org/data/definitions/524.html |
| CWE-22 | many | path traversal | CORRECT | Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal') | https://cwe.mitre.org/data/definitions/22.html |
| CWE-770 | TECHNIQUES #18 | resource flood | CORRECT | Allocation of Resources Without Limits or Throttling | https://cwe.mitre.org/data/definitions/770.html |
| CWE-347 | TECHNIQUES #19 | JWT signature | CORRECT | Improper Verification of Cryptographic Signature | https://cwe.mitre.org/data/definitions/347.html |
| CWE-644 | TECHNIQUES #17 | host-header injection | WRONG (weak fit) | CWE-644 = Improper Neutralization of HTTP Headers for Scripting Syntax; it does not name Host-header trust. No better id was verified: UNVERIFIED alternative | https://cwe.mitre.org/data/definitions/644.html |
| CWE-863 | vapt_report, STATIC_AUDIT | incorrect authz | CORRECT | Incorrect Authorization | https://cwe.mitre.org/data/definitions/863.html |
| CWE-636 | vapt_report failopen | fail open | CORRECT | Not Failing Securely ('Failing Open') (page showed "Not Failing Securely") | https://cwe.mitre.org/data/definitions/636.html |
| CWE-561 | STATIC_AUDIT dead-check | dead code | CORRECT | Dead Code | https://cwe.mitre.org/data/definitions/561.html |

Counts of ASVS ids rows: see final reply; "loose/coarse" rows are counted CORRECT.

## Concrete string replacements

1. `pipeline/vapt_report.py`: `"ASVS V4.1.2"` (bfla) -> `"ASVS 4.0.3 V4.1.3"`.
2. `scripts/make_mutants.py`, `scripts/make_mutants_multi.py`: every `"V4.1.2"` (bfla-* mutants) -> `"V4.1.3"`.
3. `scripts/make_mutants.py`, `scripts/make_mutants_multi.py`: every `"V2.1.1"` (unauth-fallthrough) -> `"V4.1.1"`.
4. `pipeline/vapt_report.py`: `"ASVS V2.1 / V4.1.1"` -> `"ASVS 4.0.3 V4.1.1"`; `"ASVS V2.1, CWE-306"` -> `"ASVS 4.0.3 V4.1.1, CWE-306"`.
5. `pipeline/vapt_report.py`: `"ASVS V5.1.3"` (mass-assign) -> `"ASVS 4.0.3 V5.1.2"`.
6. `pipeline/vapt_report.py`: `"ASVS V4.1.3"` for the `effect` finding -> `"ASVS 4.0.3 V4.2.1"` (or remove the ASVS tag).
7. `docs/VAPT_TECHNIQUES.md` #5: `ASVS V2.1, WSTG authentication testing, CWE-306` -> `ASVS 4.0.3 V4.1.1, WSTG authentication testing, CWE-306`; #19: `ASVS V3` -> `ASVS 4.0.3 V3.5.3`.
8. `paper/paper_v3.md` Table III row 5 `V2.1` -> `V4.1.1`; row 19 if present `V3` -> `V3.5.3`; append "(ASVS v4.0.3; v5.0.0 renumbers all requirements)" to the caption and reference [25]; the sentence "ASVS requirement numbers were not verified" can be updated for the rows verified here (V4.1, V4.2, V4.2.1, V8.2, V12.3).
9. Cite the version everywhere: replace bare `ASVS V` with `ASVS 4.0.3 V`.
10. Make the cache CWE consistent: pick CWE-525 (browser cache) in `pipeline/vapt_report.py` and `docs/STATIC_AUDIT.md` (`CWE-524` -> `CWE-525`) if the check is about browser/proxy caching of authenticated responses.
11. `docs/VAPT_TECHNIQUES.md` #17: replace `CWE-644` with a verified id, or label it "(approximate)"; do not present CWE-644 as the host-header-injection CWE.
12. Review API8 mapping for `upload-name` (path traversal) in `pipeline/vapt_report.py`; API8:2023 Security Misconfiguration was not confirmed as the right category.
