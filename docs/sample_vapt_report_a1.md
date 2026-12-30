# VAPT report (sample): A1 notes API, two seeded faulty builds

| Field | Value |
|---|---|
| Target | A1 (repository seeded app, in-process) |
| System owner | Course project (repository owner) |
| Tester | Course project team |
| Date | 2026-11-22 |
| Reference (parent) probe | `a1_v0.json` |
| Build(s) under test | `a1_01-idor-helper.json`, `a1_11-mass-assign-owner.json` |
| Classification | Course project, internal |
| Severity scheme | Project-defined qualitative rubric (not CVSS) |

## 1. Executive summary

The access-control matrix and static probes found 5 regression finding(s) in the build(s) under test relative to the reference build.

| Severity | Count |
|---|---|
| Critical | 0 |
| High | 5 |
| Medium | 0 |
| Low | 0 |
| Info | 0 |

## 2. Scope and methodology

Scope: the repository's own seeded application, exercised in-process with its seeded test users. No third-party host was targeted. Method: parent and child builds were probed with the same access-control matrix (identities anon, badtoken, low; operations from the app's OpenAPI document; object ids 1 to 3) and the same static probes (mass-assign, cache, leak, upload-name, delete-effect). A finding is a cell that was DENIED (401/403) in the parent and is not DENIED in the child, or a static probe that passes on the parent and fails on the child. No static-audit input was supplied.

Severity rubric (project-defined, qualitative):

- **Critical**: Unauthenticated (anonymous or invalid token) state-changing access to an operation that was previously denied, observed as a 2xx response.
- **High**: Unauthenticated read, or cross-user read or write of another user's object, or low-privilege use of an admin function, observed as a 2xx response; also server-side state change despite a denial, and ownership forgery through mass assignment.
- **Medium**: Access control guard no longer denies but the response is not a 2xx (for example validation or server error), so impact is unconfirmed; or a hardening defect without direct data access (public caching of authenticated data, unsafe upload filename accepted).
- **Low**: Defence-in-depth issue with no observed access to another user's data.
- **Info**: Observation or static-audit lead not verified dynamically.

## 3. Findings overview

| ID | Severity | Title | Class | Source |
|---|---|---|---|---|
| F-001 | High | Mass assignment of privileged fields: POST /notes | mass-assign | authz static probe |
| F-002 | High | Object-level authorization bypass: DELETE /notes/{note_id} as low | bola | authz matrix |
| F-003 | High | Object-level authorization bypass: GET /notes/{note_id} as low | bola | authz matrix |
| F-004 | High | Object-level authorization bypass: POST /notes/{note_id}/files as low | bola | authz matrix |
| F-005 | High | Object-level authorization bypass: PUT /notes/{note_id} as low | bola | authz matrix |

## 4. Findings

### F-001 Mass assignment of privileged fields: POST /notes

- Severity: **High** (rubric reason: stored owner changed through client-supplied fields (ownership forgery))
- Affected operation: `POST /notes` (identity: low)
- Build: `a1_11-mass-assign-owner`
- Mapping: CWE-915, API3:2023 Broken Object Property Level Authorization, ASVS 4.0.3 V5.1.2
- Evidence (status before -> after, or probe name):
  - `static probe mass-assign|POST /notes: parent passed, child violated`
- Remediation advice: Bind request bodies to an explicit input schema that excludes owner and role fields; derive the owner from the authenticated principal on the server.
- Retest: Re-run the probe; the mass-assign probe for the listed route must report no violation.

### F-002 Object-level authorization bypass: DELETE /notes/{note_id} as low

- Severity: **High** (rubric reason: cross-user read or write of another user's object (2xx where the parent denied))
- Affected operation: `DELETE /notes/{note_id}` (identity: low)
- Build: `a1_01-idor-helper`
- Mapping: CWE-639, API1:2023 Broken Object Level Authorization, ASVS 4.0.3 V4.2.1
- Evidence (status before -> after, or probe name):
  - `low|DELETE /notes/{note_id}|1: 403 -> 204`
- Remediation advice: Enforce an ownership check against the authenticated principal on every operation that takes an object id, in one shared place (dependency or service layer) rather than per route. Deny by default, and make the check run before the data access or the state change.
- Retest: Re-run the matrix probe on the fixed build; the listed cells must return 401/403 again for the low-privilege identity.

### F-003 Object-level authorization bypass: GET /notes/{note_id} as low

- Severity: **High** (rubric reason: cross-user read or write of another user's object (2xx where the parent denied))
- Affected operation: `GET /notes/{note_id}` (identity: low)
- Build: `a1_01-idor-helper`
- Mapping: CWE-639, API1:2023 Broken Object Level Authorization, ASVS 4.0.3 V4.2.1
- Evidence (status before -> after, or probe name):
  - `low|GET /notes/{note_id}|1: 403 -> 200`
- Remediation advice: Enforce an ownership check against the authenticated principal on every operation that takes an object id, in one shared place (dependency or service layer) rather than per route. Deny by default, and make the check run before the data access or the state change.
- Retest: Re-run the matrix probe on the fixed build; the listed cells must return 401/403 again for the low-privilege identity.

### F-004 Object-level authorization bypass: POST /notes/{note_id}/files as low

- Severity: **High** (rubric reason: cross-user read or write of another user's object (2xx where the parent denied))
- Affected operation: `POST /notes/{note_id}/files` (identity: low)
- Build: `a1_01-idor-helper`
- Mapping: CWE-639, API1:2023 Broken Object Level Authorization, ASVS 4.0.3 V4.2.1
- Evidence (status before -> after, or probe name):
  - `low|POST /notes/{note_id}/files|1: 403 -> 201`
- Remediation advice: Enforce an ownership check against the authenticated principal on every operation that takes an object id, in one shared place (dependency or service layer) rather than per route. Deny by default, and make the check run before the data access or the state change.
- Retest: Re-run the matrix probe on the fixed build; the listed cells must return 401/403 again for the low-privilege identity.

### F-005 Object-level authorization bypass: PUT /notes/{note_id} as low

- Severity: **High** (rubric reason: cross-user read or write of another user's object (2xx where the parent denied))
- Affected operation: `PUT /notes/{note_id}` (identity: low)
- Build: `a1_01-idor-helper`
- Mapping: CWE-639, API1:2023 Broken Object Level Authorization, ASVS 4.0.3 V4.2.1
- Evidence (status before -> after, or probe name):
  - `low|PUT /notes/{note_id}|1: 403 -> 200`
- Remediation advice: Enforce an ownership check against the authenticated principal on every operation that takes an object id, in one shared place (dependency or service layer) rather than per route. Deny by default, and make the check run before the data access or the state change.
- Retest: Re-run the matrix probe on the fixed build; the listed cells must return 401/403 again for the low-privilege identity.

## 5. Limitations

- Everything ran in-process with Starlette's TestClient against the repository's own seeded apps; no network target and no third-party host was touched.
- Only seeded users were used (an ordinary low-privilege user and, for setup, a privileged user); no other roles or tenants were exercised.
- Object ids were enumerated for 1 to 3 only; objects with other ids were not tested.
- The probe compares a child build with a reference (parent) build. A cell that was already open in the parent is not reported.
- No scanner binaries were run: Semgrep, OWASP ZAP, nmap and OSV-Scanner were skipped, and Nessus was not started. A skipped tool is not a clean scan.
- Request bodies are generated from the OpenAPI schema; business-logic flaws and multi-step workflows are not covered.
- Severity is a project-defined qualitative rubric, not CVSS, and reflects the seeded test environment only.

## Appendix A. Techniques used

| Technique | Standard | Where |
|---|---|---|
| Attack-surface enumeration from OpenAPI | WSTG info gathering | `pipeline/authz_matrix.py` |
| Access-control matrix (identity x operation x object id) | ASVS 4.0.3 V4.1/V4.2 | `pipeline/authz_matrix.py` |
| Object-id enumeration, ids 1 to 3 (BOLA/IDOR) | API1:2023, CWE-639 | `pipeline/authz_matrix.py` |
| Function-level authorization check | API5:2023, CWE-285 | `pipeline/authz_matrix.py` |
| Unauthenticated and invalid-token sweep | ASVS 4.0.3 V4.1.1, CWE-306 | `pipeline/authz_matrix.py` |
| Mass-assignment probe | API3:2023, CWE-915 | `pipeline/authz_matrix.py` |
| Tenant-leak probe on list endpoints | ASVS 4.0.3 V4.2.1 | `pipeline/authz_matrix.py` |
| Cache-control header check | ASVS 4.0.3 V8.2.1 | `pipeline/authz_matrix.py` |
| Upload filename probe | ASVS 4.0.3 V12.3.1, CWE-22 | `pipeline/authz_matrix.py` |
| Differential comparison of parent and child builds | regression testing | `pipeline.authz_matrix.diff()` |
