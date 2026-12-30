# EvoMaster 6.2.0 (black-box, security oracles) vs CAD-VAPT, equal budget

EvoMaster search budget: **60 s per version** (`--maxTime`), seed 20260101, same identities/tokens as the scanner, loopback only. CAD-VAPT numbers are its own recorded wall time per version (`scan_seconds` in `data/authz/study/rows`). EvoMaster wall time includes its minimisation, security phase and test writing.

Access-control fault codes: strict = 306 WRONG_AUTHORIZATION, 307 IGNORE_ANONYMOUS, 308 ANONYMOUS_MODIFICATIONS; broad adds 304 EXISTENCE_LEAKAGE and 305 NOT_RECOGNIZED_AUTHENTICATED. `diff` = strict faults not already present in EvoMaster's own v0 run of the same app (0 by definition on v0). `on-op` = reported on an operation named in the ground truth.

## Headline

| Version class | n | CAD-VAPT detected / flagged | EM strict | EM broad | EM diff-vs-v0 | EM strict on truth op |
|---|---|---|---|---|---|---|
| v0 (clean) | 4 | 0 | 0 | 4 | 0 | 0 |
| Authorization mutants (vulnerable) | 31 | 26 | 0 | 30 | 0 | 0 |

Vulnerable versions: 31; CAD-VAPT detected 26, EvoMaster strict 0, broad 30, diff-vs-v0 0.
False alarms on clean versions (v0 + benign controls, n=4): CAD-VAPT 0, EvoMaster strict 0, broad 4, diff 0.

## Cost (mean per version)

| Class | EM wall s | CAD-VAPT scan s | EM requests | CAD-VAPT requests |
|---|---|---|---|---|
| v0 (clean) | 75.0 | 2.9 | 3441.2 | 137.8 |
| Authorization mutants (vulnerable) | 74.5 | 2.7 | 3718.2 | 142.1 |

## v0 false alarms (EvoMaster)

- a1-v0: {"GET /notes/{note_id}": ["EXISTENCE_LEAKAGE"], "POST /auth/login": ["NOT_RECOGNIZED_AUTHENTICATED"]}
- a2-v0: {"GET /tasks/{task_id}": ["EXISTENCE_LEAKAGE"], "POST /auth/login": ["NOT_RECOGNIZED_AUTHENTICATED"]}
- a3-v0: {"GET /cabinets/{cabinet_id}": ["EXISTENCE_LEAKAGE"], "GET /cabinets/{cabinet_id}/documents": ["EXISTENCE_LEAKAGE"], "POST /auth/login": ["NOT_RECOGNIZED_AUTHENTICATED"]}
- a4-v0: {"GET /invoices/{invoice_id}": ["EXISTENCE_LEAKAGE"], "GET /invoices/{invoice_id}/notes": ["EXISTENCE_LEAKAGE"], "POST /auth/login": ["NOT_RECOGNIZED_AUTHENTICATED"]}

Detection is version-level, as in the CAD-VAPT study. One seed per version; no variance estimate.
