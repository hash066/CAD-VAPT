# Submission pack (status 2026-11-22)

## What to send your teacher
1. `docs/teacher_email.md` (fill in names). 
2. `docs/teacher_results.html` (open in a browser, works offline).
3. `paper/paper_v3.md` (main draft) and, for a short-format venue, `paper/secute2027_tool_paper.md`.
4. Optional: `docs/VAPT_TECHNIQUES.md`, `docs/PENTEST_ENGAGEMENT.md`, `docs/sample_vapt_report_a1.md`, `docs/RECENT_VULNS_CHECK.md`, `docs/SYLLABUS_MAPPING.md`, `docs/critical_review.md`.

## What is done and checked
| Item | Status |
|---|---|
| Product 0.3.0 built, secret-clean source package | done (rebuild before upload if the newer research modules should ship) |
| Benchmark: 50 authored faults + 3 blind/human sets (60 + 36 + 36 faults) | done |
| Detector comparison (app tests, probe, static audit) | done on three independent sets |
| DWS / DWS-2 negative result | done, frozen by hash, replicated |
| Probe, change-aware probe, pentest report generator, engagement template | done |
| Recent-advisory check (2026), patched packages tested in an isolated venv | done |
| ASVS, OWASP API and CWE ids verified against primary sources | done 2026-11-22 (`docs/verification_asvs.md`) |
| References re-checked, pytest-testmon characterised | done 2026-11-22 (`docs/verification_references.md`) |
| Critical review applied | done (`docs/critical_review.md`) |

## What is not done (say so in the email)
- A real open-source app evaluation (needs you to clone and vet a repository; see `docs/OSS_APP_CANDIDATES.md`).
- pytest-testmon was characterised from its documentation but not run.
- ZAP, Semgrep, nmap and OSV scans were not run (binaries not installed).
- All apps are small (3 to 17 test functions); faults are injected; selection-level hit, not end-to-end reruns.
- Journal-level claims are not supported. The honest target is a workshop or empirical-paper track.

## Before you submit
- Fill in authors, affiliation and the repository URL (placeholders in the papers).
- Re-check the SECUTE 2027 deadline and page limit on its page (read as 1 February 2027, 5 pages for tool papers); `paper_v3.md` is longer than that limit.
- Convert to the venue's IEEE template; read the whole paper once.
- State the AI-assistance disclosure as written in the paper.
