# Provenance: external-validity and tool-comparison artifacts

Recorded 2026-12-30.

`vampi_result.json`, `zap_comparison.json`, and `docs/acceptance_hardening.md`
were produced in a **separate side session** on this machine on 2026-12-30, and
**copied verbatim** into this repository from that session's scratchpad. They were
**not re-run in the session that committed them here** — treat the numbers as the
side session's reported results pending an independent re-run before final
submission.

## What they contain

- `vampi_result.json` — the v3 scanner run autonomously against **VAmPI**
  (`github.com/erev0s/VAmPI`), a third-party, widely-cited public vulnerable API
  built to evaluate API-security tools. Live HTTP over loopback (127.0.0.1:5055),
  vulnerable mode, no exploit payloads. The scanner recovered VAmPI's documented
  object-level BOLA (R1 on `/books/v1/{book_title}`, effect-confirmed by
  cross-owner marker disclosure), broken collection filtering (R4), and
  unauthenticated exposure including `/users/v1/_debug` (R5) — 7 access-control
  findings. `/` and `/createdb` are demo-harness endpoints to declare as
  `public_paths`.

- `zap_comparison.json` — head-to-head against **OWASP ZAP 2.16.1** on the same
  live VAmPI target. ZAP Automation Framework: OpenAPI import (15 endpoints) +
  spider + active + passive scan, authenticated as `name1` via a header replacer,
  headless. ZAP reported only 3 cosmetic/header alert types and **0**
  access-control/authorization alerts, missing every object-level flaw CAD-VAPT
  detected. Fairness note for the paper: ZAP ships an "Access Control Testing"
  add-on that needs manual per-endpoint rules and a two-user context and is not
  part of automated scanning; the comparison is against ZAP's standard automated
  active scan as used in practice.

## To finalize before submission

1. Re-run both on a clean checkout and confirm the numbers reproduce.
2. Add VAmPI as a pinned dependency / `third_party/vampi` reference with its
   commit, and record the exact ZAP version and automation plan used.
3. Fold the results into `paper/cadvapt-authz.md` per `docs/acceptance_hardening.md`.
