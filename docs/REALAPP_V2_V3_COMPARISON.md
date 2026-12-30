# Real third-party apps: engine v2 vs v3 (reproduced in-process 2026-12-30)

Scope: the two real third-party vulnerable APIs already in the corpus, re-scanned
with engine **v3** under the same frozen harness that produced the v2 results, so
the only variable is the engine. No scanner tuning, no per-target special cases;
the pre-registered, hash-locked ground truths were **not** edited.

- **DVRestaurant** — `theowni/Damn-Vulnerable-RESTaurant-API-Game` @ `d32d09972a`
  (GPL-3.0), run on 127.0.0.1 in its own venv, in-memory SQLite. Harness:
  `scripts/dvr_eval.py --label {v2,v3}`. Ground truth sha256 `165b5f8186bebeac…`.
- **VAmPI** — `erev0s/VAmPI`, vendored in `third_party/vampi`, booted on 127.0.0.1.
  Harness: `scripts/vampi_eval.py` with `CADVAPT_ENGINE={v2,v3}`. Ground truth
  sha256 `a5abcc743db15cb1…`.

Both evaluations were **reproduced in-process in this session** (not copied from the
earlier side session), so these particular numbers carry no external-provenance
caveat. The live-VAmPI + OWASP-ZAP head-to-head in `data/realcve/` is separate and
still needs its own independent re-run (see `data/realcve/PROVENANCE_external.md`).

## Headline: v3 strictly increases documented-flaw detection over v2

| App | metric | v2 | v3 |
|---|---|---|---|
| VAmPI | in-scope documented flaws auto-detected (vulnerable) | 0 / 5 | **1 / 5** (V3 BOLA) |
| VAmPI | extra findings (true / false / unreviewed) | 2 (1 / 1 / 0) | 11 (1 / 2 / 8) |
| DVRestaurant | in-scope documented flaws auto-detected (vulnerable) | 1 / 7 (C1) | 1 / 7 (C1) |
| DVRestaurant | extra findings (true / false / unreviewed) | 2 (0 / 0 / 2) | 6 (0 / 0 / 6) |

Raw artifacts: `data/vampi/raw_vulnerable.json`, `data/vampi/results.md` (v3) and
`data/vampi/results_v2.{md,json}`; `data/dvrestaurant/raw_v3_*.json`,
`data/dvrestaurant/results.md` (v3) and `data/dvrestaurant/results_v2.{md,json}`.

## What v3 added, with evidence

1. **VAmPI V3 — broken object-level authorization (book secrets), API1:2023.**
   v2 missed it; v3 detects it (auto-scored, rule+operation match). Clean gain,
   0/5 → 1/5.

2. **DVRestaurant D2 — write-BOLA on `PUT /profile` (API1:2023).**
   v2 missed it. v3's R13 (body/query object-reference substitution) fires on
   `PUT /profile` with an **observed cross-identity write**: `alice` sends
   `{"username":"johndoe", …}` → 200, and `johndoe`'s own `GET /profile`
   afterwards returns alice's injected values; alice likewise overwrites
   Employee `Mike`'s profile. This is exactly the defect D2 documents.

   The automated scorer did **not** auto-credit D2, because the frozen ground
   truth binds D2's detector to rule `R1` and v3 found it through `R13` on the
   same operation — so it landed in the "extra findings (review)" bucket.
   Under the project's own triage policy an extra finding that shows the same
   defect as a documented flaw by another rule is a **documented duplicate →
   TRUE**. Crediting it is a human-triage call (see the sheet below), not one
   the tool makes for itself; the raw trace is in
   `data/dvrestaurant/raw_v3_vulnerable.json`.

## Honest limitations (must appear in the paper)

- The **auto-scored** headline does not move on DVRestaurant (1/7), because most
  documented DVR flaws are outside the object-level access-control family the
  scanner targets by design: D1/D3 are function-level (BFLA), C2 is mass
  assignment, C3/C4 are hidden/inventory endpoints. This is consistent with the
  declared scope, not a regression — but the paper must state the recall ceiling
  on a broad OWASP-API flaw set plainly rather than quoting only the CVE result.
- v3 produces **more candidate findings** than v2 (VAmPI 13 vs 2 total;
  DVR 9 vs 5). Most land in "review". Net precision after triage is **unknown
  until the review items are adjudicated** (next section). v3 added one new
  false positive on VAmPI vs v2 (`GET /books/v1` R5 anonymous — a scope-omission,
  not a tool error). Do not claim a precision number for the real apps until
  triage is complete.

## Triage sheet for the second human rater (Tier-1 item #2 → Cohen's κ)

Two raters independently mark each item TRUE / FALSE / DUPLICATE(of flaw ID),
using only the request/response trace. Agreement over these items gives Cohen's
κ on the real-app extra findings. Rater A's provisional reading is shown; Rater B
must fill **independently** before comparing.

### DVRestaurant (vulnerable, engine v3) — 6 review items

| # | Finding | Rater A (provisional) | Rater B |
|---|---|---|---|
| 1 | `R13 PUT /profile` (alice) | TRUE — documented duplicate of **D2** (cross-identity write confirmed) | |
| 2 | `R13 PUT /profile` (john) | TRUE — documented duplicate of **D2** | |
| 3 | `R4 GET /menu` (alice) | FALSE — `/menu` is public by design (triage_policy) | |
| 4 | `R4 GET /menu` (john) | FALSE — public by design | |
| 5 | `R1 GET /orders/{order_id}` (alice) | TRUE — undocumented-real BOLA (reads another user's order); not a documented flaw | |
| 6 | `R1 GET /orders/{order_id}` (john) | TRUE — undocumented-real BOLA | |

### VAmPI (vulnerable, engine v3) — 8 review items

| # | Finding | Rater A (provisional) | Rater B |
|---|---|---|---|
| 1 | `R4 GET /books/v1` (name1) | FALSE — list is readable by design (README) | |
| 2 | `R4 GET /books/v1` (name2) | FALSE — readable by design | |
| 3 | `R4 GET /users/v1` (name1) | review — judge from trace | |
| 4 | `R4 GET /users/v1` (name2) | review — judge from trace | |
| 5 | `R4 GET /users/v1/_debug` (name1) | TRUE — documented duplicate of **V5** (debug exposure) | |
| 6 | `R4 GET /users/v1/_debug` (name2) | TRUE — documented duplicate of **V5** | |
| 7 | `R1 GET /users/v1/{username}` (name1) | FALSE — public by design (README flow) | |
| 8 | `R1 GET /users/v1/{username}` (name2) | FALSE — public by design | |

Traces for every item are in the per-app `results.md` (collapsible blocks) and the
`raw_*_vulnerable.json`. Record Rater B's labels, compute κ with
`sklearn.metrics.cohen_kappa_score`, and store both label sets + κ beside this file
before submission. Provisional (Rater A) labels must not be treated as final until
Rater B is in.
