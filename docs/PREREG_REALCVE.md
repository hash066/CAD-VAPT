# Protocol: real-advisory benchmark and engine v3

Written 2026-12-30, before any benchmark package was downloaded, booted or scanned, and before engine v3 was coded.

## 1. What was already known (disclosure)

- The public GitHub advisory texts (summary and description) of the three packages were read **before** engine v3 was designed.
  The mixed-parent probe (R12) was motivated by them, so this benchmark is **not blind for engine v3**.
- Engine v2 was fixed before the advisories were collected. **Engine v2 results are the untouched measurement**; engine v3 results
  must be labelled "designed after reading the advisories".
- No source code of the packages has been read. If source is read to diagnose a miss, any later engine change is development, not test.
- The path normaliser in `scripts/realcve_ground_truth.py` was corrected once (placeholders such as `W_attacker`) before any scan.

## 2. Benchmark

- Source: GitHub reviewed advisories, ecosystem `pip`, CWE 639, 862, 863, 284, 285, 306 (raw files `data/realcve/adv_*.json`).
- Packages: `open-webui`, `praisonai-platform`, `langflow`. Chosen by the author: FastAPI services among those with many advisories.
  This is a convenience sample, not a random sample of APIs.
- An advisory is in scope when it is not withdrawn or a duplicate, has a patched version, and names at least one HTTP operation.
  All exclusions and reasons stay in `data/realcve/ground_truth.json`. The file is never edited after the first scan.

## 3. Scoring

For each advisory, scan the last published version before the patched version (*vulnerable*) and the patched version (*fixed*).

- **Detected**: some finding on an operation named by the advisory (method equal, one normalised path a suffix of the other)
  exists in the vulnerable version and no finding with the same rule, operation and actor exists in the fixed version.
- **Persisting**: the finding exists in both versions. Not a detection; inspected by hand and reported separately.
- **Not executable**: the version cannot be booted, or the operation needs an unavailable external service. Reported, and still
  counted as missed in the headline denominator. A second figure over executable advisories may be given beside it.
- Findings on operations that no advisory names are listed as *undocumented* and are not called false positives or true positives
  until a human has judged them.
- Several advisories can share one operation and one version pair, so results are also given per distinct operation.

## 4. Engine v3 (amendment E2)

- **E2a, non-POST producers.** `PUT` on a path that ends in a literal can create a kind when no `POST` produces it. An `...id` parameter that no
  name rule resolves is linked to the literal segment before it (`/menu/{item_id}` to `menu`), if that is a known kind.
- **E2b, R12 mixed-parent reference.** For an operation with two or more path parameters, one non-first parameter refers to the
  victim's object and every other parameter to the actor's own objects.
- **E2c, R13 body or query reference.** A field that names a known resource kind (`file_id`) or a user (`username`) refers to the
  victim while everything else stays the actor's own.
- **Refusal control.** R12, and R13 on resource kinds, are reported only if the API *refuses* the actor on the direct route to the
  same object. The API's own refusal is the evidence that the object is not shared.
- **Effect confirmation.** As in the core engine: the victim's marker is disclosed, the victim reads the actor's marker, or the
  object the victim could read before is gone. A user reference is reported only when the victim's own view changed and the actor's
  did not. A `POST` that names a user is never reported, because messages and invitations are legitimate.

## 5. No-regression criterion

Engine v3 becomes the default only if, on the 477-job study, it loses no true positive of v2 and adds no finding on benign controls
or unmodified apps that is not judged a real flaw. Until then v2 stays the default.

### 5.1 Outcome (recorded 2026-12-30)

The 477-job study was rerun end to end with `CADVAPT_ENGINE=v3` (`workers=4`, no worker failures). Result against the frozen v2
measurement (`data/authz/study/rows_v2_final`, preserved; the v3 rows are kept at `data/authz/study/rows_v3_final`):

- **No true positive lost.** The headline accuracy table is identical under both engines: CAD-VAPT confirmed matrix 162 TP / 8 FP /
  0 FN (precision 95.3%, recall 100.0%). All core rule R1-R5 version-level detection tables are byte-for-byte identical.
- **No new finding on controls or unmodified apps.** The new probes R12 and R13 fired on nothing in the corpus: 0/4 on v0, 0/121 on
  benign controls, 0/31 on core authorization mutants, 0/147 on human and agent versions.
- **Only non-detection diffs.** Two lines changed: the median-cost line (v3 issues more probe requests by construction) and one cell
  of the naive *token-swap, identical body* baseline (FP 78 to 77, precision 59.4% to 59.7%), which moved because the v3 rerun had one
  flaky agent-patch boot failure on `agent/a4`; it is a property of that baseline's denominator, not a CAD-VAPT detection.

**Decision.** The criterion is met, but v3 adds zero detections on this study corpus because the corpus contains no mixed-parent or
body/user-reference IDOR for R12/R13 to catch. v3's value is demonstrated on the DVRestaurant targeted misses (D1, D2) and the
real-advisory benchmark (§2-4), not on the study headline. To keep the registered, blind-for-v2 measurement untouched, **v2 remains
the paper's canonical default engine** and the repository's canonical `results.{md,json}` are regenerated from `rows_v2_final`; v3 is
reported as a demonstrated additional capability, invoked explicitly via `CADVAPT_ENGINE=v3`.
