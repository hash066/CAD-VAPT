# Rebuttal kit — reviewer-objection → response map

Companion artifact for `paper/cadvapt-authz.md` (IEEE Access reshape,
2026-12-30). This is **not** part of the manuscript body; it is the
anticipated-objection map to draw on when writing the rebuttal. Every response
below points to a result that is already in the paper and is honestly stated —
including the ones that concede a limitation. Where a response depends on work
that is not yet reproduced, it is marked `[PENDING]` and must not be used until
that work lands.

| Likely objection | Honest response (paper location) |
|---|---|
| "The corpus is synthetic / same-author." | Conceded and stated as the first threat to validity (Sec. VI). The defence is not that the corpus is realistic but that the study measures what effect confirmation does to false alarms, and that three *independent* codebases back the external picture: VAmPI [18], Damn Vulnerable RESTaurant, and the real PyPI package praisonai-platform (Sec. V-I, V-L, V-N). |
| "You only catch IDOR / what about the rest of broken access control?" | The claim is scoped to object-level, horizontal access control at the top of Sec. I and in the abstract; the vertical/function-level class is **demonstrated and delimited**, not claimed, on a real advisory (Sec. V-N, pair 2): the object-level probes correctly report nothing on a role-escalation flaw that is independently confirmed real. |
| "Status codes, not real impact." | Effect-confirmation oracle: every finding is backed by an observed cross-identity disclosure, read-back of an attacker's write, a 404-after-delete, or a new object (Sec. III-D). The praisonai dynamic reproduction (Sec. V-N) shows the exact case a status-only scanner misses: the real leak returns 200 through the attacker's own path while the direct cross-tenant request is correctly 403. |
| "The scanner can't find anything it hasn't seen." | Two honest halves. (a) On the vulnerable-by-design subjects the first frozen scan found 0 in-scope flaws — stated plainly (Sec. V-I, V-L). (b) On praisonai-platform the v3 probes autonomously reproduced a real CVE family with a clean patched differential — but this is **non-blind by pre-registration** (the probe was designed from the advisory text), so it demonstrates the probe reproduces its target class on real code, not blind discovery (Sec. III-H, V-N). We do not claim more. |
| "Baseline is a strawman (naive status check)." | In-paper baselines are an Autorize-style token swap (two verdict rules) and the services' own property-test suites, plus EvoMaster 6.2.0 security oracles at an equal budget (Sec. IV-C, V-J). A head-to-head against OWASP ZAP is prepared but `[PENDING]` an independent re-run (Sec. V-N) and is **not** relied on. |
| "Not reproducible / cherry-picked." | Two pre-registrations (`docs/PREREG_EXTENSIONS.md`, `docs/PREREG_REALCVE.md`), a no-regression gate that kept v2 as the canonical engine, frozen hash-locked ground truths, and released per-version rows, scripts and raw matrices (Data availability). The v3 study result is byte-identical to the blind v2 measurement. |
| "100% recall is too good." | Conceded as canary-scope circularity (Sec. VI): the white-box oracle reuses the scanner's seeding, so recall is canary-scoped; the `ID_CONFUSION` misses and the VAmPI seeding failure are given as the converse evidence. |
| "Precision on the real apps?" | Not claimed. The extra findings on VAmPI/DVR are single-labeller provisional; Cohen's κ is `[PENDING]` a second rater (Sec. VI; sheet in `docs/REALAPP_V2_V3_COMPARISON.md`). No precision number is quoted for the real-app extra findings. |

## What must land before submission (none may be cited as a result until done)

1. Independent re-run of the OWASP ZAP head-to-head on a clean checkout; record
   exact ZAP version and automation plan. (`[PENDING]`, Sec. V-N.)
2. Second independent labeller + Cohen's κ on the VAmPI/DVR extra findings,
   incl. the DVR D2 (`R13 PUT /profile`) credit decision. (`[PENDING]`, Sec. VI.)
3. Cluster-aware confidence intervals over the four study services.
   (`[PENDING]`, Sec. VI.)
4. Replace every `[PENDING]` marker; none may remain in the submitted version.
5. Tagged release with archival DOI; per-component AI-use attribution.
