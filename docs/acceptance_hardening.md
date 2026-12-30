# Acceptance-hardening plan + draft framing (IEEE Access)

Drafted 2026-12-30 in a side session. These are **draft sections to merge** into
`paper/cadvapt-authz.md`; nothing here was written into the project (the main
session owns those files).

The goal is not hype. It is to close the two gaps that separate "borderline" from
"solid accept," and to frame the claim so a reviewer cannot open an easy hole.

---

## 1. Scope the central claim precisely (fixes the biggest reviewer objection)

**Problem:** "broken access control" is a huge umbrella. If the paper claims it
broadly, a reviewer immediately finds a class the tool does not catch.

**Fix — state the claim at object level and mean it:**

> CAD-VAPT detects **object-level / horizontal broken access control** in REST
> APIs — BOLA / BOPLA (OWASP API1/API3:2023), i.e. CWE-639 and the object-level
> facets of CWE-862/863 — using an effect-confirmation oracle. It does **not**
> target function-level / vertical role escalation (a member performing an
> owner/admin-only action within a shared container); that is named as future
> work and is demonstrated, not claimed as covered.

This turns a gap into a boundary. Reviewers reward a tool that knows its edges.

## 2. Evidence that the boundary is honest (the 0.1.8 -> 0.1.9 result)

The second real-CVE pair (`praisonai-platform 0.1.8 -> 0.1.9`, CVE-2026-61442 /
-61440 / -62179, CWE-862/863) is a **role-based / vertical** class: a workspace
*member* performing owner-only mutations in a *shared* workspace. Reported two ways:

- The object-level v3 scan of 0.1.8 and 0.1.9 (expected: 0 R12 on both — the
  cross-workspace IDOR family was already fixed in 0.1.4), confirming the scanner
  does not false-positive on this later code.
- A direct role-escalation reproduction (member rewrites the owner's issue):
  present in 0.1.8, fixed in 0.1.9 — real, but a class the object-level probes do
  not target.

Paragraph for the paper:

> To test the boundary of the approach we also examined a second advisory
> generation (CVE-2026-61442 and siblings), which concern vertical role
> escalation rather than object references. Our object-level probes correctly
> report nothing on these endpoints in both the vulnerable and patched releases;
> the flaw is real (a member can rewrite an owner's resource in the vulnerable
> release and cannot in the patched one) but lies outside the object-reference
> model. This delimits the method: effect-confirmation on the access-control
> matrix captures horizontal and object-level violations, and function-level
> role policy requires a complementary role-aware oracle, which we leave to
> future work.

## 3. Gap A — real-world external app (external validity)

**Problem:** part of the corpus is constructed; a reviewer asks "are these real?"

**Fix:** add **VAmPI** (`third_party/vampi`), a public Flask API built explicitly
to evaluate API security tools, with an OWASP-API-Top-10 vulnerability set and a
`vulnerable=0/1` switch. Run v3 against both modes on loopback:

- vulnerable mode: scanner should flag VAmPI's documented BOLA (object access
  across users) with effect confirmation;
- secure mode: scanner should be clean.

This answers external validity directly: VAmPI is third-party, widely cited, and
was not built by us. (Setup in progress in this session.)

## 4. Gap B — head-to-head tool comparison (kills the strawman-baseline objection)

**Problem:** the only baseline so far is a naive status-code check; a reviewer can
dismiss it as a strawman.

**Fix:** run **OWASP ZAP** (the repo already has `configs/zap/a1-automation.yaml`)
against the same targets and report a precision/recall table:

| Tool | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|
| CAD-VAPT (v2, confirmed) | 162 | 8 | 0 | 95.3% | 100% |
| OWASP ZAP (active scan) | ... | ... | ... | ... | ... |
| Status-code baseline | 162 | 1723 | 30 | 7.1% | 81.5% |

ZAP is not installed in this environment and Docker is down, so this step needs
the tool stood up (native install or `docker run owasp/zap2docker`). Everything
else (targets, scope, ground truth) is ready to feed it.

## 5. Reviewer-objection -> response map (put a version of this in the rebuttal kit)

| Likely objection | Response already in the paper |
|---|---|
| "Corpus is synthetic." | VAmPI (third-party public) + two real CVEs on a real PyPI package with autonomous detection. |
| "Baseline is a strawman." | Head-to-head vs OWASP ZAP, same corpus, same ground truth. |
| "You only catch IDOR." | Scope stated at object level; vertical class shown and delimited (sec. 2). |
| "Status codes, not real impact." | Effect-confirmation oracle: every finding backed by observed cross-identity disclosure/state change. |
| "Not reproducible / cherry-picked." | Preregistration + no-regression gate + released rows and scripts. |
| "Overfit to one app." | Controlled corpus (N=477) + VAmPI + praisonai, three independent codebases. |

## 6. Then reshape for IEEE Access

- Abstract <= 250 words (current ~521): cut to problem, method (effect-confirmed
  matrix), headline numbers, real-CVE result, one-line scope.
- IEEE Access LaTeX template; move preregistration + no-regression to a Methods
  rigor subsection; VAmPI + ZAP into Evaluation; the two CVE pairs into a
  "real-world advisories" subsection with the scope-boundary paragraph.

## Honest bottom line

With sec. 1-4 done, this is a credible, well-scoped IEEE Access submission with
real-world validation and a fair baseline. It is still not a *guaranteed* accept
(nothing is), and it is not yet flagship-security-Q1 (that needs several real apps
and multiple competing tools). For the chosen venue, these changes move it from
"borderline" to "solid."
