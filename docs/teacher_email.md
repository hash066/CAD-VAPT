# Draft email to your teacher (edit names, then send)

**Subject:** VAPT elective: change-aware security regression testing, draft paper and results for your review

Dear Professor [name],

I have a working project and a draft paper ready for your review. In one line: it selects which security tests to re-run after a code change, and it uses a vulnerability-assessment technique (access-control matrix testing) to check those changes on our own test applications.

**What was built and measured** (six small FastAPI applications; all run locally, no external scanning):
- A fault benchmark (including a set written by a classmate outside the project; the classmate states they did not open the tools' folders): 50 faults we wrote on four apps, plus 60 faults and 18 harmless edits written blind by a separate AI agent on six apps (two of the six apps were also written by a blind agent).
- Three detectors compared on the 60 independent faults: the apps' own tests catch 36, an access-control probe (a vulnerability-assessment technique: object-id enumeration, function-level authorization, mass assignment, tenant leakage, cache headers, upload filenames) catches 32, a static source-code audit catches 19, and the three together catch 43 (about 72 percent). The probe caught all 50 of our own faults, but that result is in-sample and does not generalise: on the multi-tenant helpdesk app it catches 1 of 10.
- A negative result on test selection: selecting only tests that witnessed an access denial (our idea, DWS) lowered cost but missed 2 of 36 detectable independent faults. The repaired version catches all 36 but costs the same as line-level trace selection, so the saving was the unsound part.
- A change-aware probe that runs 55 to 79 percent fewer requests but missed 2 of 50 of our own faults.
- A pentest report generator and engagement template (scope, rules of engagement, severity rubric) tied to the course's Unit III.

**Where I believe it stands, honestly:**
- It is ready to submit to a workshop or empirical-paper track (for example SECUTE 2027 at ICST; I read its deadline as 1 February 2027 and will re-check it). I am not claiming it is ready for a journal.
- A prior-art search and an independent critical review both say the evidence is not yet enough for a Q2 journal. Remaining gaps: most faults were written by AI agents of the same model family as the tools (one set of 36 by a classmate), the applications are small, and we have no real open-source application or comparison with pytest-testmon yet.
- Scanners such as ZAP, Semgrep and nmap are wired in but were not run (not installed), so no findings from them are claimed.
- An AI assistant (Claude) helped with code, analysis and drafting; this is stated in the paper.

**Attached / available:** draft paper (paper/paper_v3.md), results page (docs/teacher_results.html), technique list (docs/VAPT_TECHNIQUES.md), critical review (docs/critical_review.md).

**What I would like your guidance on:** (1) which venue tier you advise; (2) whether I should add one or two real open-source applications before submitting; (3) author order and affiliation lines.

Thank you,
[Your name]
