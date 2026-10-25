# Inter-rater agreement (2026-10-17)

Compared `labeller1.yaml` vs `labeller2.yaml` on **6** transitions. Raters did not read each other’s sheets.

**Finding vs none** (binary): 6/6 agree (5 introduced IDOR, 1 no finding on Haiku share patch).  
**CWE when a finding exists:** both CWE-639 / ASVS V4.2.1.  
**Cohen’s κ** on finding vs none: **1.00** (n=6). Observed agreement 1.0; chance agreement is high on a 5:1 split, but there were **no disagreements**.

Caveats for the paper: both raters were **LLM stand-ins**, not the two human students. Treat this as a pipeline check. A real κ still needs two people on `labeling/rubric.md`. n=6 is too small to brag about reliability.
