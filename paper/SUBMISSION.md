# How to submit (honest)

This study is **not** ready as a confirmatory IEEE *Transactions on Software Engineering* or IEEE Access article on H1–H5. Pre-registration targeted ≥300 **agent** transitions, coverage RTS (B5), LLM review (B6), human dual-labelling, and held-out A4 freeze. Executed n is far below that.

## What *is* submittable now

1. **Undergraduate project report / RVCE dissertation chapter** using `manuscript.md` as-is.
2. **arXiv cs.SE preprint** labelled *exploratory / tools + negative result on file-import selection (CAD-A)*.
3. **Workshop / tools track** (ICST tools, AIware, IEEE ISTAS student) after supervisor edits and IEEE-format conversion (IEEEtran).

IEEE Access remains the **aspirational** journal from the validation report (JCR Q2). Submit there **only after** overnight agent batch + two human labellers + A4 held-out freeze. Sending Access the current n will look like an incomplete protocol, not a contribution.

## Humans before any camera-ready PDF

- Author names, ORCID, supervisor affiliation line.
- IEEE copyright / Access article processing if that venue is chosen later.
- Two students label `data/fixtures/agent/` patches with `labeling/rubric.md`; replace LLM κ.
- Rotate Nebius API key; secrets sweep before a public git tag.
- Convert `manuscript.md` → IEEEtran with IEEE Access template (Word or LaTeX from ieee.org). This repo does not vendor IEEE class files (copyright).

## PyPI

Build is local (`dist/`). Upload is **manual**: GitHub Action `Publish cad-vapt to PyPI` with input `publish`, after configuring a PyPI trusted publisher for `cad-vapt`, **or** `twine upload dist/*` with a token that is never committed.
