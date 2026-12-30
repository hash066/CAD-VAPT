# Paper

**The paper is `cadvapt-authz`** — one manuscript in three formats, same content:

| File | What it is | Use |
|------|------------|-----|
| **`cadvapt-authz.tex`** | **IEEE Access (IEEEtran) LaTeX** | **Compile on Overleaf → the PDF you submit.** |
| `cadvapt-authz.md` | Markdown source (the editable master) | Edit here; the `.tex`/`.html` are generated from it. |
| `cadvapt-authz.html` | Print-ready HTML | Open in a browser → Print → Save as PDF (quick preview). |
| `refs_verified.md` | Per-reference verification log | Cited by the paper (Related work). |

## Build the `.tex` / `.html` from the `.md`

```powershell
python scripts/build_paper_tex.py    # -> paper/cadvapt-authz.tex
python scripts/build_paper_html.py   # -> paper/cadvapt-authz.html
```

## Compile the PDF (no local LaTeX needed)

1. overleaf.com → **New Project → Blank Project**
2. Paste `cadvapt-authz.tex` (or upload it); it compiles automatically (`IEEEtran` is built in).
3. **Download → PDF.**

Fill in the **institution name** and **author e-mails** in the author block, and
strip the `[PENDING]` notes, before the real journal submission.

## Supporting material (not the paper)

- Preregistrations: `../docs/PREREG_EXTENSIONS.md`, `../docs/PREREG_REALCVE.md`
- Reviewer-rebuttal map: `../docs/REBUTTAL_KIT.md`
- Engine v2-vs-v3 real-app comparison + triage sheet: `../docs/REALAPP_V2_V3_COMPARISON.md`

## `archive/`

Earlier drafts and alternative write-ups (`manuscript.md`, `paper_v2.md`,
`paper_v3.*`, `conference_paper.md`, `secute2027_tool_paper.md`, …). Kept for
history; **not** the current paper.
