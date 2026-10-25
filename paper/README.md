# Paper pack (what you can submit today)

| File | Role |
|------|------|
| `manuscript.md` | IEEE Access–style draft. **Exploratory.** Does not claim H1–H5 confirmed. |
| `SUBMISSION.md` | Venue, word count, what humans must still sign |
| `../docs/preregistration.md` | Locked protocol |
| `../docs/literature-matrix.md` | Related work with [PR]/[PP]/[GL] labels |
| `../docs/ethics-scope.md` | Scope for ethics appendix |
| `../labeling/rubric.md` | Ground-truth protocol (humans, not ECC) |
| `../docs/WHAT_IS_REAL.md` | What was actually executed |

**Do not** paste `data/runs` skip JSON as “clean scans.” **Do not** report κ=1.00 as human agreement. **Do not** report 90% recall.

To refresh tables from local CSVs (gitignored):

```powershell
$env:PYTHONPATH = "D:\Leave\EL\VAPT"
python -m pipeline.metrics --out paper/metrics_from_csv.md
```
