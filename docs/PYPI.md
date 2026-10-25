# cad-vapt

Change-aware **security test selection**. On a parent→child revision (pull request, deploy, or coding-agent patch) it writes a versioned **TestPlan** JSON: which of *your* tests and routes to run. It does not pentest hosts and does not replace ZAP or Semgrep.

```bash
pip install cad-vapt
cad-vapt --strategy cad_d --parent "$BASE_SHA" --child "$HEAD_SHA" --repo . --app-root . --validate --out cad-vapt-testplan.json
```

```python
from cad_vapt import select_from_git, run_selected
plan = select_from_git(".", parent, child, strategy="cad_d")
run_selected(plan)
```

Schema `1.0.0` ships in the wheel. GitHub composite action lives in the source repository. Authorized testing only on applications you own.
