# Express notes (CAD-VAPT demo)

Tiny Express app so the selector can list JS tests. `--run` does **not** execute Jest; those files are listed on the TestPlan only.

```powershell
cd D:\Leave\EL\VAPT
pip install -e .
cad-vapt --strategy cad_d --parent-dir examples/express-notes --child-dir examples/express-notes --out plan.json
```

Omitting `--strategy` also uses `cad_d`. Open `plan.json` and look at `property_tests` (`authz.test.js`) and `routes`.
