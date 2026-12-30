# CAD-VAPT local dashboard

Browser UI for the same TestPlan engine as the CLI. Local filesystem and git SHAs only.

```powershell
cd D:\Leave\EL\VAPT
pip install -r dashboard/requirements.txt
pip install -e .
$env:PYTHONPATH = "D:\Leave\EL\VAPT"
uvicorn dashboard.app:app --port 8765
```

Open http://127.0.0.1:8765. Smoke: leave **parent dir** and **child dir** as `apps/a1-notes-api`, click **Select tests**. You should see `property_tests` and `routes` matching:

```powershell
python -m cad_vapt --parent-dir apps/a1-notes-api --child-dir apps/a1-notes-api --out plan.json
```

There is no attack-URL field. Saved plans under `dashboard/data/` are gitignored.

**Open tool terminals** (after Select) launches one console per VAPT tool, a desktop popup, and fills **Last retest**. That card also polls `/api/retest-log` so a watcher or MCP visual retest shows up while the dashboard stays open.
