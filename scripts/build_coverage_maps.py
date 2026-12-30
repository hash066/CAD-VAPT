"""Build per-test-file coverage.py JSON (contexts) for the real B5 baseline. Run with the venv that has coverage:
  .venv-b5/Scripts/python.exe scripts/build_coverage_maps.py a1 a2 a3
Writes data/coverage_maps/<app>.json (coverage.py JSON with --show-contexts) from a temp copy of each app's v0.
"""
import os, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from pipeline.experiment import copy_app_tree  # noqa: E402

APPS = {"a1": "apps/a1-notes-api", "a2": "apps/a2-tasks-api", "a3": "apps/a3-docs-api", "a4": "apps/a4-heldout-api"}

for app_id in sys.argv[1:]:
    work = Path(tempfile.mkdtemp(prefix=f"cov-{app_id}-"))
    try:
        d = work / "app"
        copy_app_tree(ROOT / APPS[app_id], d)
        t = d / "tests"
        if not (t / "__init__.py").exists():
            (t / "__init__.py").write_text("")
        env = {**os.environ, "PYTHONPATH": str(d)}
        for k in ("A1_BASE_URL", "A2_BASE_URL", "A3_BASE_URL", "A4_BASE_URL"):
            env.pop(k, None)
        files = sorted(p.relative_to(d).as_posix() for p in (d / "tests" / "property").glob("test_*.py"))
        for f in files:
            r = subprocess.run([sys.executable, "-m", "coverage", "run", "-a", f"--context={f}", "--source=app", "-m", "pytest", f, "-q", "-p", "no:cacheprovider"], cwd=d, env=env, capture_output=True, text=True)
            print(app_id, f, "exit", r.returncode)
        out = ROOT / "data" / "coverage_maps" / f"{app_id}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        r = subprocess.run([sys.executable, "-m", "coverage", "json", "--show-contexts", "-o", str(out)], cwd=d, env=env, capture_output=True, text=True)
        print(app_id, "json", r.returncode, r.stderr[-200:], out)
    finally:
        shutil.rmtree(work, ignore_errors=True)
