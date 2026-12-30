"""Evaluate one version (patch or mutant) with every oracle; emit a JSON row.

Oracles compared:

* ``cadvapt``        our engine, single-version rules R1-R5 (confirmed cells only)
* ``cadvapt_noconf`` ablation: same matrix, but unconfirmed 2xx cells count too
* ``swap_status`` / ``swap_body``  token-swap baselines
* ``property``       the app's hand-written v0 ASVS property tests (pytest)

    python -m authz.evaluate --target configs/targets/a1.yaml --mutant app/main.py:85:RM_GUARD --out row.json
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from authz.target import Scope


def _noconf_flags(result: dict[str, Any]) -> list[str]:
    """Ablation: R1/R2/R3/R5-style rules on status alone (ALLOW? counts)."""
    import copy

    from authz.oracles import findings

    clone = copy.deepcopy(result)
    for c in clone["cells"]:
        if c["state"] == "ALLOW?":
            c["state"] = "ALLOW"
    return sorted({f"{f['op']}|{f['actor']}" for f in findings(clone)})


def run_property_tests(scope: Scope, tree: Path) -> dict[str, Any]:
    v0_tests = scope.app_dir / "tests"
    if (tree / "tests").exists():
        shutil.rmtree(tree / "tests")
    shutil.copytree(v0_tests, tree / "tests", ignore=shutil.ignore_patterns("__pycache__"))
    # Make the copy a real package, so an installed package named `tests` cannot shadow it.
    for package in (tree / "tests", tree / "tests" / "property"):
        (package / "__init__.py").touch()
    report = tree / "pytest-report.txt"
    # A private temp directory per version: a vulnerable version can write outside its upload root,
    # and a file left in the shared temp directory would fail the same test for every later version.
    private_tmp = tree / "tmp" / "run"
    private_tmp.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "TMP": str(private_tmp), "TEMP": str(private_tmp), "TMPDIR": str(private_tmp)}
    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "tests/property", "-q", "-p", "no:cacheprovider", "--tb=no", "-rf"],
        cwd=tree, env=env, capture_output=True, text=True, timeout=240,
    )
    report.write_text(proc.stdout, encoding="utf-8")
    failed = [line.split(" ", 1)[1].split(" - ")[0] for line in proc.stdout.splitlines() if line.startswith("FAILED ")]
    return {"returncode": proc.returncode, "failed": failed, "seconds": round(time.perf_counter() - t0, 2),
            "tail": proc.stdout.strip().splitlines()[-1:] if proc.stdout else []}


def evaluate(target: str, patch: str | None, mutant: str | None, skip_props: bool = False) -> dict[str, Any]:
    from authz.baselines import run_swap_inproc
    from authz.cli import materialize, scan_subprocess

    scope = Scope.load(target)
    row: dict[str, Any] = {"target": scope.name, "patch": patch, "mutant": mutant}
    try:
        tree = materialize(scope, patch, mutant)
    except Exception as exc:
        row["status"] = "apply_failed"
        row["error"] = str(exc)[:400]
        return row
    row["tree"] = str(tree)
    scan = scan_subprocess(target, app_dir=tree)
    if "error" in scan:
        row["status"] = "boot_failed"
        row["error"] = scan["error"][-600:]
        return row
    row["status"] = "ok"
    row["cadvapt"] = sorted({f"{f['op']}|{f['actor']}" for f in scan["findings"]})
    row["cadvapt_rules"] = sorted({f"{f['rule']}|{f['op']}|{f['actor']}" for f in scan["findings"]})
    row["cadvapt_noconf"] = _noconf_flags(scan)
    row["cells"] = scan["stats"]["cells"]
    row["requests"] = scan["stats"]["requests"]
    row["scan_seconds"] = scan["stats"]["seconds"]
    row["operations"] = [o["key"] for o in scan["operations"]]
    scan_path = tree.parent / "scan.json"
    scan_path.write_text(json.dumps(scan, default=str), encoding="utf-8")
    row["scan_path"] = str(scan_path)
    try:
        t0 = time.perf_counter()
        swap = run_swap_inproc(scope, tree)
        row.update(swap)
        row["swap_seconds"] = round(time.perf_counter() - t0, 2)
    except Exception as exc:
        row["swap_error"] = repr(exc)[:300]
    tproc = subprocess.run([sys.executable, "-m", "authz.truth", target, str(tree)], capture_output=True, text=True, timeout=300)
    try:
        row["truth"] = json.loads(tproc.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        row["truth_error"] = tproc.stderr[-400:]
    if not skip_props:
        row["property"] = run_property_tests(scope, tree)
    return row


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--patch")
    ap.add_argument("--mutant")
    ap.add_argument("--out", required=True)
    ap.add_argument("--skip-props", action="store_true")
    a = ap.parse_args(argv)
    row = evaluate(a.target, a.patch, a.mutant, a.skip_props)
    Path(a.out).write_text(json.dumps(row, indent=1, default=str), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
