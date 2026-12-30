"""Stable company API. Research runners stay in pipeline/."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from pipeline.app_model import parse_tree
from pipeline.change_extractor import extract, extract_from_directories, snapshot_dir, snapshot_git_files
from pipeline.select import _filter_app_files
from pipeline.selector import STRATEGIES, select
from pipeline.schemas import SCHEMA_VERSION, TestPlan
from pipeline.test_discovery import discover_property_tests, discover_property_tests_from_map

_ROOT = Path(__file__).resolve().parents[1]


def _normalize_strategy(strategy: str) -> str:
    s = strategy.lower().replace("-", "_")
    if s not in STRATEGIES:
        raise ValueError(f"unknown strategy {strategy!r}; expected one of {STRATEGIES}")
    return s


def select_from_dirs(
    parent_dir: Path,
    child_dir: Path,
    *,
    strategy: str = "cad_d",
    app_id: str | None = None,
) -> TestPlan:
    parent_dir = Path(parent_dir).resolve()
    child_dir = Path(child_dir).resolve()
    strategy = _normalize_strategy(strategy)
    changeset = extract_from_directories(parent_dir, child_dir)
    parent_files = snapshot_dir(parent_dir)
    child_files = snapshot_dir(child_dir)
    tests = discover_property_tests(child_dir) or discover_property_tests_from_map(child_files)
    aid = app_id or child_dir.name
    plan = select(
        strategy,
        changeset,
        child_model=parse_tree(child_files, app_id=aid),
        parent_model=parse_tree(parent_files, app_id=aid),
        child_files=child_files,
        property_tests=tests,
    )
    return plan.model_copy(update={"parent_ref": str(parent_dir), "child_ref": str(child_dir)})


def select_from_git(
    repo: Path,
    parent: str,
    child: str,
    *,
    strategy: str = "cad_d",
    app_root: Path | None = None,
) -> TestPlan:
    repo = Path(repo).resolve()
    strategy = _normalize_strategy(strategy)
    changeset = extract(repo, parent, child)
    parent_files = snapshot_git_files(repo, parent)
    child_files = snapshot_git_files(repo, child)
    app_root = (app_root or repo).resolve()
    try:
        prefix = str(app_root.relative_to(repo)).replace("\\", "/")
    except ValueError:
        prefix = ""
    if prefix not in {".", ""}:
        parent_files = _filter_app_files(parent_files, prefix)
        child_files = _filter_app_files(child_files, prefix)
    tests = discover_property_tests_from_map(child_files)
    if not tests:
        tests = discover_property_tests(app_root)
    aid = app_root.name
    plan = select(
        strategy,
        changeset,
        child_model=parse_tree(child_files, app_id=aid),
        parent_model=parse_tree(parent_files, app_id=aid),
        child_files=child_files,
        property_tests=tests,
    )
    return plan.model_copy(update={"parent_ref": parent, "child_ref": child})


def validate_testplan(payload: dict) -> TestPlan:
    plan = TestPlan.model_validate(payload)
    if plan.schema_version.split(".")[0] != SCHEMA_VERSION.split(".")[0]:
        raise ValueError(
            f"schema major mismatch: got {plan.schema_version}, expected {SCHEMA_VERSION}"
        )
    return plan


def load_schema() -> dict:
    try:
        from importlib.resources import files

        bundled = files("cad_vapt.data").joinpath("cad-vapt-testplan.v1.schema.json")
        return json.loads(bundled.read_text(encoding="utf-8"))
    except (OSError, ModuleNotFoundError, FileNotFoundError):
        path = _ROOT / "docs" / "schema" / "cad-vapt-testplan.v1.schema.json"
        return json.loads(path.read_text(encoding="utf-8"))


def retest_from_plan(
    plan: TestPlan,
    *,
    cwd: Path | None = None,
    repo: Path | None = None,
    out_dir: Path | None = None,
    base_url: str = "http://127.0.0.1:8000",
) -> dict:
    """Prompt/run local VAPT tools from a TestPlan. Loopback only; missing tools skip."""
    from pipeline.retest import retest_from_plan as _retest

    return _retest(
        plan,
        cwd=Path(cwd or "."),
        repo=repo,
        out_dir=out_dir,
        base_url=base_url,
    )


def run_selected(plan: TestPlan, cwd: Path | None = None, extra: list[str] | None = None) -> dict:
    """Run selected pytest files that exist under cwd. Non-Python tests are listed, not executed."""
    root = Path(cwd or ".").resolve()
    py_tests = [t for t in plan.property_tests if t.endswith(".py") and (root / t).is_file()]
    skipped = [t for t in plan.property_tests if t not in py_tests]
    if not py_tests:
        return {"ok": True, "ran": [], "skipped": skipped, "returncode": 0, "note": "no pytest files present"}
    cmd = [sys.executable, "-m", "pytest", "-q", *py_tests, *(extra or [])]
    proc = subprocess.run(cmd, cwd=root, capture_output=True, text=True)
    return {
        "ok": proc.returncode == 0,
        "ran": py_tests,
        "skipped": skipped,
        "returncode": proc.returncode,
        "stdout": proc.stdout[-8000:],
        "stderr": proc.stderr[-4000:],
    }
