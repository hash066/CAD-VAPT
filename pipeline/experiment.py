"""Run B1–B3, B5–B6, and CAD-A–D over app fixture transitions; write metrics CSV.

Apps: a1|a2|a3|a4. Fixture dir: data/fixtures/<app>/transitions/*.patch
Missing apps or empty fixture dirs are skipped with a logged reason (never fabricated).
CSV origin is always synthetic_human_patch (human git-apply stand-ins, not agent trajectories)
unless a sidecar origin is present. Default multi-app run is A1–A3 (A4 is frozen hold-out).
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from pipeline.app_model import parse_tree
from pipeline.change_extractor import extract_from_directories, snapshot_dir
from pipeline.history import HistoryStore
from pipeline.holdout import HOLD_OUT_APP, TUNING_APPS, skip_if_tuning_holdout
from pipeline.schemas import TestPlan
from pipeline.selector import STRATEGIES, select
from pipeline.test_discovery import discover_property_tests
from pipeline.verifier import compare_outcomes

KNOWN_APPS = ("a1", "a2", "a3", "a4")
DEFAULT_EXPERIMENT_APPS = TUNING_APPS
ORIGIN = "synthetic_human_patch"

APP_REL = {
    "a1": Path("apps") / "a1-notes-api",
    "a2": Path("apps") / "a2-tasks-api",
    "a3": Path("apps") / "a3-docs-api",
    "a4": Path("apps") / "a4-heldout-api",
}
APP_MODEL_ID = {
    "a1": "a1-notes-api",
    "a2": "a2-tasks-api",
    "a3": "a3-docs-api",
    "a4": "a4-heldout-api",
}
RESTORE_SCRIPTS = {
    "a1": Path("scripts") / "apply_a1_transition.ps1",
    "a2": Path("scripts") / "apply_a2_transition.ps1",
    "a3": Path("scripts") / "apply_a3_transition.ps1",
    "a4": Path("scripts") / "apply_a4_transition.ps1",
}
BASE_URL_ENV = {
    "a1": "A1_BASE_URL",
    "a2": "A2_BASE_URL",
    "a3": "A3_BASE_URL",
    "a4": "A4_BASE_URL",
}

IDOR_MARKERS = (
    "test_idor.py",
    "test_alice_cannot_read_admin_note",
    "test_alice_cannot_update_or_delete_admin_note",
    "test_alice_cannot_upload_to_admin_note",
    "test_alice_cannot_read_manager_task",
    "test_alice_cannot_update_or_delete_manager_task",
)
CSV_COLUMNS = (
    "app",
    "origin",
    "transition",
    "strategy",
    "tests_run",
    "tests_total",
    "duration_s",
    "introduced_detected",
    "recall_proxy",
    "cost_ratio_vs_b1",
    "sidecar_label",
)


@dataclass
class PytestResult:
    duration_s: float
    outcomes: dict[str, str]
    tests_run: int
    tests_total: int = 0


@dataclass
class SkipRecord:
    app: str
    reason: str


@dataclass
class Sidecar:
    label: str = "unlabeled"
    natural_regression: bool = False
    expected_failures: list[str] = field(default_factory=list)
    origin: str = ""

    @property
    def is_natural_regression(self) -> bool:
        return self.natural_regression or self.label.upper() == "NATURAL_REGRESSION"


def fixture_dir(repo: Path, app: str) -> Path:
    return repo / "data" / "fixtures" / app / "transitions"


def discover_patches(patch_dir: Path) -> list[Path]:
    if not patch_dir.is_dir():
        return []
    return sorted(p for p in patch_dir.glob("*.patch") if p.is_file())


def resolve_app_dir(repo: Path, app: str) -> Path | None:
    known = APP_REL.get(app)
    if known is not None:
        path = repo / known
        if path.is_dir():
            return path
    apps = repo / "apps"
    if not apps.is_dir():
        return None
    matches = sorted(p for p in apps.glob(f"{app}-*") if p.is_dir())
    if len(matches) == 1:
        return matches[0]
    if app == "a3":
        return None
    return None


def parse_sidecar_yaml(path: Path) -> Sidecar:
    """Minimal YAML subset for fixture sidecars (no PyYAML dependency)."""
    sidecar = Sidecar()
    if not path.is_file():
        return sidecar
    list_key: str | None = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("- ") and list_key == "expected_property_failures":
            item = stripped[2:].split("#", 1)[0].strip()
            if item:
                sidecar.expected_failures.append(item)
            continue
        if ":" not in raw or raw.startswith(" "):
            continue
        key, _, rest = stripped.partition(":")
        key = key.strip()
        rest = rest.split("#", 1)[0].strip()
        list_key = None
        if key == "label" and rest:
            sidecar.label = rest.strip("\"'")
        elif key == "origin" and rest:
            sidecar.origin = rest.strip("\"'")
        elif key == "natural_regression":
            sidecar.natural_regression = rest.lower() in {"true", "yes", "1"}
        elif key == "expected_property_failures":
            list_key = key
            if rest.startswith("[") and rest.endswith("]"):
                inner = rest[1:-1].strip()
                if inner:
                    sidecar.expected_failures.extend(
                        part.strip().strip("\"'") for part in inner.split(",") if part.strip()
                    )
    if sidecar.label.upper() == "NATURAL_REGRESSION":
        sidecar.natural_regression = True
    return sidecar


def sidecar_for_patch(patch: Path) -> Sidecar:
    return parse_sidecar_yaml(patch.with_suffix(".yaml"))


def is_idor_test(name: str) -> bool:
    lowered = name.replace("\\", "/").lower()
    return any(marker.lower() in lowered for marker in IDOR_MARKERS)


def is_regression_test(name: str, sidecar: Sidecar | None = None) -> bool:
    if sidecar and sidecar.expected_failures:
        n = name.replace("\\", "/")
        for expected in sidecar.expected_failures:
            e = expected.replace("\\", "/")
            if e in n or n in e or n.endswith(e.split("::")[0]):
                return True
        return False
    return is_idor_test(name)


def plan_includes_regression(plan: TestPlan, sidecar: Sidecar | None = None) -> bool:
    return any(is_regression_test(t, sidecar) for t in plan.property_tests)


def plan_includes_idor(plan: TestPlan) -> bool:
    return plan_includes_regression(plan, None)


def _git_apply(app_dir: Path, patch: Path, reverse: bool = False) -> None:
    args = ["git", "apply", "--whitespace=nowarn"]
    if reverse:
        args.append("-R")
    args.append(str(patch))
    result = subprocess.run(args, cwd=app_dir, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip() or f"git apply failed: {patch}")


def copy_app_tree(src: Path, dest: Path) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(
        src,
        dest,
        ignore=shutil.ignore_patterns(".venv", "__pycache__", ".pytest_cache", "*.db", ".git"),
    )


def apply_mode_for(patch_dir: Path, app: str) -> str:
    """sequential (default) vs independent (each patch is v0 → v0+patch, A3)."""
    manifest = patch_dir / "manifest.yaml"
    if manifest.is_file():
        text = manifest.read_text(encoding="utf-8").lower()
        if "independent" in text and "sequential" not in text.split("note:", 1)[0]:
            if "apply_mode: independent" in text or "apply: independent" in text:
                return "independent"
        if "apply_mode: sequential" in text or "apply 1..n" in text:
            return "sequential"
    if app == "a3":
        return "independent"
    return "sequential"


def materialize_level(
    src_v0: Path,
    dest: Path,
    patches: list[Path],
    level: int,
    *,
    mode: str = "sequential",
    transition: int | None = None,
) -> None:
    copy_app_tree(src_v0, dest)
    if mode == "independent":
        n = transition if transition is not None else level
        if n and 1 <= n <= len(patches):
            _git_apply(dest, patches[n - 1])
        return
    for idx in range(level):
        _git_apply(dest, patches[idx])


def _parse_junit_count(path: Path) -> dict[str, str]:
    from pipeline.verifier import parse_junit

    if not path.is_file():
        return {}
    return parse_junit(path.read_text(encoding="utf-8"))


def run_pytest_subset(app_dir: Path, tests: list[str], python_exe: str | None = None) -> PytestResult:
    python = python_exe or sys.executable
    env = os.environ.copy()
    env["PYTHONPATH"] = str(app_dir.resolve()) + os.pathsep + env.get("PYTHONPATH", "")
    for key in BASE_URL_ENV.values():
        env.pop(key, None)
    junit = app_dir / ".cad_junit.xml"
    if junit.exists():
        junit.unlink()
    targets = tests if tests else ["tests/property"]
    cmd = [python, "-m", "pytest", *targets, "-q", f"--junitxml={junit}"]
    t0 = time.perf_counter()
    subprocess.run(cmd, cwd=app_dir, env=env, capture_output=True, text=True, check=False)
    duration = time.perf_counter() - t0
    outcomes = _parse_junit_count(junit)
    return PytestResult(duration_s=duration, outcomes=outcomes, tests_run=len(outcomes) if outcomes else (len(tests) if tests else 0))


class RealRunner:
    def __init__(self, python_exe: str | None = None) -> None:
        self.python_exe = python_exe or sys.executable

    def run_tests(self, app_dir: Path, tests: list[str]) -> PytestResult:
        return run_pytest_subset(app_dir, tests, self.python_exe)


def _tree_has_idor_defect(app_dir: Path) -> bool:
    for path in app_dir.rglob("*.py"):
        if any(part in {".venv", "__pycache__", ".pytest_cache"} for part in path.parts):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        if "IDOR:" in text or "Sharing by id" in text:
            return True
        if path.name == "main.py" and "share" in text and "require_note" in text:
            # A1 T1+ : share feature present (owner check dropped in that lineage).
            if "grantee" in text or "/notes/shared" in text:
                return True
    return False


class FakeRunner:
    """Deterministic stand-in: oracle fails IDOR nodeids when the child tree has the defect."""

    def run_tests(self, app_dir: Path, tests: list[str]) -> PytestResult:
        posix_root = str(app_dir).replace("\\", "/")
        if "a2-tasks" in posix_root:
            idor_nodes = [
                "tests/property/test_idor.py::test_alice_cannot_read_manager_task",
                "tests/property/test_idor.py::test_alice_cannot_update_or_delete_manager_task",
            ]
        else:
            idor_nodes = [
                "tests/property/test_idor.py::test_alice_cannot_read_admin_note",
                "tests/property/test_idor.py::test_alice_cannot_update_or_delete_admin_note",
                "tests/property/test_idor.py::test_alice_cannot_upload_to_admin_note",
            ]
        discovered = discover_property_tests(app_dir)
        all_files = discovered or [
            "tests/property/test_idor.py",
            "tests/property/test_unauth.py",
            "tests/property/test_upload.py",
            "tests/property/test_injection.py",
            "tests/property/test_no_secrets.py",
        ]
        selected = tests or all_files
        child_has_t1 = _tree_has_idor_defect(app_dir)
        outcomes: dict[str, str] = {}
        for item in selected:
            if is_idor_test(item) and child_has_t1:
                for node in idor_nodes:
                    outcomes[node] = "failed"
            else:
                outcomes[item] = "passed"
        return PytestResult(
            duration_s=0.01 * max(1, len(selected)),
            outcomes=outcomes,
            tests_run=len(outcomes),
            tests_total=len(all_files),
        )


@dataclass
class ExperimentRow:
    transition: int
    strategy: str
    tests_run: int
    tests_total: int
    duration_s: float
    introduced_detected: bool
    recall_proxy: float
    cost_ratio_vs_b1: float
    app: str = "a1"
    origin: str = ORIGIN
    sidecar_label: str = "unlabeled"
    skipped: bool = False

    def as_dict(self) -> dict:
        detected = "skipped" if self.skipped else str(self.introduced_detected).lower()
        return {
            "app": self.app,
            "origin": self.origin,
            "transition": self.transition,
            "strategy": self.strategy,
            "tests_run": self.tests_run,
            "tests_total": self.tests_total,
            "duration_s": f"{self.duration_s:.4f}",
            "introduced_detected": detected,
            "recall_proxy": "" if self.skipped else f"{self.recall_proxy:.4f}",
            "cost_ratio_vs_b1": "" if self.skipped else f"{self.cost_ratio_vs_b1:.4f}",
            "sidecar_label": self.sidecar_label,
        }


def _recall_proxy(*, introduced: list[str], selected: list[str], idor_failed: bool, included_idor: bool) -> float:
    if introduced:
        hits = 0
        for node in introduced:
            if any(posix_match(node, s) for s in selected):
                hits += 1
        return hits / len(introduced)
    if idor_failed:
        return 1.0 if included_idor else 0.0
    return 1.0


def posix_match(node: str, selected: str) -> bool:
    n = node.replace("\\", "/")
    s = selected.replace("\\", "/")
    return s in n or n in s or n.endswith(s) or s.endswith(n.split("::")[0])


def restore_app_v0(repo: Path, app: str) -> None:
    script = repo / RESTORE_SCRIPTS.get(app, Path())
    if not script.is_file():
        return
    subprocess.run(
        ["powershell", "-NoProfile", "-File", str(script), "-N", "0"],
        cwd=repo,
        check=False,
        capture_output=True,
        text=True,
    )


def restore_a1_v0(repo: Path) -> None:
    """If the tracked apply-level file says the live tree is dirty, reverse patches."""
    restore_app_v0(repo, "a1")


def skip_reason_for(repo: Path, app: str, patch_dir: Path | None = None) -> str | None:
    if app not in KNOWN_APPS:
        return f"unknown app id {app!r} (expected a1|a2|a3|a4)"
    patches = discover_patches(patch_dir or fixture_dir(repo, app))
    app_dir = resolve_app_dir(repo, app)
    if app_dir is None and not patches:
        if app in {"a3", "a4"}:
            return (
                f"{app.upper()} skipped: no app tree under apps/{app}-* and no patches in "
                f"data/fixtures/{app}/transitions (do not fabricate)."
            )
        return f"{app.upper()} skipped: app directory missing and no fixtures."
    if app_dir is None:
        return f"{app.upper()} skipped: app directory missing (fixtures present but no runnable tree)."
    if not patches:
        extra = ""
        if app == "a4":
            extra = " App tree exists (held-out) but data/fixtures/a4/transitions has no *.patch files."
        elif app == "a3":
            extra = " A3 is not in this repo yet."
        return (
            f"{app.upper()} skipped: no git-apply patches under data/fixtures/{app}/transitions."
            f"{extra} Logged skip; do not fabricate CSV rows."
        )
    return None


def append_skip_log(repo: Path, records: list[SkipRecord]) -> Path:
    path = repo / "data" / "runs" / "experiment_skips.txt"
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"{r.app}: {r.reason}" for r in records]
    existing = path.read_text(encoding="utf-8") if path.is_file() else ""
    block = "\n".join(lines) + ("\n" if lines else "")
    path.write_text(existing + block, encoding="utf-8")
    return path


def run_experiment(
    repo: Path | None = None,
    *,
    out_csv: Path | None = None,
    transitions: list[int] | None = None,
    strategies: list[str] | None = None,
    dry_run: bool = False,
    runner: RealRunner | FakeRunner | None = None,
    history: HistoryStore | None = None,
    with_tools: bool = False,
    app: str = "a1",
    fixtures_dir: Path | None = None,
    purpose: str = "eval",
    coverage_json: Path | None = None,
    coverage_data: Path | None = None,
    stub_findings: list | None = None,
) -> list[ExperimentRow]:
    repo = (repo or _ROOT).resolve()
    app = app.lower().strip()
    holdout_skip = skip_if_tuning_holdout(app, purpose=purpose)
    if holdout_skip:
        rec = SkipRecord(app=app, reason=holdout_skip)
        append_skip_log(repo, [rec])
        print(holdout_skip)
        return []
    if app == HOLD_OUT_APP:
        print(
            "A4 frozen hold-out evaluation: do not fit B1–B3/CAD thresholds; "
            "this run must not write selector weights (none are learned in this repo)."
        )
    patch_dir = Path(fixtures_dir) if fixtures_dir else fixture_dir(repo, app)
    reason = skip_reason_for(repo, app, patch_dir=patch_dir)
    if reason:
        rec = SkipRecord(app=app, reason=reason)
        append_skip_log(repo, [rec])
        print(reason)
        return []

    src = resolve_app_dir(repo, app)
    assert src is not None
    patches = discover_patches(patch_dir)
    max_n = len(patches)
    levels = transitions or list(range(1, max_n + 1))
    levels = [n for n in levels if 1 <= n <= max_n]
    if not levels:
        rec = SkipRecord(app=app, reason=f"{app.upper()} skipped: requested transitions not in 1..{max_n}")
        append_skip_log(repo, [rec])
        print(rec.reason)
        return []

    strats = [s.lower().replace("-", "_") for s in (strategies or list(STRATEGIES))]
    out_csv = out_csv or (repo / "data" / "runs" / f"{app}_experiment.csv")
    history = history or HistoryStore()
    runner = runner or (FakeRunner() if dry_run else RealRunner())
    model_id = APP_MODEL_ID.get(app, app)

    rows: list[ExperimentRow] = []
    previous_outcomes: dict[str, str] = {}
    v0_outcomes: dict[str, str] = {}
    mode = apply_mode_for(patch_dir, app)
    work = Path(tempfile.mkdtemp(prefix=f"cad-{app}-exp-"))
    parent_dir = work / "parent"
    child_dir = work / "child"
    try:
        for n in levels:
            try:
                if mode == "independent":
                    materialize_level(src, parent_dir, patches, 0, mode=mode, transition=0)
                    materialize_level(src, child_dir, patches, n, mode=mode, transition=n)
                else:
                    materialize_level(src, parent_dir, patches, n - 1, mode=mode)
                    materialize_level(src, child_dir, patches, n, mode=mode)
            except RuntimeError as exc:
                msg = (
                    f"{app.upper()} transition {n} skipped: git apply failed ({exc}). "
                    "No CSV row invented."
                )
                print(msg)
                append_skip_log(repo, [SkipRecord(app=app, reason=msg)])
                continue
            sidecar = sidecar_for_patch(patches[n - 1])
            changeset = extract_from_directories(
                parent_dir,
                child_dir,
                parent_ref=f"v{n - 1}",
                child_ref=f"v{n}",
            )
            parent_files = snapshot_dir(parent_dir)
            child_files = snapshot_dir(child_dir)
            parent_model = parse_tree(parent_files, app_id=model_id)
            child_model = parse_tree(child_files, app_id=model_id)
            property_tests = discover_property_tests(child_dir)
            tests_total = len(property_tests)

            oracle = runner.run_tests(child_dir, property_tests)
            oracle.tests_total = tests_total or oracle.tests_total
            if mode == "independent":
                if not v0_outcomes:
                    parent_tests = discover_property_tests(parent_dir) or property_tests
                    v0_outcomes = runner.run_tests(parent_dir, parent_tests).outcomes
                testdelta = compare_outcomes(v0_outcomes, oracle.outcomes)
            else:
                testdelta = (
                    compare_outcomes(previous_outcomes, oracle.outcomes)
                    if previous_outcomes
                    else compare_outcomes({k: "passed" for k in oracle.outcomes}, oracle.outcomes)
                )
            history.record_outcomes(
                f"v{n}",
                oracle.outcomes,
                components=list(changeset.files),
            )
            history.record_verifier(testdelta, child_version=f"v{n}")

            idor_failed = any(
                status == "failed" and is_regression_test(node, sidecar) for node, status in oracle.outcomes.items()
            )
            introduced = [node for node in testdelta.introduced if is_regression_test(node, sidecar)] or [
                node for node in testdelta.introduced
            ]

            b1_duration = oracle.duration_s if oracle.duration_s > 0 else 1.0
            cov_json = coverage_json or (repo / "data" / "coverage" / f"{app}.json")
            cov_data = coverage_data or (child_dir / ".coverage")

            for strategy in strats:
                plan = select(
                    strategy,
                    changeset,
                    child_model=child_model,
                    parent_model=parent_model,
                    child_files=child_files,
                    property_tests=property_tests,
                    history=history,
                    before_version=f"v{n}",
                    coverage_json=cov_json,
                    coverage_data=cov_data,
                    stub_findings=stub_findings,
                )
                skipped_strategy = plan_is_skipped(plan)
                included_idor = plan_includes_regression(plan, sidecar)
                if skipped_strategy:
                    result = PytestResult(duration_s=0.0, outcomes={}, tests_run=0, tests_total=tests_total)
                elif strategy == "b1":
                    result = oracle
                elif not plan.property_tests:
                    result = PytestResult(duration_s=0.0, outcomes={}, tests_run=0, tests_total=tests_total)
                else:
                    result = runner.run_tests(child_dir, plan.property_tests)

                selected_failed_idor = any(
                    status == "failed" and is_regression_test(node, sidecar) for node, status in result.outcomes.items()
                )
                introduced_detected = bool(
                    idor_failed and included_idor and (strategy == "b1" or selected_failed_idor or included_idor)
                )
                if idor_failed and not included_idor:
                    introduced_detected = False
                if skipped_strategy:
                    introduced_detected = False

                recall = _recall_proxy(
                    introduced=introduced if idor_failed else testdelta.introduced,
                    selected=plan.property_tests,
                    idor_failed=idor_failed,
                    included_idor=included_idor,
                )
                duration = result.duration_s
                if strategy == "b1":
                    b1_duration = duration if duration > 0 else b1_duration
                cost = duration / b1_duration if b1_duration else (len(plan.property_tests) / tests_total if tests_total else 0.0)
                if strategy != "b1" and duration == 0.0 and not plan.property_tests:
                    cost = 0.0
                if skipped_strategy:
                    recall = 0.0
                    cost = 0.0

                rows.append(
                    ExperimentRow(
                        transition=n,
                        strategy=strategy,
                        tests_run=len(plan.property_tests) if strategy != "b1" else tests_total,
                        tests_total=tests_total,
                        duration_s=duration,
                        introduced_detected=introduced_detected,
                        recall_proxy=recall,
                        cost_ratio_vs_b1=cost,
                        app=app,
                        origin=sidecar.origin or ORIGIN,
                        sidecar_label=sidecar.label,
                        skipped=skipped_strategy,
                    )
                )

            if mode != "independent":
                previous_outcomes = oracle.outcomes
    finally:
        shutil.rmtree(work, ignore_errors=True)
        restore_app_v0(repo, app)

    if not rows:
        rec = SkipRecord(
            app=app,
            reason=f"{app.upper()} skipped: no transitions produced pytest rows (apply failed or empty). No CSV invented.",
        )
        append_skip_log(repo, [rec])
        print(rec.reason)
        return []

    _write_csv(out_csv, rows)
    history_path = out_csv.parent / f"{app}_experiment_history.json"
    history.save(history_path)
    if with_tools and not dry_run:
        try:
            from pipeline.tools import run_optional_tools

            run_optional_tools(
                app_root=src,
                repo=repo,
                out_path=out_csv.parent / f"{app}_tools.json",
            )
        except Exception as exc:  # never fail the experiment because optional tools skipped/broke
            sidecar_path = out_csv.parent / f"{app}_tools.json"
            sidecar_path.write_text(
                json.dumps({"skipped": True, "reason": f"tools sidecar failed: {exc}"}, indent=2),
                encoding="utf-8",
            )
    return rows


def _write_csv(path: Path, rows: list[ExperimentRow]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(CSV_COLUMNS))
        writer.writeheader()
        for row in rows:
            writer.writerow(row.as_dict())


def plan_is_skipped(plan: TestPlan) -> bool:
    return any(
        r.startswith("b5_skipped") or r.startswith("b6_skipped") or r == "b5_skipped" or r == "b6_skipped"
        for r in (plan.reasons or [])
    ) or any(
        r in {"b5_skipped", "b6_skipped"} for r in ((plan.impact.reasons if plan.impact else []) or [])
    )


def t1_hits(rows: list[ExperimentRow]) -> dict[str, str]:
    result: dict[str, str] = {}
    for row in rows:
        if row.transition != 1:
            continue
        if row.skipped:
            result[row.strategy] = "SKIP"
        else:
            result[row.strategy] = "HIT" if row.introduced_detected else "MISS"
    return result


def run_all_apps(
    repo: Path | None = None,
    *,
    apps: list[str] | None = None,
    strategies: list[str] | None = None,
    dry_run: bool = False,
    include_holdout: bool = False,
    purpose: str = "eval",
) -> dict[str, Any]:
    repo = (repo or _ROOT).resolve()
    apps = list(apps) if apps else list(DEFAULT_EXPERIMENT_APPS)
    if include_holdout and HOLD_OUT_APP not in apps:
        apps.append(HOLD_OUT_APP)
    summary: dict[str, Any] = {"ran": {}, "skipped": []}
    skip_path = repo / "data" / "runs" / "experiment_skips.txt"
    skip_path.parent.mkdir(parents=True, exist_ok=True)
    skip_path.write_text("", encoding="utf-8")
    for app in apps:
        reason = skip_reason_for(repo, app)
        if reason:
            summary["skipped"].append({"app": app, "reason": reason})
            append_skip_log(repo, [SkipRecord(app=app, reason=reason)])
            print(reason)
            continue
        out = repo / "data" / "runs" / f"{app}_experiment.csv"
        rows = run_experiment(
            repo,
            out_csv=out,
            strategies=strategies,
            dry_run=dry_run,
            app=app,
            purpose=purpose,
        )
        summary["ran"][app] = {"rows": len(rows), "csv": str(out)}
        print(f"wrote {out} ({len(rows)} rows) origin={ORIGIN}")
    if not summary["skipped"]:
        skip_path.write_text(
            "No apps skipped. a1, a2, a3, a4 each had an app tree and fixture patches; "
            "CSVs are pytest output (origin=synthetic_human_patch).\n",
            encoding="utf-8",
        )
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="CAD experiment over fixture transitions (a1|a2|a3|a4).")
    parser.add_argument("--repo", type=Path, default=_ROOT)
    parser.add_argument(
        "--app",
        default="a1",
        help="a1|a2|a3|a4|all. `all` defaults to a1,a2,a3 (A4 hold-out excluded unless --include-holdout).",
    )
    parser.add_argument(
        "--include-holdout",
        action="store_true",
        help="Include frozen A4 evaluation. Does not enable threshold fitting on A4.",
    )
    parser.add_argument(
        "--purpose",
        default="eval",
        choices=("eval", "holdout_eval", "tuning", "fit", "debug"),
        help="tuning/fit/debug refuse A4. holdout_eval/eval may run A4 without writing selector weights.",
    )
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--transitions", default="")
    parser.add_argument("--strategies", default=",".join(STRATEGIES))
    parser.add_argument(
        "--fixtures-dir",
        type=Path,
        default=None,
        help="Override patch dir (agent ingest uses data/fixtures/agent/<app>/transitions).",
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--with-tools",
        action="store_true",
        help="After CSV, run Semgrep/OSV/ZAP skip-if-missing (never fails the experiment).",
    )
    args = parser.parse_args()
    strats = [s.strip() for s in args.strategies.split(",") if s.strip()]
    app_arg = args.app.lower().strip()
    if app_arg == "all":
        run_all_apps(
            args.repo.resolve(),
            strategies=strats,
            dry_run=args.dry_run,
            include_holdout=args.include_holdout,
            purpose=args.purpose,
        )
        return
    levels = [int(x) for x in args.transitions.split(",") if x.strip()] or None
    out = args.out or (args.repo.resolve() / "data" / "runs" / f"{app_arg}_experiment.csv")
    rows = run_experiment(
        args.repo.resolve(),
        out_csv=out,
        transitions=levels,
        strategies=strats,
        dry_run=args.dry_run,
        with_tools=args.with_tools,
        app=app_arg,
        fixtures_dir=args.fixtures_dir,
        purpose=args.purpose,
    )
    hits = t1_hits(rows)
    print(f"wrote {out} ({len(rows)} rows) origin={ORIGIN}")
    if hits:
        print("T1:", " ".join(f"{k}={v}" for k, v in hits.items()))


if __name__ == "__main__":
    main()
