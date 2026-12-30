from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
A1 = ROOT / "apps" / "a1-notes-api"


def _run(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "cad_vapt", *args],
        cwd=cwd or ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_help_is_product_copy():
    proc = _run("--help")
    assert proc.returncode == 0
    assert "select which security tests" in proc.stdout.lower()
    assert "--parent" in proc.stdout
    assert "--parent-dir" in proc.stdout
    assert "--child-dir" in proc.stdout


def test_default_strategy_cad_d(tmp_path: Path):
    out = tmp_path / "plan.json"
    proc = _run(
        "--parent-dir",
        str(A1),
        "--child-dir",
        str(A1),
        "--out",
        str(out),
        "--validate",
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["schema_version"] == "1.0.0"
    assert payload["strategy"] == "cad_d"


def test_quiet_stdout_is_path_only(tmp_path: Path):
    out = tmp_path / "plan.json"
    proc = _run(
        "--parent-dir",
        str(A1),
        "--child-dir",
        str(A1),
        "--out",
        str(out),
        "--quiet",
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(out.read_text(encoding="utf-8"))["schema_version"] == "1.0.0"
    line = proc.stdout.strip()
    assert "\n" not in line
    assert "property_tests" not in proc.stdout
    assert Path(line).name == "plan.json"


def test_missing_refs_exit_2():
    proc = _run("--out", "plan.json")
    assert proc.returncode == 2


def test_work_cwd_defaults_to_a1():
    from argparse import Namespace

    from pipeline.select import _work_cwd

    ns = Namespace(child_dir=None, app_root=None)
    assert _work_cwd(ns, ROOT) == A1.resolve()


def test_corrupt_plan_json_exit_3(tmp_path: Path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not-json", encoding="utf-8")
    proc = _run("--plan", str(bad), "--retest", "--app-root", str(A1))
    assert proc.returncode == 3
    assert "invalid TestPlan JSON" in proc.stderr


def test_validate_fail_exit_3(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    from pipeline import select as select_mod

    def boom(_payload: dict) -> None:
        raise ValueError("invalid testplan")

    monkeypatch.setattr("cad_vapt.api.validate_testplan", boom)
    argv = [
        "cad_vapt",
        "--parent-dir",
        str(A1),
        "--child-dir",
        str(A1),
        "--out",
        str(tmp_path / "plan.json"),
        "--validate",
    ]
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(SystemExit) as caught:
        select_mod.main()
    assert caught.value.code == 3
