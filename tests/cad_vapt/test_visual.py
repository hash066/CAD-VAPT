from __future__ import annotations

from pathlib import Path

from cad_vapt import select_from_dirs
from pipeline.visual import launch_tool_terminals, publish_dashboard_log, safe_pytest_relpaths, visual_retest

ROOT = Path(__file__).resolve().parents[2]
A1 = ROOT / "apps" / "a1-notes-api"


def test_publish_dashboard_log(tmp_path: Path, monkeypatch):
    monkeypatch.setattr("pipeline.visual.DASH_LOG", tmp_path / "last_retest.json")
    path = publish_dashboard_log({"tools": [{"name": "nmap", "skipped": True, "reason": "not on PATH"}]})
    text = path.read_text(encoding="utf-8")
    assert "nmap" in text
    assert "recorded_at" in text


def test_launch_writes_scripts_without_windows(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CAD_VAPT_NO_WINDOWS", "1")
    plan = select_from_dirs(A1, A1, strategy="b1")
    titles = launch_tool_terminals(
        plan,
        cwd=A1,
        repo=ROOT,
        base_url="http://127.0.0.1:8000",
        out_dir=tmp_path,
    )
    assert "pytest" in titles
    assert "nmap" in titles
    assert "nessus" in titles
    assert (tmp_path / "_term_pytest.ps1").is_file()
    assert "pytest" in (tmp_path / "_term_pytest.ps1").read_text(encoding="utf-8")


def test_visual_drops_injected_pytest_path(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CAD_VAPT_NO_WINDOWS", "1")
    plan = select_from_dirs(A1, A1, strategy="b1").model_copy(
        update={"property_tests": ["tests/property/test_idor.py", "x.py; Start-Process calc"]}
    )
    launch_tool_terminals(
        plan,
        cwd=A1,
        repo=ROOT,
        base_url="http://127.0.0.1:8000",
        out_dir=tmp_path,
    )
    text = (tmp_path / "_term_pytest.ps1").read_text(encoding="utf-8")
    assert "Start-Process" not in text
    assert "test_idor.py" in text
    assert safe_pytest_relpaths(["x.py; calc", "../etc/passwd.py"]) == []


def test_visual_retest_no_windows(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CAD_VAPT_NO_WINDOWS", "1")
    monkeypatch.setattr(
        "cad_vapt.api.run_selected",
        lambda *a, **k: {"ok": True, "ran": [], "skipped": [], "returncode": 0},
    )
    monkeypatch.setattr("pipeline.visual.DASH_LOG", tmp_path / "last_retest.json")
    plan = select_from_dirs(A1, A1, strategy="b1")
    payload = visual_retest(
        plan,
        cwd=A1,
        repo=ROOT,
        out_dir=tmp_path,
        base_url="http://127.0.0.1:8000",
    )
    assert payload["terminals"]
    assert "pytest" in payload["terminals"]
    assert (tmp_path / "last_retest.json").is_file()
