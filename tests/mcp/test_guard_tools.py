from __future__ import annotations

from pathlib import Path

import pytest

from cad_vapt import guard
from cad_vapt_mcp import tools


def test_guard_check_reports_alert_and_ok(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setenv("CAD_VAPT_WORKSPACE", str(tmp_path))
    bad = guard.CheckResult(changed=["app/main.py"], selected=["tests/property/test_idor.py"], newly_failing=["tests/property/test_idor.py::test_x"], n_ran=7)
    monkeypatch.setattr(guard, "run_check", lambda *a, **k: bad)
    out = tools.cad_vapt_guard_check()
    assert out["state"] == "alert" and out["newly_failing"] == ["tests/property/test_idor.py::test_x"]
    assert out["message"].startswith("CAD-VAPT guard:")
    good = guard.CheckResult(changed=["app/main.py"], n_ran=7)
    monkeypatch.setattr(guard, "run_check", lambda *a, **k: good)
    out = tools.cad_vapt_guard_check()
    assert out["state"] == "ok" and "No regression" in out["message"]


def test_guard_tools_refuse_paths_outside_workspace(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setenv("CAD_VAPT_WORKSPACE", str(ws))
    with pytest.raises(ValueError, match="outside workspace"):
        tools.cad_vapt_guard_check(app_root=str(tmp_path))
    with pytest.raises(ValueError, match="outside workspace"):
        tools.cad_vapt_guard_accept(app_root=str(tmp_path))


def test_guard_accept_calls_accept_current(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setenv("CAD_VAPT_WORKSPACE", str(tmp_path))
    monkeypatch.setattr(guard, "accept_current", lambda app, sd: {"t::a": "passed", "t::b": "passed"})
    assert tools.cad_vapt_guard_accept() == {"accepted": True, "tests_recorded": 2}
