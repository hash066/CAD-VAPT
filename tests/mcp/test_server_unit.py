from __future__ import annotations

from pathlib import Path

import pytest

from cad_vapt_mcp.tools import (
    assert_under_workspace,
    cad_vapt_select_dirs,
    cad_vapt_validate,
    workspace_root,
)

ROOT = Path(__file__).resolve().parents[2]
A1 = ROOT / "apps" / "a1-notes-api"


def test_path_outside_workspace(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setenv("CAD_VAPT_WORKSPACE", str(tmp_path))
    with pytest.raises(ValueError, match="outside workspace"):
        assert_under_workspace(A1)


def test_select_dirs_schema(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("CAD_VAPT_WORKSPACE", str(ROOT))
    assert workspace_root() == ROOT.resolve()
    plan = cad_vapt_select_dirs(str(A1), str(A1), strategy="cad_d")
    assert plan["schema_version"] == "1.0.0"
    assert plan["strategy"] == "cad_d"
    assert cad_vapt_validate(plan) == {"ok": True}


def test_validate_bad_plan():
    assert cad_vapt_validate({"schema_version": "9.0.0"})["ok"] is False


def test_import_server():
    pytest.importorskip("mcp")
    from cad_vapt_mcp.server import build_server

    server = build_server()
    assert server is not None
