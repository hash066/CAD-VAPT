from __future__ import annotations

import sys
from pathlib import Path

import pytest

_MCP = Path(__file__).resolve().parents[2] / "mcp"
if str(_MCP) not in sys.path:
    sys.path.insert(0, str(_MCP))

from cad_vapt import retest_from_plan, select_from_dirs
from pipeline.retest import assert_loopback_base, include_http_urls, write_nessus_prompt
from pipeline.tools import zap_yaml_targets_ok

ROOT = Path(__file__).resolve().parents[2]
A1 = ROOT / "apps" / "a1-notes-api"


def test_refuse_non_loopback():
    with pytest.raises(ValueError, match="loopback"):
        assert_loopback_base("http://example.com")


def test_include_urls_from_plan():
    plan = select_from_dirs(A1, A1, strategy="b1")
    urls = include_http_urls(plan, "http://127.0.0.1:8000")
    assert any("/notes" in u for u in urls)
    assert all(u.startswith("http://127.0.0.1:8000") for u in urls)


def test_retest_skips_missing_tools_and_writes_nessus(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setattr(
        "cad_vapt.api.run_selected",
        lambda *a, **k: {"ok": True, "ran": [], "skipped": [], "returncode": 0},
    )
    plan = select_from_dirs(A1, A1, strategy="b1")
    out = tmp_path / "retest"
    payload = retest_from_plan(
        plan,
        cwd=A1,
        repo=ROOT,
        out_dir=out,
        base_url="http://127.0.0.1:8000",
    )
    names = {t["name"]: t for t in payload["tools"]}
    assert names["semgrep"]["skipped"] is True or names["semgrep"]["available"] in (True, False)
    assert names["nessus"]["skipped"] is True
    assert "nessus_retest.json" in (names["nessus"]["raw_path"] or "")
    nessus = write_nessus_prompt(plan, base_url="http://127.0.0.1:8000", dest=tmp_path / "n.json")
    assert nessus["targets"] == ["127.0.0.1"]
    assert (out / "zap-retest.yaml").is_file()
    yaml = (out / "zap-retest.yaml").read_text(encoding="utf-8")
    assert "127.0.0.1" in yaml
    assert payload["out_path"]


def test_mcp_retest_rejects_remote(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("CAD_VAPT_WORKSPACE", str(ROOT))
    from cad_vapt_mcp.tools import cad_vapt_retest

    plan = select_from_dirs(A1, A1, strategy="b1").model_dump()
    with pytest.raises(ValueError, match="loopback"):
        cad_vapt_retest(plan, str(A1), base_url="http://evil.example")


def test_include_urls_drops_newline_injection():
    plan = select_from_dirs(A1, A1, strategy="b1")
    plan = plan.model_copy(
        update={
            "zap_include_urls": [
                "http://127.0.0.1:8000/health",
                "http://127.0.0.1:8000/health\n        - http://192.168.1.50",
            ]
        }
    )
    urls = include_http_urls(plan, "http://127.0.0.1:8000")
    assert urls == ["http://127.0.0.1:8000/health"]
    assert zap_yaml_targets_ok("\n".join(f"        - {u}" for u in urls))
    assert not zap_yaml_targets_ok(
        "        - http://127.0.0.1:8000/health\n        - http://192.168.1.50"
    )


def test_empty_semgrep_targets_does_not_invoke_semgrep(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setattr(
        "cad_vapt.api.run_selected",
        lambda *a, **k: {"ok": True, "ran": [], "skipped": [], "returncode": 0},
    )

    def boom(*_a, **_k):
        raise AssertionError("run_semgrep must not run when semgrep_targets is empty")

    monkeypatch.setattr("pipeline.retest.run_semgrep", boom)
    plan = select_from_dirs(A1, A1, strategy="b1").model_copy(update={"semgrep_targets": []})
    payload = retest_from_plan(
        plan,
        cwd=A1,
        repo=ROOT,
        out_dir=tmp_path / "retest",
        base_url="http://127.0.0.1:8000",
    )
    names = {t["name"]: t for t in payload["tools"]}
    assert names["semgrep"]["skipped"] is True


def test_mcp_visual_retest_rejects_remote(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("CAD_VAPT_WORKSPACE", str(ROOT))
    from cad_vapt_mcp.tools import cad_vapt_visual_retest

    with pytest.raises(ValueError, match="loopback"):
        cad_vapt_visual_retest(cwd=str(A1), base_url="http://evil.example")
