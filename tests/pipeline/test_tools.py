from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

from pipeline.tools import run_optional_tools, run_semgrep, run_zap


REPO = Path(__file__).resolve().parents[2]
APP = REPO / "apps" / "a1-notes-api"


def _which_none(_name: str) -> str | None:
    return None


def test_all_missing_binaries_skip(tmp_path: Path):
    out = tmp_path / "tools_a1.json"
    payload = run_optional_tools(
        app_root=APP,
        repo=REPO,
        out_path=out,
        which_fn=_which_none,
        health_fn=lambda _url: False,
    )
    names = {item["name"]: item for item in payload["tools"]}
    assert names["semgrep"]["available"] is False
    assert names["semgrep"]["skipped"] is True
    assert "not on PATH" in names["semgrep"]["reason"]
    assert names["osv-scanner"]["skipped"] is True
    assert "not on PATH" in names["osv-scanner"]["reason"]
    assert names["zap"]["skipped"] is True
    assert "not on PATH" in names["zap"]["reason"]
    assert out.is_file()
    assert (tmp_path / "a1_tools.json").is_file()


def test_semgrep_present_uses_local_rules(tmp_path: Path):
    calls: list[list[str]] = []

    def which(name: str) -> str | None:
        return "C:\\fake\\semgrep.exe" if name == "semgrep" else None

    def run(cmd, cwd=None, timeout=None):
        calls.append(list(cmd))
        if "--version" in cmd:
            return SimpleNamespace(returncode=0, stdout="1.90.0\n", stderr="")
        body = {"results": [{"check_id": "a1.python.jwt-default-secret", "path": "app/security.py"}]}
        return SimpleNamespace(returncode=0, stdout=json.dumps(body), stderr="")

    result = run_semgrep(APP, repo=REPO, out_dir=tmp_path, which_fn=which, run_fn=run)
    assert result.available is True
    assert result.skipped is False
    assert result.finding_count == 1
    assert result.raw_path
    scan = next(c for c in calls if "--json" in c)
    assert "--offline" in scan
    assert "--config" in scan
    config = Path(scan[scan.index("--config") + 1])
    assert config.name == "a1.yaml"
    assert "p/" not in " ".join(scan)


def test_zap_skips_when_a1_down(tmp_path: Path):
    def which(name: str) -> str | None:
        return "C:\\fake\\zap.bat" if name == "zap.bat" else None

    def run(cmd, cwd=None, timeout=None):
        raise AssertionError("ZAP must not run when A1 is down")

    result = run_zap(
        repo=REPO,
        out_dir=tmp_path,
        which_fn=which,
        run_fn=run,
        health_fn=lambda _url: False,
    )
    assert result.available is True
    assert result.skipped is True
    assert "127.0.0.1:8000" in result.reason


def test_zap_runs_only_after_health(tmp_path: Path):
    def which(name: str) -> str | None:
        return "zap.bat" if name == "zap.bat" else None

    def run(cmd, cwd=None, timeout=None):
        assert "-autorun" in cmd
        yaml = Path(cmd[cmd.index("-autorun") + 1]).read_text(encoding="utf-8")
        assert "127.0.0.1:8000" in yaml
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    result = run_zap(
        repo=REPO,
        out_dir=tmp_path,
        which_fn=which,
        run_fn=run,
        health_fn=lambda url: url.startswith("http://127.0.0.1:8000"),
    )
    assert result.skipped is False
    assert result.available is True
