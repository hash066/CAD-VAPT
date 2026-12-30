"""Open one terminal per VAPT tool, popup the summary, write the dashboard log."""

from __future__ import annotations

import ctypes
import json
import os
import re
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

from pipeline.retest import assert_loopback_base, retest_from_plan, write_nessus_prompt, write_zap_yaml
from pipeline.schemas import TestPlan
from pipeline.tools import _which_any

_ROOT = Path(__file__).resolve().parents[1]
DASH_LOG = _ROOT / "dashboard" / "data" / "last_retest.json"


def _no_ui() -> bool:
    return os.environ.get("CAD_VAPT_NO_WINDOWS", "").strip().lower() in {"1", "true", "yes"}


def publish_dashboard_log(payload: dict) -> Path:
    DASH_LOG.parent.mkdir(parents=True, exist_ok=True)
    body = dict(payload)
    body["recorded_at"] = datetime.now(timezone.utc).isoformat()
    DASH_LOG.write_text(json.dumps(body, indent=2), encoding="utf-8")
    return DASH_LOG


def desktop_popup(title: str, message: str) -> None:
    if _no_ui() or sys.platform != "win32":
        return

    def _show() -> None:
        ctypes.windll.user32.MessageBoxW(0, message[:2000], title, 0x40)

    threading.Thread(target=_show, daemon=True).start()


def _spawn_ps1(title: str, script: Path, cwd: Path) -> None:
    if _no_ui():
        return
    if sys.platform == "win32":
        subprocess.Popen(
            [
                "conhost.exe",
                "powershell",
                "-NoLogo",
                "-NoExit",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(script),
            ],
            cwd=str(cwd),
        )
        return
    subprocess.Popen(["x-terminal-emulator", "-T", title, "-e", "bash", "-lc", f"bash {script}; exec bash"], cwd=str(cwd))


_SAFE_REL = re.compile(r"^[A-Za-z0-9_./\\-]+$")


def _ps_single(value: str | Path) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def safe_pytest_relpaths(paths: list[str]) -> list[str]:
    """Allowlist relative pytest files so they cannot inject PowerShell."""
    out: list[str] = []
    for raw in paths:
        posix = raw.replace("\\", "/")
        if ".." in posix.split("/") or not _SAFE_REL.match(posix):
            continue
        if not posix.endswith(".py"):
            continue
        out.append(posix)
    return out


def _write_script(out_dir: Path, name: str, lines: list[str]) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"_term_{name}.ps1"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _ps_banner(tool: str, cwd: Path) -> list[str]:
    return [
        f"$Host.UI.RawUI.WindowTitle = 'CAD-VAPT {tool}'",
        f"Set-Location -LiteralPath {_ps_single(cwd)}",
        f"Write-Host '=== {tool} (loopback / local VAPT retest) ===' -ForegroundColor Yellow",
        "Write-Host 'CAD-VAPT does not scan the internet.'",
        "",
    ]


def _ps_footer() -> list[str]:
    return ["", "Write-Host '--- finished ---' -ForegroundColor Green", "pause"]


def launch_tool_terminals(
    plan: TestPlan,
    *,
    cwd: Path,
    repo: Path,
    base_url: str,
    out_dir: Path,
) -> list[str]:
    """Open a visible console per tool. Returns titles opened."""
    cwd = Path(cwd).resolve()
    repo = Path(repo).resolve()
    out_dir = Path(out_dir).resolve()
    host, port = assert_loopback_base(base_url)
    zap_yaml = write_zap_yaml(plan, base_url=base_url, dest=out_dir / "zap-retest.yaml")
    nessus = write_nessus_prompt(plan, base_url=base_url, dest=out_dir / "nessus_retest.json")
    py_tests = safe_pytest_relpaths([t for t in plan.property_tests if t.endswith(".py")])
    titles: list[str] = []

    jobs: list[tuple[str, list[str]]] = []

    if py_tests:
        quoted = " ".join(_ps_single(p) for p in py_tests)
        pytest_cmd = f"python -m pytest -q {quoted}"
    else:
        pytest_cmd = "Write-Host 'No pytest files on this plan (JS tests are listed, not executed).'"
    jobs.append(
        (
            "pytest",
            _ps_banner("pytest — IDOR / auth / injection / upload / leaks", cwd)
            + [pytest_cmd]
            + _ps_footer(),
        )
    )

    semgrep = _which_any(["semgrep"])
    if semgrep:
        rules = repo / "configs" / "semgrep" / "a1.yaml"
        jobs.append(
            (
                "semgrep",
                _ps_banner("semgrep", cwd)
                + [f"& {_ps_single(semgrep)} --offline --metrics=off --config {_ps_single(rules)} {_ps_single(cwd)}"]
                + _ps_footer(),
            )
        )
    else:
        jobs.append(
            (
                "semgrep",
                _ps_banner("semgrep", cwd)
                + ["Write-Host 'SKIP: semgrep not on PATH. Install it for SAST retest.' -ForegroundColor DarkYellow"]
                + _ps_footer(),
            )
        )

    nmap = _which_any(["nmap", "nmap.exe"])
    if nmap:
        jobs.append(
            (
                "nmap",
                _ps_banner("nmap", cwd)
                + [f"& {_ps_single(nmap)} -Pn -n -sT -p {int(port)} {host}"]
                + _ps_footer(),
            )
        )
    else:
        jobs.append(
            (
                "nmap",
                _ps_banner("nmap", cwd)
                + ["Write-Host 'SKIP: nmap not on PATH. Install Nmap for loopback port retest.' -ForegroundColor DarkYellow"]
                + _ps_footer(),
            )
        )

    zap = _which_any(["zap.bat", "zap.sh", "zap"])
    if zap:
        jobs.append(
            (
                "zap",
                _ps_banner("OWASP ZAP", cwd)
                + [
                    f"Write-Host 'YAML: {zap_yaml}'",
                    f"Write-Host 'Start the app on {base_url} first.'",
                    f"& {_ps_single(zap)} -cmd -autorun {_ps_single(zap_yaml)}",
                ]
                + _ps_footer(),
            )
        )
    else:
        jobs.append(
            (
                "zap",
                _ps_banner("OWASP ZAP", cwd)
                + [
                    f"Write-Host 'SKIP: ZAP not on PATH. YAML already written: {zap_yaml}'",
                    "Get-Content -LiteralPath '{0}' -TotalCount 20".format(str(zap_yaml).replace("'", "''")),
                ]
                + _ps_footer(),
            )
        )

    jobs.append(
        (
            "nessus",
            _ps_banner("Nessus import (not auto-started)", cwd)
            + [
                f"Write-Host 'Import this target list into Nessus for 127.0.0.1 only.'",
                f"Get-Content -LiteralPath '{out_dir / 'nessus_retest.json'}'",
            ]
            + _ps_footer(),
        )
    )

    jobs.append(
        (
            "osv",
            _ps_banner("OSV-Scanner", cwd)
            + [
                f"if (Get-Command osv-scanner -ErrorAction SilentlyContinue) {{ osv-scanner --lockfile requirements.txt --format json }} else {{ Write-Host 'SKIP: osv-scanner not on PATH' -ForegroundColor DarkYellow }}"
            ]
            + _ps_footer(),
        )
    )

    for name, lines in jobs:
        script = _write_script(out_dir, name, lines)
        _spawn_ps1(f"CAD-VAPT {name}", script, cwd)
        titles.append(name)
    return titles


def visual_retest(
    plan: TestPlan,
    *,
    cwd: Path,
    repo: Path | None = None,
    base_url: str = "http://127.0.0.1:8000",
    out_dir: Path | None = None,
) -> dict:
    repo = (repo or _ROOT).resolve()
    cwd = Path(cwd).resolve()
    out_dir = (out_dir or (repo / "dashboard" / "data" / "retest")).resolve()
    titles = launch_tool_terminals(plan, cwd=cwd, repo=repo, base_url=base_url, out_dir=out_dir)
    payload = retest_from_plan(plan, cwd=cwd, repo=repo, out_dir=out_dir, base_url=base_url)
    payload["terminals"] = titles
    log = publish_dashboard_log(payload)
    payload["dashboard_log"] = str(log)
    tools = payload.get("tools") or []
    lines = [f"{t.get('name')}: {'skipped' if t.get('skipped') else 'ran'} — {t.get('reason')}" for t in tools]
    pytest_ok = (payload.get("pytest") or {}).get("ok")
    desktop_popup(
        "CAD-VAPT retest",
        "Opened one terminal per tool.\n"
        f"pytest ok={pytest_ok}\n"
        + "\n".join(lines)
        + f"\n\nDashboard log: {log}",
    )
    return payload
