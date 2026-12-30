"""Drive a VAPT retest from a TestPlan. Loopback only. Skip if a tool is missing."""

from __future__ import annotations

import json
import time
from pathlib import Path
from urllib.parse import urlparse

from pipeline.schemas import TestPlan
from pipeline.tools import (
    ToolResult,
    _is_loopback_url,
    _run,
    _skipped,
    _which,
    _which_any,
    _write_raw,
    a1_is_up,
    run_osv_scanner,
    run_semgrep,
    run_zap,
)

_ROOT = Path(__file__).resolve().parents[1]


def assert_loopback_base(base_url: str) -> tuple[str, int]:
    if not _is_loopback_url(base_url):
        raise ValueError("retest only allows loopback http://127.0.0.1 or localhost (no internet scans)")
    parsed = urlparse(base_url)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    host = (parsed.hostname or "127.0.0.1").lower()
    if host == "localhost":
        host = "127.0.0.1"
    return host, int(port)


def _reject_ctl(text: str) -> bool:
    return any(ord(ch) < 32 for ch in text)


def include_http_urls(plan: TestPlan, base_url: str) -> list[str]:
    base = base_url.rstrip("/")
    urls: list[str] = []
    seen: set[str] = set()
    entries = list(plan.zap_include_urls or [])
    if not entries:
        entries = [f"{r.method} {r.path}" for r in plan.routes]
    for item in entries:
        text = (item or "").strip()
        if not text or _reject_ctl(text):
            continue
        if text.lower().startswith("http://") or text.lower().startswith("https://"):
            if not _is_loopback_url(text):
                continue
            url = text.split()[0]
        else:
            path = text.split(" ", 1)[-1] if " " in text else text
            if _reject_ctl(path) or any(ch in path for ch in " \t"):
                continue
            if not path.startswith("/"):
                path = "/" + path
            url = f"{base}{path}"
        if _reject_ctl(url) or not _is_loopback_url(url):
            continue
        if url not in seen:
            seen.add(url)
            urls.append(url)
    return urls


def write_zap_yaml(plan: TestPlan, *, base_url: str, dest: Path) -> Path:
    host, port = assert_loopback_base(base_url)
    origin = f"http://{host}:{port}"
    includes = include_http_urls(plan, origin) or [f"{origin}/health"]
    includes = [u for u in includes if _is_loopback_url(u) and not _reject_ctl(u)]
    if not includes:
        includes = [f"{origin}/health"]
    lines = [
        f"# Generated from TestPlan {plan.strategy}. Loopback only.",
        "env:",
        "  contexts:",
        "    - name: cad-vapt-retest",
        "      urls:",
        f"        - {origin}",
        "      includePaths:",
    ]
    for url in includes:
        lines.append(f"        - {url}")
    lines += [
        "      excludePaths: []",
        "  parameters:",
        "    failOnError: false",
        "    failOnWarning: false",
        "    progressToStdout: true",
        "    timeoutInSecs: 60",
        "jobs:",
        "  - type: spider",
        "    parameters:",
        "      context: cad-vapt-retest",
        f"      url: {origin}",
        "      maxDuration: 1",
        "  - type: passiveScan-wait",
        "    parameters:",
        "      maxDuration: 1",
        "  - type: report",
        "    parameters:",
        "      template: traditional-json",
        f"      reportDir: {dest.parent.as_posix()}",
        "      reportFile: zap-retest",
        "      reportTitle: CAD-VAPT retest (loopback)",
    ]
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return dest


def write_nessus_prompt(plan: TestPlan, *, base_url: str, dest: Path) -> dict:
    host, port = assert_loopback_base(base_url)
    payload = {
        "product": "Nessus",
        "scope": "authorized lab only",
        "targets": [host],
        "ports": [str(port)],
        "note": (
            "CAD-VAPT does not start Nessus. Import this target list into Nessus "
            "for a scan of 127.0.0.1 only. Do not retarget college or third-party hosts."
        ),
        "strategy": plan.strategy,
        "routes": [f"{r.method} {r.path}" for r in plan.routes],
    }
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def run_nmap_loopback(
    *,
    base_url: str,
    out_dir: Path,
    which_fn=_which,
    run_fn=_run,
) -> ToolResult:
    name = "nmap"
    host, port = assert_loopback_base(base_url)
    binary = _which_any(["nmap", "nmap.exe"], which_fn)
    if not binary:
        return _skipped(name, "nmap not on PATH")
    raw = out_dir / "nmap_retest.xml"
    cmd = [binary, "-Pn", "-n", "-sT", "-p", str(port), host, "-oX", str(raw)]
    t0 = time.perf_counter()
    try:
        proc = run_fn(cmd, timeout=60.0)
    except Exception as exc:  # noqa: BLE001
        return _skipped(name, f"nmap failed: {exc}", available=True)
    duration = time.perf_counter() - t0
    open_hint = 0
    if raw.is_file():
        text = raw.read_text(encoding="utf-8", errors="replace")
        open_hint = text.count('state="open"')
    else:
        _write_raw(raw, {"stdout": (proc.stdout or "")[-4000:], "stderr": (proc.stderr or "")[-2000:]})
    return ToolResult(
        name=name,
        available=True,
        skipped=False,
        reason="ok" if proc.returncode == 0 else (proc.stderr or f"exit {proc.returncode}").strip()[:400],
        duration_s=duration,
        finding_count=open_hint,
        raw_path=str(raw),
    )


def retest_from_plan(
    plan: TestPlan,
    *,
    cwd: Path,
    repo: Path | None = None,
    out_dir: Path | None = None,
    base_url: str = "http://127.0.0.1:8000",
    which_fn=_which,
    run_fn=_run,
    health_fn=None,
) -> dict:
    """Run selected pytest + prompt/run local VA tools from the TestPlan."""
    from cad_vapt.api import run_selected

    host, _port = assert_loopback_base(base_url)
    cwd = Path(cwd).resolve()
    repo = (repo or _ROOT).resolve()
    out_dir = (out_dir or (cwd / "data" / "runs" / "retest")).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    pytest_result = run_selected(plan, cwd=cwd)

    if not plan.semgrep_targets:
        semgrep = _skipped("semgrep", "TestPlan semgrep_targets empty")
    else:
        semgrep_root = cwd
        targets = [t for t in (plan.semgrep_targets or []) if t and t != "."]
        if targets:
            first = cwd / targets[0]
            if first.is_file() or (cwd / Path(targets[0]).parts[0]).exists():
                semgrep_root = cwd
        semgrep = run_semgrep(semgrep_root, repo=repo, out_dir=out_dir, which_fn=which_fn, run_fn=run_fn)

    osv = (
        run_osv_scanner(cwd, out_dir=out_dir, which_fn=which_fn, run_fn=run_fn)
        if plan.osv_enabled
        else _skipped("osv-scanner", "TestPlan osv_enabled is false")
    )

    zap_yaml = write_zap_yaml(plan, base_url=base_url, dest=out_dir / "zap-retest.yaml")
    health = f"{base_url.rstrip('/')}/health"
    zap = run_zap(
        repo=repo,
        out_dir=out_dir,
        which_fn=which_fn,
        run_fn=run_fn,
        health_fn=health_fn or (lambda _u: a1_is_up(health)),
        yaml_path=zap_yaml,
    )

    nmap = run_nmap_loopback(base_url=base_url, out_dir=out_dir, which_fn=which_fn, run_fn=run_fn)
    nessus_path = out_dir / "nessus_retest.json"
    nessus_payload = write_nessus_prompt(plan, base_url=base_url, dest=nessus_path)
    nessus = ToolResult(
        name="nessus",
        available=False,
        skipped=True,
        reason="wrote nessus_retest.json for operator import; CAD-VAPT does not start Nessus",
        duration_s=0.0,
        finding_count=0,
        raw_path=str(nessus_path),
    )

    tools = [semgrep, osv, zap, nmap, nessus]
    payload = {
        "schema_version": plan.schema_version,
        "strategy": plan.strategy,
        "base_url": base_url,
        "host": host,
        "ethics": "Retest is 127.0.0.1/localhost only. Missing tools are skipped, not faked.",
        "pytest": pytest_result,
        "tools": [item.as_dict() for item in tools],
        "prompts": {
            "zap_yaml": str(zap_yaml),
            "nessus": nessus_payload,
        },
        "include_urls": include_http_urls(plan, base_url),
    }
    summary = out_dir / "retest_summary.json"
    summary.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    payload["out_path"] = str(summary)
    from pipeline.visual import publish_dashboard_log

    payload["dashboard_log"] = str(publish_dashboard_log(payload))
    return payload
