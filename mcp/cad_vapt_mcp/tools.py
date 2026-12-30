"""Pure MCP tool implementations. No network fetches."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from cad_vapt import retest_from_plan, run_selected, select_from_dirs, select_from_git, validate_testplan
from pipeline.schemas import TestPlan


def workspace_root() -> Path:
    raw = os.environ.get("CAD_VAPT_WORKSPACE") or os.environ.get("CURSOR_WORKSPACE") or os.getcwd()
    return Path(raw).resolve()


def assert_under_workspace(path: Path | str, workspace: Path | None = None) -> Path:
    ws = (workspace or workspace_root()).resolve()
    resolved = Path(path).expanduser().resolve()
    try:
        resolved.relative_to(ws)
    except ValueError as exc:
        raise ValueError(f"path outside workspace: {resolved}") from exc
    return resolved


def cad_vapt_select_git(
    repo: str,
    parent: str,
    child: str,
    app_root: str = "",
    strategy: str = "cad_d",
) -> dict[str, Any]:
    ws = workspace_root()
    repo_path = assert_under_workspace(repo, ws)
    root = assert_under_workspace(app_root, ws) if app_root else repo_path
    plan = select_from_git(repo_path, parent, child, strategy=strategy or "cad_d", app_root=root)
    return plan.model_dump()


def cad_vapt_select_dirs(parent_dir: str, child_dir: str, strategy: str = "cad_d") -> dict[str, Any]:
    ws = workspace_root()
    parent = assert_under_workspace(parent_dir, ws)
    child = assert_under_workspace(child_dir, ws)
    plan = select_from_dirs(parent, child, strategy=strategy or "cad_d")
    return plan.model_dump()


def cad_vapt_validate(plan: dict[str, Any]) -> dict[str, Any]:
    try:
        validate_testplan(plan)
        return {"ok": True}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}


def cad_vapt_run_selected(plan: dict[str, Any], cwd: str) -> dict[str, Any]:
    ws = workspace_root()
    work = assert_under_workspace(cwd, ws)
    validated: TestPlan = validate_testplan(plan)
    return run_selected(validated, cwd=work)


def cad_vapt_retest(
    plan: dict[str, Any],
    cwd: str,
    base_url: str = "http://127.0.0.1:8000",
) -> dict[str, Any]:
    ws = workspace_root()
    work = assert_under_workspace(cwd, ws)
    if not (base_url.startswith("http://127.0.0.1") or base_url.startswith("http://localhost")):
        raise ValueError("retest base_url must be loopback")
    validated: TestPlan = validate_testplan(plan)
    return retest_from_plan(validated, cwd=work, base_url=base_url)


def cad_vapt_visual_retest(
    plan: dict[str, Any] | None = None,
    cwd: str = "",
    strategy: str = "b1",
    base_url: str = "http://127.0.0.1:8000",
) -> dict[str, Any]:
    """Cursor agent entry: select if needed, open terminals, popup, dashboard log."""
    from cad_vapt import select_from_dirs
    from pipeline.visual import visual_retest

    ws = workspace_root()
    work = assert_under_workspace(cwd or str(ws), ws)
    if not (base_url.startswith("http://127.0.0.1") or base_url.startswith("http://localhost")):
        raise ValueError("retest base_url must be loopback")
    if plan:
        validated: TestPlan = validate_testplan(plan)
    else:
        validated = select_from_dirs(work, work, strategy=strategy or "b1")
    return visual_retest(validated, cwd=work, base_url=base_url)


def cad_vapt_guard_check(app_root: str = "", strategy: str = "cad_d") -> dict[str, Any]:
    """The guard's verdict for the current files: diff vs last known good, the security tests that diff needs, newly failing tests."""
    from cad_vapt import guard

    ws = workspace_root()
    app = assert_under_workspace(app_root, ws) if app_root else ws
    res = guard.run_check(app, guard.state_dir(app), strategy=strategy or "cad_d", wait=120)
    return {
        "state": "error" if res.error else ("ok" if res.ok else "alert"),
        "error": res.error,
        "changed": res.changed,
        "selected_test_files": res.selected,
        "newly_failing": res.newly_failing,
        "tests_ran": res.n_ran,
        "duration_s": round(res.duration_s, 1),
        "cached": res.cached,
        "note": res.note,
        "supply_findings": [{k: f.get(k) for k in ("severity", "title", "detail")} for f in res.supply],
        "message": (res.error or (guard.alert_message(res) if not res.ok else "No regression: every selected security test that passed before still passes.")),
    }


def cad_vapt_browser_check(app_root: str = "", flows: list[str] | None = None, headed: bool = True, slow_ms: int = 500) -> dict[str, Any]:
    """Click through the app in a real browser inside a throw-away loopback sandbox (made-up users, temp database) and report
    what happened: cross-user read/delete, unauthenticated access, stored-text rendering. Takes roughly 15 seconds."""
    from cad_vapt.browse import FLOWS, run_browser_checks

    ws = workspace_root()
    app = assert_under_workspace(app_root, ws) if app_root else ws
    bad = [f for f in (flows or []) if f not in FLOWS]
    if bad:
        return {"state": "error", "message": f"unknown flow(s) {bad}; available: {sorted(FLOWS)}"}
    res = run_browser_checks(app, flows or None, headed=headed, slow_ms=slow_ms)
    state = "ok" if res["ok"] else ("alert" if res["findings"] else "error")
    return {
        "state": state,
        "duration_s": res["duration_s"],
        "flows": [{"flow": f["flow"], "result": "pass" if f["ok"] else ("incomplete" if f["ok"] is None else "FAIL"),
                   "steps": f["steps"], "error": f.get("error", "")} for f in res["flows"]],
        "findings": [{k: f.get(k) for k in ("severity", "title", "detail", "owasp", "cwe")} for f in res["findings"]],
        "blocked_requests_outside_sandbox": len(res["blocked_requests"]),
        "screenshots_dir": str(app / ".cad-vapt" / "shots"),
        "message": ("Browser check: every flow behaved as expected." if state == "ok" else
                    "CAD-VAPT browser check found: " + "; ".join(f["title"] for f in res["findings"]) if res["findings"] else "Browser check could not complete some flows."),
    }


def cad_vapt_guard_accept(app_root: str = "") -> dict[str, Any]:
    """Record the current files as the last known good version (use only after the user confirms the change is intended)."""
    from cad_vapt import guard

    ws = workspace_root()
    app = assert_under_workspace(app_root, ws) if app_root else ws
    outcomes = guard.accept_current(app, guard.state_dir(app))
    return {"accepted": True, "tests_recorded": len(outcomes)}
