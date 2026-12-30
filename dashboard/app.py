"""uvicorn dashboard.app:app --port 8765"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from cad_vapt import retest_from_plan, select_from_dirs, select_from_git, validate_testplan
from pipeline.visual import DASH_LOG, visual_retest
from dashboard.paths import resolve_local

_STATIC = Path(__file__).resolve().parent / "static"

app = FastAPI(title="CAD-VAPT dashboard")
app.mount("/static", StaticFiles(directory=_STATIC), name="static")


class DirSelectIn(BaseModel):
    parent_dir: str
    child_dir: str
    strategy: str = "cad_d"


class GitSelectIn(BaseModel):
    repo: str
    parent: str
    child: str
    app_root: str | None = None
    strategy: str = Field(default="cad_d")


class RetestIn(BaseModel):
    plan: dict
    cwd: str
    base_url: str = "http://127.0.0.1:8000"
    visual: bool = False


def _plan_error(exc: Exception) -> HTTPException:
    if isinstance(exc, ValueError):
        return HTTPException(status_code=400, detail=str(exc))
    return HTTPException(status_code=400, detail=str(exc))


@app.get("/")
def index() -> FileResponse:
    return FileResponse(_STATIC / "index.html")


@app.post("/api/select-dirs")
def api_select_dirs(body: DirSelectIn) -> dict:
    try:
        parent = resolve_local(body.parent_dir)
        child = resolve_local(body.child_dir)
        if not parent.exists() or not child.exists():
            raise ValueError("parent_dir and child_dir must exist on disk")
        plan = select_from_dirs(parent, child, strategy=body.strategy or "cad_d")
    except Exception as exc:  # noqa: BLE001 — surface as 400 for the form
        raise _plan_error(exc) from exc
    return plan.model_dump()


@app.post("/api/select-git")
def api_select_git(body: GitSelectIn) -> dict:
    try:
        repo = resolve_local(body.repo)
        app_root = resolve_local(body.app_root) if body.app_root else repo
        plan = select_from_git(
            repo,
            body.parent,
            body.child,
            strategy=body.strategy or "cad_d",
            app_root=app_root,
        )
    except Exception as exc:  # noqa: BLE001
        raise _plan_error(exc) from exc
    return plan.model_dump()


@app.post("/api/retest")
def api_retest(body: RetestIn) -> dict:
    try:
        if not (
            body.base_url.startswith("http://127.0.0.1")
            or body.base_url.startswith("http://localhost")
        ):
            raise ValueError("retest base_url must be loopback")
        cwd = resolve_local(body.cwd)
        plan = validate_testplan(body.plan)
        if body.visual:
            return visual_retest(plan, cwd=cwd, base_url=body.base_url)
        return retest_from_plan(plan, cwd=cwd, base_url=body.base_url)
    except Exception as exc:  # noqa: BLE001
        raise _plan_error(exc) from exc


@app.get("/api/retest-log")
def api_retest_log() -> dict:
    import json

    if not DASH_LOG.is_file():
        return {"ok": False, "message": "no retest yet"}
    return json.loads(DASH_LOG.read_text(encoding="utf-8"))
