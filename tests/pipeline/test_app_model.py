from __future__ import annotations

from pathlib import Path

from pipeline.app_model import parse_app_dir, parse_python_source, parse_tree


SAMPLE = '''
from fastapi import Depends, FastAPI

app = FastAPI()

def current_user(creds = Depends(bearer)):
    return creds

@app.get("/health")
def health():
    return {"ok": True}

@app.post("/notes/{note_id}/files")
async def upload_file(note_id: int, user = Depends(current_user)):
    return {}
'''


def test_ast_extracts_method_path_handler_and_depends():
    routes = parse_python_source(SAMPLE, "app/main.py")
    by_key = {r.key(): r for r in routes}
    assert "GET /health" in by_key
    assert by_key["GET /health"].handler == "health"
    assert by_key["GET /health"].auth_hint is None
    up = by_key["POST /notes/{note_id}/files"]
    assert up.handler == "upload_file"
    assert up.auth_hint == "Depends"
    assert "upload" in up.kinds
    assert up.file == "app/main.py"


def test_parse_a1_notes_api():
    root = Path(__file__).resolve().parents[2] / "apps" / "a1-notes-api"
    model = parse_app_dir(root, app_id="a1-notes-api")
    keys = {r.key() for r in model.routes}
    assert "GET /health" in keys
    assert "POST /auth/login" in keys
    assert "GET /auth/me" in keys
    assert "POST /notes/{note_id}/files" in keys
    me = next(r for r in model.routes if r.key() == "GET /auth/me")
    assert me.auth_hint == "Depends"
    health = next(r for r in model.routes if r.key() == "GET /health")
    assert health.auth_hint is None
    upload = next(r for r in model.routes if r.key() == "POST /notes/{note_id}/files")
    assert upload.handler == "upload_file"


def test_parse_a2_tasks_api_split_routers():
    root = Path(__file__).resolve().parents[2] / "apps" / "a2-tasks-api"
    model = parse_app_dir(root, app_id="a2-tasks-api")
    keys = {r.key() for r in model.routes}
    assert "GET /health" in keys
    assert "POST /auth/login" in keys
    assert "GET /tasks/{task_id}" in keys
    assert "GET /admin/roster" in keys
    health = next(r for r in model.routes if r.key() == "GET /health")
    assert health.file.endswith("app/main.py")
    get_task = next(r for r in model.routes if r.key() == "GET /tasks/{task_id}")
    assert get_task.handler == "get_task"
    assert "routers/tasks.py" in get_task.file
    assert get_task.auth_hint == "Depends"
    login = next(r for r in model.routes if r.key() == "POST /auth/login")
    assert "routers/auth.py" in login.file



def test_openapi_and_py_merge():
    files = {
        "app/main.py": SAMPLE,
        "openapi.yaml": "openapi: 3.0.3\npaths:\n  /health:\n    get:\n      responses: {}\n  /extra:\n    get:\n      security: [{ bearerAuth: [] }]\n      responses: {}\n",
    }
    model = parse_tree(files, app_id="mix")
    keys = {r.key() for r in model.routes}
    assert "GET /extra" in keys
    extra = next(r for r in model.routes if r.path == "/extra")
    assert extra.auth_hint == "openapi-security"
