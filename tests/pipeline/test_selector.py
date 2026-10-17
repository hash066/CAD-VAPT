from __future__ import annotations

from pipeline.schemas import AppModel, ChangeSet, RouteEntry
from pipeline.selector import select


def _route(method: str, path: str, handler: str, file: str, *, auth: str | None = "Depends") -> RouteEntry:
    kinds = ["protected"] if auth else ["public"]
    if "upload" in handler:
        kinds.append("upload")
    return RouteEntry(method=method, path=path, handler=handler, file=file, auth_hint=auth, kinds=kinds)


PARENT = AppModel(
    app_id="fake",
    routes=[
        _route("GET", "/health", "health", "routes/health.py", auth=None),
        _route("GET", "/notes", "list_notes", "routes/notes.py"),
        _route("POST", "/files/upload", "upload_file", "routes/files.py"),
    ],
)

CHILD = AppModel(
    app_id="fake",
    routes=[
        _route("GET", "/health", "health", "routes/health.py", auth=None),
        _route("GET", "/notes", "list_notes_v2", "routes/notes.py"),
        _route("POST", "/files/upload", "upload_file", "routes/files.py"),
        _route("GET", "/admin/users", "admin_users", "routes/admin.py"),
    ],
)

TESTS = [
    "tests/property/test_unauth.py",
    "tests/property/test_upload.py",
    "tests/property/test_idor.py",
]

CHILD_FILES = {
    "tests/property/test_unauth.py": "from app.security import decode_token\nPROBES = '/notes'\n",
    "tests/property/test_upload.py": "from app.files import validate\nclient.post('/files/upload')\n",
    "tests/property/test_idor.py": "client.get('/notes/1')\n",
    "routes/notes.py": "@router.get('/notes')\ndef list_notes_v2(user=Depends(current_user)):\n    return []\n",
}


def test_b1_selects_all_tests_and_routes():
    cs = ChangeSet(parent_sha="p", child_sha="c", files=["routes/notes.py"])
    plan = select("b1", cs, child_model=CHILD, parent_model=PARENT, child_files=CHILD_FILES, property_tests=TESTS)
    assert plan.strategy == "b1"
    assert set(plan.property_tests) == set(TESTS)
    keys = {f"{r.method} {r.path}" for r in plan.routes}
    assert keys == {r.key() for r in CHILD.routes}
    assert plan.osv_enabled is True


def test_b2_file_diff_handler_and_import_graph():
    cs = ChangeSet(parent_sha="p", child_sha="c", files=["routes/notes.py"])
    plan = select("b2", cs, child_model=CHILD, parent_model=PARENT, child_files=CHILD_FILES, property_tests=TESTS)
    assert plan.strategy == "b2"
    keys = {f"{r.method} {r.path}" for r in plan.routes}
    assert keys == {"GET /notes"}
    assert "tests/property/test_idor.py" in plan.property_tests
    assert "tests/property/test_upload.py" not in plan.property_tests


def test_b2_security_py_selects_related_unauth_tests():
    cs = ChangeSet(parent_sha="p", child_sha="c", files=["app/security.py"])
    plan = select("b2", cs, child_model=CHILD, parent_model=PARENT, child_files=CHILD_FILES, property_tests=TESTS)
    assert "tests/property/test_unauth.py" in plan.property_tests
    # routes: handler files did not change, so B2 routes stay empty (file-diff, not CAD-C)
    assert plan.routes == []


def test_cad_a_is_file_diff_without_security_context():
    cs = ChangeSet(parent_sha="p", child_sha="c", files=["routes/notes.py"])
    plan = select("cad_a", cs, child_model=CHILD, parent_model=PARENT, child_files=CHILD_FILES, property_tests=TESTS)
    assert plan.strategy == "cad_a"
    keys = {f"{r.method} {r.path}" for r in plan.routes}
    assert keys == {"GET /notes"}
    # test_idor does not import notes.py — CAD-A must not use ImpactSet / route mentions
    assert "tests/property/test_idor.py" not in plan.property_tests
    assert "tests/property/test_upload.py" not in plan.property_tests


def test_cad_b_adds_route_mapping():
    cs = ChangeSet(parent_sha="p", child_sha="c", files=["routes/admin.py", "routes/notes.py"])
    plan = select("cad_b", cs, child_model=CHILD, parent_model=PARENT, child_files=CHILD_FILES, property_tests=TESTS)
    assert plan.strategy == "cad_b"
    keys = {f"{r.method} {r.path}" for r in plan.routes}
    assert "GET /admin/users" in keys
    assert "GET /notes" in keys
    assert "tests/property/test_idor.py" in plan.property_tests


def test_cad_c_adds_security_context_impact():
    cs = ChangeSet(parent_sha="p", child_sha="c", files=["app/security.py"])
    plan = select("cad_c", cs, child_model=CHILD, parent_model=PARENT, child_files=CHILD_FILES, property_tests=TESTS)
    assert plan.strategy == "cad_c"
    assert "tests/property/test_unauth.py" in plan.property_tests
    keys = {f"{r.method} {r.path}" for r in plan.routes}
    assert "GET /notes" in keys  # protected routes from auth-file impact


def test_cad_d_reselects_history_failures():
    from pipeline.history import HistoryStore

    cs = ChangeSet(parent_sha="p", child_sha="c", files=["routes/health.py"])
    history = HistoryStore()
    history.record(
        "v0",
        failed_tests=["tests/property/test_idor.py::test_alice_cannot_read_admin_note"],
        components=["GET /notes"],
    )
    plan = select(
        "cad_d",
        cs,
        child_model=CHILD,
        parent_model=PARENT,
        child_files=CHILD_FILES,
        property_tests=TESTS,
        history=history,
        before_version="v1",
    )
    assert plan.strategy == "cad_d"
    assert "tests/property/test_idor.py" in plan.property_tests
    assert any("history_reselect" in r for r in plan.reasons)


def test_b3_route_diff_added_and_modified():
    cs = ChangeSet(parent_sha="p", child_sha="c", files=["routes/admin.py", "routes/notes.py"])
    plan = select("b3", cs, child_model=CHILD, parent_model=PARENT, child_files=CHILD_FILES, property_tests=TESTS)
    assert plan.strategy == "b3"
    keys = {f"{r.method} {r.path}" for r in plan.routes}
    assert "GET /admin/users" in keys  # added
    assert "GET /notes" in keys  # handler renamed
    assert "GET /health" not in keys
    assert "POST /files/upload" not in keys
    assert "tests/property/test_idor.py" in plan.property_tests
    assert any("route_added" in r for r in plan.reasons)
    assert any("route_modified" in r for r in plan.reasons)
