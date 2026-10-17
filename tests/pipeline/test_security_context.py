from __future__ import annotations

from pipeline.schemas import AppModel, ChangeSet, RouteEntry
from pipeline.security_context import map_impact


def _route(method: str, path: str, handler: str, file: str, *, auth: str | None, kinds: list[str]) -> RouteEntry:
    return RouteEntry(method=method, path=path, handler=handler, file=file, auth_hint=auth, kinds=kinds)


def _app() -> AppModel:
    return AppModel(
        app_id="fake",
        source="ast",
        routes=[
            _route("GET", "/health", "health", "routes/health.py", auth=None, kinds=["public"]),
            _route("GET", "/notes", "list_notes", "routes/notes.py", auth="Depends", kinds=["protected"]),
            _route("POST", "/notes", "create_note", "routes/notes.py", auth="Depends", kinds=["protected"]),
            _route(
                "POST",
                "/files/upload",
                "upload_file",
                "routes/files.py",
                auth="Depends",
                kinds=["protected", "upload"],
            ),
            _route(
                "GET",
                "/files/download/{fid}",
                "download_file",
                "routes/files.py",
                auth="Depends",
                kinds=["protected", "download"],
            ),
            _route(
                "GET",
                "/files",
                "list_files",
                "routes/files.py",
                auth="Depends",
                kinds=["protected", "list-file"],
            ),
        ],
    )


def test_changed_handler_file_selects_only_those_routes():
    changeset = ChangeSet(parent_sha="p", child_sha="c", files=["routes/notes.py"])
    impact = map_impact(changeset, _app())
    assert "GET /notes" in impact.routes
    assert "POST /notes" in impact.routes
    assert "POST /files/upload" not in impact.routes
    assert "GET /health" not in impact.routes
    assert any(r.startswith("handler_file_changed:") for r in impact.reasons)


def test_auth_file_change_selects_all_protected_routes():
    changeset = ChangeSet(parent_sha="p", child_sha="c", files=["app/security.py"])
    impact = map_impact(changeset, _app())
    assert "GET /notes" in impact.routes
    assert "POST /files/upload" in impact.routes
    assert "GET /health" not in impact.routes
    assert any("auth_middleware_or_deps_changed" in r for r in impact.reasons)
    assert "tests/property/test_unauth.py" in impact.property_tests


def test_middleware_change_same_as_auth():
    changeset = ChangeSet(parent_sha="p", child_sha="c", files=["app/middleware.py"])
    impact = map_impact(changeset, _app())
    protected = {r.key() for r in _app().routes if r.auth_hint}
    assert protected <= set(impact.routes)


def test_upload_handler_fans_out_to_download_and_list():
    changeset = ChangeSet(parent_sha="p", child_sha="c", files=["routes/files.py"])
    impact = map_impact(changeset, _app())
    assert "POST /files/upload" in impact.routes
    assert "GET /files/download/{fid}" in impact.routes
    assert "GET /files" in impact.routes
    assert any("upload_handler_changed" in r for r in impact.reasons)
    assert "tests/property/test_upload.py" in impact.property_tests
    assert "GET /notes" not in impact.routes
    assert "GET /health" not in impact.routes
